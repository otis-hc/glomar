//! Arithmetic modulo the 31-bit primes of [`PRIMES`], in Montgomery form
//! with `R = 2^32` (values in `[0, p - 1]`), and NTTs modulo them.

use super::primes::PRIMES;
use super::{hi32, lo32, wr};
use crate::platform::buffer::blocks_mut;
use crate::platform::ct::opaque;

/// A prime of [`PRIMES`] and its constants.
#[derive(Clone, Copy)]
pub(super) struct SmallPrime {
    pub(super) p: u32,
    /// `-1/p mod 2^32`.
    pub(super) p0i: u32,
    /// `2^64 mod p`.
    pub(super) r2: u32,
    /// A primitive 2048th root of unity, Montgomery form.
    pub(super) g: u32,
    /// `1/g`, Montgomery form.
    pub(super) ig: u32,
    /// The inverse of the product of the primes before this one,
    /// Montgomery form.
    pub(super) s: u32,
}

impl SmallPrime {
    pub(super) const fn new(p: u32, p0i: u32, r2: u32, g: u32, ig: u32, s: u32) -> Self {
        Self {
            p,
            p0i,
            r2,
            g,
            ig,
            s,
        }
    }

    pub(super) fn mmul(self, a: u32, b: u32) -> u32 {
        mmul(a, b, self.p, self.p0i)
    }
}

/// The `i`th prime, `i < 308`.
pub(super) fn prime(i: usize) -> SmallPrime {
    PRIMES.get(i).copied().unwrap_or(PRIMES[0])
}

/// All ones if the top bit of `x` is set.
pub(super) const fn tbmask(x: u32) -> u32 {
    (x.cast_signed() >> 31).cast_unsigned()
}

/// A mask of zeros or ones, behind a barrier: LLVM otherwise turns some of
/// the arithmetic it guards into branches on it.
pub(super) fn secret_mask(mask: u32) -> u32 {
    lo32(opaque(u64::from(mask)))
}

/// `v mod p` for `-p < v < p`.
pub(super) const fn set(v: i32, p: u32) -> u32 {
    let w = v.cast_unsigned();
    w.wrapping_add(p & tbmask(w))
}

/// `v mod p` for `0 <= v < 2p`.
pub(super) const fn set_u(v: u32, p: u32) -> u32 {
    let w = v.wrapping_sub(p);
    w.wrapping_add(p & tbmask(w))
}

/// `x` in `[-p/2, p/2]`.
pub(super) fn norm(x: u32, p: u32) -> i32 {
    let c = secret_mask(tbmask(x.wrapping_sub(p.wrapping_add(1) >> 1)));
    x.wrapping_sub(p & !c).cast_signed()
}

/// `R mod p`, `2^32 mod p`.
pub(super) const fn r(p: u32) -> u32 {
    p.wrapping_neg().wrapping_shl(1)
}

/// `R/2 mod p`.
pub(super) const fn h_r(p: u32) -> u32 {
    0x8000_0000_u32.wrapping_sub(p)
}

pub(super) const fn add(a: u32, b: u32, p: u32) -> u32 {
    let d = a.wrapping_add(b).wrapping_sub(p);
    d.wrapping_add(p & tbmask(d))
}

pub(super) const fn sub(a: u32, b: u32, p: u32) -> u32 {
    let d = a.wrapping_sub(b);
    d.wrapping_add(p & tbmask(d))
}

pub(super) const fn half(a: u32, p: u32) -> u32 {
    a.wrapping_add(p & (a & 1).wrapping_neg()) >> 1
}

#[expect(
    clippy::many_single_char_names,
    reason = "the reference's names, for review side by side"
)]
pub(super) fn mmul(a: u32, b: u32, p: u32, p0i: u32) -> u32 {
    let z = u64::from(a).wrapping_mul(u64::from(b));
    let w = lo32(z).wrapping_mul(p0i);
    let d = hi32(z.wrapping_add(u64::from(w).wrapping_mul(u64::from(p)))).wrapping_sub(p);
    d.wrapping_add(p & tbmask(d))
}

/// `2^(31 e)` in Montgomery form, for a public `e`.
pub(super) fn rx31(mut e: u32, p: u32, p0i: u32, r2: u32) -> u32 {
    let mut x = half(r2, p);
    let mut d = 1;
    loop {
        if e & 1 != 0 {
            d = mmul(d, x, p, p0i);
        }
        e >>= 1;
        if e == 0 {
            return d;
        }
        x = mmul(x, x, p, p0i);
    }
}

/// `x / y mod p`, or zero if `y` is not invertible, by a binary GCD.
#[expect(
    clippy::many_single_char_names,
    reason = "the reference's names, for review side by side"
)]
pub(super) fn div(x: u32, y: u32, p: u32) -> u32 {
    let (mut a, mut b, mut u, mut v) = (y, p, x, 0u32);
    for _ in 0..60 {
        let a_odd = (a & 1).wrapping_neg();
        let swap = tbmask(a.wrapping_sub(b)) & a_odd;
        let t1 = swap & (a ^ b);
        a ^= t1;
        b ^= t1;
        let t2 = swap & (u ^ v);
        u ^= t2;
        v ^= t2;
        a = a.wrapping_sub(a_odd & b);
        u = sub(u, a_odd & v, p);
        a >>= 1;
        u = half(u, p);
    }
    v & tbmask(b.wrapping_sub(2))
}

/// Reverses the low 10 bits of `i`.
fn rev10(i: usize) -> usize {
    let [b0, b1, ..] = i.to_le_bytes();
    usize::from(u16::from_le_bytes([b0, b1]).reverse_bits() >> 6)
}

/// `g`, a 2048th root, raised to the `2^(10 - logn)`th power.
fn root(logn: u32, mut g: u32, p: u32, p0i: u32) -> u32 {
    for _ in logn..10 {
        g = mmul(g, g, p, p0i);
    }
    g
}

/// The NTT's roots modulo `p` (`gm`), from `R`, in bit-reversed order.
pub(super) fn mkgm(logn: u32, prime: SmallPrime, gm: &mut [u32]) {
    let SmallPrime { p, p0i, g, .. } = prime;
    let g = root(logn, g, p, p0i);
    let k = 10u32.wrapping_sub(logn);
    let mut x = r(p);
    for i in 0..1usize.wrapping_shl(logn) {
        wr(gm, rev10(i.wrapping_shl(k)), x);
        x = mmul(x, g, p, p0i);
    }
}

/// The inverse NTT's roots modulo `p` (`igm`), from `R/2`.
pub(super) fn mkigm(logn: u32, prime: SmallPrime, igm: &mut [u32]) {
    let SmallPrime { p, p0i, ig, .. } = prime;
    let ig = root(logn, ig, p, p0i);
    let k = 10u32.wrapping_sub(logn);
    let mut x = h_r(p);
    for i in 0..1usize.wrapping_shl(logn) {
        wr(igm, rev10(i.wrapping_shl(k)), x);
        x = mmul(x, ig, p, p0i);
    }
}

/// [`mkgm`] and [`mkigm`].
pub(super) fn mkgmigm(logn: u32, prime: SmallPrime, gm: &mut [u32], igm: &mut [u32]) {
    mkgm(logn, prime, gm);
    mkigm(logn, prime, igm);
}

/// The NTT of the first `2^logn` values of `a`, in place.
pub(super) fn ntt(logn: u32, a: &mut [u32], gm: &[u32], p: u32, p0i: u32) {
    let mut t = 1usize.wrapping_shl(logn);
    for lm in 0..logn {
        let m = 1usize.wrapping_shl(lm);
        let ht = t >> 1;
        let roots = gm.get(m..m.wrapping_mul(2)).unwrap_or_default();
        for (block, &s) in blocks_mut(a, t).zip(roots) {
            let (lo, hi) = block.split_at_mut(ht.min(block.len()));
            for (x1, x2) in lo.iter_mut().zip(hi) {
                let (y1, y2) = (*x1, mmul(*x2, s, p, p0i));
                *x1 = add(y1, y2, p);
                *x2 = sub(y1, y2, p);
            }
        }
        t = ht;
    }
}

/// The inverse NTT of the first `2^logn` values of `a`, in place.
pub(super) fn intt(logn: u32, a: &mut [u32], igm: &[u32], p: u32, p0i: u32) {
    let mut t = 1usize;
    for lm in 0..logn {
        let hm = 1usize.wrapping_shl(logn.wrapping_sub(1).wrapping_sub(lm));
        let dt = t.wrapping_mul(2);
        let roots = igm.get(hm..hm.wrapping_mul(2)).unwrap_or_default();
        for (block, &s) in blocks_mut(a, dt).zip(roots) {
            let (lo, hi) = block.split_at_mut(t.min(block.len()));
            for (x1, x2) in lo.iter_mut().zip(hi) {
                let (y1, y2) = (*x1, *x2);
                *x1 = half(add(y1, y2, p), p);
                *x2 = mmul(sub(y1, y2, p), s, p, p0i);
            }
        }
        t = dt;
    }
}

/// `d = f mod p`, coefficient by coefficient.
pub(super) fn poly_set_small(f: &[i8], p: u32, d: &mut [u32]) {
    for (d, &x) in d.iter_mut().zip(f) {
        *d = set(i32::from(x), p);
    }
}

/// Each 31-bit signed word of `f`, modulo `p`.
pub(super) fn poly_set(f: &mut [u32], p: u32) {
    for x in f {
        *x = set((*x | (*x & 0x4000_0000) << 1).cast_signed(), p);
    }
}

/// Each value of `f`, normalised into `[-p/2, p/2]`.
pub(super) fn poly_norm(f: &mut [u32], p: u32) {
    for x in f {
        *x = norm(*x, p).cast_unsigned();
    }
}
