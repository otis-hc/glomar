//! Big integers as little-endian 31-bit words, signed in two's complement
//! where noted; vectors of them interleave word `j` of integer `k` at
//! `j * stride + k`. Every function runs in constant time in the values.

use super::mp31::{add, half, mmul, prime, secret_mask, set_u, sub, tbmask};
use super::{lo32, rd, wr};

const MASK31: u32 = 0x7fff_ffff;

/// `m *= x` for `x < 2^31`; returns the carry.
pub(super) fn mul_small(m: &mut [u32], x: u32) -> u32 {
    let mut cc = 0u32;
    for w in m {
        let z = u64::from(*w)
            .wrapping_mul(u64::from(x))
            .wrapping_add(u64::from(cc));
        *w = lo32(z) & MASK31;
        cc = lo32(z >> 31);
    }
    cc
}

/// The unsigned `dlen`-word integer at stride `dstride`, modulo `p`.
#[expect(
    clippy::many_single_char_names,
    reason = "the reference's names, for review side by side"
)]
pub(super) fn mod_small_unsigned(
    d: &[u32],
    dlen: usize,
    dstride: usize,
    p: u32,
    p0i: u32,
    r2: u32,
) -> u32 {
    let mut x = 0u32;
    let z = half(r2, p);
    let mut j = dlen.wrapping_mul(dstride);
    while j > 0 {
        j = j.wrapping_sub(dstride);
        x = mmul(x, z, p, p0i);
        x = add(x, set_u(rd(d, j), p), p);
    }
    x
}

/// [`mod_small_unsigned`] for a signed integer; `rx` is `2^(31 dlen)` in
/// Montgomery form.
pub(super) fn mod_small_signed(
    d: &[u32],
    dlen: usize,
    dstride: usize,
    p: u32,
    p0i: u32,
    r2: u32,
    rx: u32,
) -> u32 {
    if dlen == 0 {
        return 0;
    }
    let r = mod_small_unsigned(d, dlen, dstride, p, p0i, r2);
    let top = rd(d, dstride.wrapping_mul(dlen.wrapping_sub(1)));
    sub(r, rx & (top >> 30).wrapping_neg(), p)
}

/// `d += s a`, `d` at stride `dstride` with one more word than `a`.
#[expect(
    clippy::many_single_char_names,
    reason = "the reference's names, for review side by side"
)]
pub(super) fn add_mul_small(d: &mut [u32], dstride: usize, a: &[u32], s: u32) {
    let mut cc = 0u32;
    let mut j = 0usize;
    for &aw in a {
        let z = u64::from(s)
            .wrapping_mul(u64::from(aw))
            .wrapping_add(u64::from(rd(d, j)))
            .wrapping_add(u64::from(cc));
        wr(d, j, lo32(z) & MASK31);
        j = j.wrapping_add(dstride);
        cc = lo32(z >> 31);
    }
    wr(d, j, cc);
}

/// `x` (unsigned, below `m`, at stride `xstride`) to `[-m/2, m/2)`.
pub(super) fn norm_zero(x: &mut [u32], xstride: usize, m: &[u32]) {
    // Compare x with m/2, from the top word down.
    let (mut r, mut bb) = (0u32, 0u32);
    let mut j = m.len().wrapping_mul(xstride);
    for &mw in m.iter().rev() {
        let hmw = (mw >> 1) | bb << 30;
        bb = mw & 1;
        j = j.wrapping_sub(xstride);
        let cc = hmw.wrapping_sub(rd(x, j));
        let cc = (cc.wrapping_neg() >> 31) | tbmask(cc);
        r |= cc & secret_mask((r & 1).wrapping_sub(1));
    }
    // Subtract m if x > m/2.
    let (mut cc, mk) = (0u32, secret_mask(tbmask(r)));
    let mut j = 0usize;
    for &mw in m {
        let xw = rd(x, j).wrapping_sub(mw & mk).wrapping_sub(cc);
        wr(x, j, xw & MASK31);
        j = j.wrapping_add(xstride);
        cc = xw >> 31;
    }
}

/// Rebuilds `num_sets` sets of `n` integers from their residues modulo the
/// first `xlen` primes (word `i` holds the residue modulo prime `i`), by
/// Garner's CRT; optionally normalised to signed. `tmp` holds `xlen` words.
pub(super) fn rebuild_crt(
    xx: &mut [u32],
    xlen: usize,
    n: usize,
    num_sets: usize,
    normalize_signed: bool,
    tmp: &mut [u32],
) {
    wr(tmp, 0, prime(0).p);
    for i in 1..xlen {
        let pr = prime(i);
        for set in 0..num_sets {
            let base = set.wrapping_mul(n.wrapping_mul(xlen));
            for k in 0..n {
                let xq = xx.get_mut(base.wrapping_add(k)..).unwrap_or_default();
                let xp = rd(xq, i.wrapping_mul(n));
                let xr = mod_small_unsigned(xq, i, n, pr.p, pr.p0i, pr.r2);
                let xt = pr.mmul(pr.s, sub(xp, xr, pr.p));
                add_mul_small(xq, n, tmp.get(..i).unwrap_or_default(), xt);
            }
        }
        let (product, rest) = tmp.split_at_mut(i.min(tmp.len()));
        let carry = mul_small(product, pr.p);
        wr(rest, 0, carry);
    }
    if normalize_signed {
        let m = tmp.get(..xlen).unwrap_or_default();
        for set in 0..num_sets {
            for k in 0..n {
                let at = set.wrapping_mul(n).wrapping_mul(xlen).wrapping_add(k);
                norm_zero(xx.get_mut(at..).unwrap_or_default(), n, m);
            }
        }
    }
}

/// `a = -a` if `ctl` is all ones, kept if zero.
fn negate(a: &mut [u32], ctl: u32) {
    let m = ctl >> 1;
    let mut cc = ctl;
    for w in a {
        let z = (*w ^ m).wrapping_sub(cc);
        cc = z >> 31;
        *w = z & MASK31;
    }
}

/// `a = |(a xa + b xb) / 2^31|`, `b = |(a ya + b yb) / 2^31|`; returns
/// whether each was negative (all ones if so).
fn co_lin_div31_abs(
    a: &mut [u32],
    b: &mut [u32],
    xa: i64,
    xb: i64,
    ya: i64,
    yb: i64,
) -> (u32, u32) {
    let (mut cca, mut ccb) = (0i64, 0i64);
    let nlen = a.len();
    for i in 0..nlen {
        let (aw, bw) = (u64::from(rd(a, i)), u64::from(rd(b, i)));
        let za = aw
            .wrapping_mul(xa.cast_unsigned())
            .wrapping_add(bw.wrapping_mul(xb.cast_unsigned()))
            .wrapping_add(cca.cast_unsigned());
        let zb = aw
            .wrapping_mul(ya.cast_unsigned())
            .wrapping_add(bw.wrapping_mul(yb.cast_unsigned()))
            .wrapping_add(ccb.cast_unsigned());
        if i > 0 {
            wr(a, i.wrapping_sub(1), lo32(za) & MASK31);
            wr(b, i.wrapping_sub(1), lo32(zb) & MASK31);
        }
        cca = za.cast_signed() >> 31;
        ccb = zb.cast_signed() >> 31;
    }
    let last = nlen.wrapping_sub(1);
    wr(a, last, lo32(cca.cast_unsigned()) & MASK31);
    wr(b, last, lo32(ccb.cast_unsigned()) & MASK31);
    let negs = (
        lo32((cca >> 63).cast_unsigned()),
        lo32((ccb >> 63).cast_unsigned()),
    );
    negate(a, negs.0);
    negate(b, negs.1);
    negs
}

/// `a mod m` from `a` in `[-m, 2m)`, negated first if `neg` is all ones.
fn finish_mod(a: &mut [u32], m: &[u32], neg: u32) {
    let mut cc = 0u32;
    for (&aw, &mw) in a.iter().zip(m) {
        cc = aw.wrapping_sub(mw).wrapping_sub(cc) >> 31;
    }
    let xm = neg >> 1;
    let ym = neg | cc.wrapping_sub(1);
    cc = neg & 1;
    for (aw, &mw) in a.iter_mut().zip(m) {
        let z = aw.wrapping_sub((mw ^ xm) & ym).wrapping_sub(cc);
        *aw = z & MASK31;
        cc = z >> 31;
    }
}

/// `a = (a xa + b xb) / 2^31 mod m`, `b = (a ya + b yb) / 2^31 mod m`, for
/// an odd `m` with `m0i = -1/m mod 2^31`.
#[expect(clippy::too_many_arguments, reason = "the reference's coefficients")]
fn co_lin_mod(
    a: &mut [u32],
    b: &mut [u32],
    m: &[u32],
    m0i: u32,
    xa: i64,
    xb: i64,
    ya: i64,
    yb: i64,
) {
    let (mut cca, mut ccb) = (0i64, 0i64);
    let (a0, b0) = (rd(a, 0), rd(b, 0));
    let low = |x: i64| lo32(x.cast_unsigned());
    let fa = a0
        .wrapping_mul(low(xa))
        .wrapping_add(b0.wrapping_mul(low(xb)))
        .wrapping_mul(m0i)
        & MASK31;
    let fb = a0
        .wrapping_mul(low(ya))
        .wrapping_add(b0.wrapping_mul(low(yb)))
        .wrapping_mul(m0i)
        & MASK31;
    let nlen = a.len();
    for i in 0..nlen {
        let (aw, bw, mw) = (
            u64::from(rd(a, i)),
            u64::from(rd(b, i)),
            u64::from(rd(m, i)),
        );
        let za = aw
            .wrapping_mul(xa.cast_unsigned())
            .wrapping_add(bw.wrapping_mul(xb.cast_unsigned()))
            .wrapping_add(mw.wrapping_mul(u64::from(fa)))
            .wrapping_add(cca.cast_unsigned());
        let zb = aw
            .wrapping_mul(ya.cast_unsigned())
            .wrapping_add(bw.wrapping_mul(yb.cast_unsigned()))
            .wrapping_add(mw.wrapping_mul(u64::from(fb)))
            .wrapping_add(ccb.cast_unsigned());
        if i > 0 {
            wr(a, i.wrapping_sub(1), lo32(za) & MASK31);
            wr(b, i.wrapping_sub(1), lo32(zb) & MASK31);
        }
        cca = za.cast_signed() >> 31;
        ccb = zb.cast_signed() >> 31;
    }
    let last = nlen.wrapping_sub(1);
    wr(a, last, low(cca));
    wr(b, last, low(ccb));
    finish_mod(a, m, low(cca >> 63));
    finish_mod(b, m, low(ccb >> 63));
}

/// `-1/x mod 2^31` for an odd `x`.
const fn ninv31(x: u32) -> u32 {
    let y = 2u32.wrapping_sub(x);
    let y = y.wrapping_mul(2u32.wrapping_sub(x.wrapping_mul(y)));
    let y = y.wrapping_mul(2u32.wrapping_sub(x.wrapping_mul(y)));
    let y = y.wrapping_mul(2u32.wrapping_sub(x.wrapping_mul(y)));
    let y = y.wrapping_mul(2u32.wrapping_sub(x.wrapping_mul(y)));
    y.wrapping_neg() & MASK31
}

/// The leading zero bits of `x`, by masks rather than LZCNT or BSR.
pub(super) const fn lzcnt(x: u32) -> u32 {
    let m = tbmask((x >> 16).wrapping_sub(1));
    let s = m & 16;
    let x = (x >> 16) ^ (m & (x ^ (x >> 16)));
    let m = tbmask((x >> 8).wrapping_sub(1));
    let s = s | (m & 8);
    let x = (x >> 8) ^ (m & (x ^ (x >> 8)));
    let m = tbmask((x >> 4).wrapping_sub(1));
    let s = s | (m & 4);
    let x = (x >> 4) ^ (m & (x ^ (x >> 4)));
    let m = tbmask((x >> 2).wrapping_sub(1));
    let s = s | (m & 2);
    let x = (x >> 2) ^ (m & (x ^ (x >> 2)));
    s.wrapping_add(2u32.wrapping_sub(x) & (x.wrapping_sub(3) >> 2))
}

/// The bit length of `x`: zero for zero.
pub(super) const fn bitlength(x: u32) -> u32 {
    32u32.wrapping_sub(lzcnt(x))
}

/// Solves `u x - v y = 1` for odd, coprime `x` and `y` of `x.len()` words,
/// with `0 <= u <= y` and `0 <= v <= x`, by Pornin's binary GCD. Returns
/// all ones on success, zero if `x` and `y` are not coprime or not both
/// odd. `tmp` holds four times `x.len()` words.
#[expect(
    clippy::many_single_char_names,
    reason = "the reference's names, for review side by side"
)]
pub(super) fn bezout(u: &mut [u32], v: &mut [u32], x: &[u32], y: &[u32], tmp: &mut [u32]) -> u32 {
    let nlen = x.len();
    if nlen == 0 {
        return 0;
    }
    let (u1, v1) = (u, v);
    let (u0, tmp) = tmp.split_at_mut(nlen.min(tmp.len()));
    let (v0, tmp) = tmp.split_at_mut(nlen.min(tmp.len()));
    let (a, tmp) = tmp.split_at_mut(nlen.min(tmp.len()));
    let b = tmp.get_mut(..nlen).unwrap_or_default();
    crate::platform::array::copy(a, x);
    crate::platform::array::copy(b, y);
    u0.fill(0);
    wr(u0, 0, 1);
    crate::platform::array::copy(u1, y);
    v0.fill(0);
    crate::platform::array::copy(v1, x);
    wr(v1, 0, rd(x, 0).wrapping_sub(1));
    let (x0i, y0i) = (ninv31(rd(x, 0)), ninv31(rd(y, 0)));

    let mut num = nlen.wrapping_mul(62).wrapping_add(31);
    while num >= 31 {
        num = num.wrapping_sub(31);
        // The top 33 bits of a and b, as a1:a0 and b1:b0 approximations.
        let (mut c0, mut c1, mut cp) = (u32::MAX, u32::MAX, u32::MAX);
        let (mut a0, mut a1, mut b0, mut b1) = (0u32, 0u32, 0u32, 0u32);
        for (&aw, &bw) in a.iter().zip(&*b).rev() {
            a1 ^= c1 & (a1 ^ aw);
            a0 ^= c0 & (a0 ^ aw);
            b1 ^= c1 & (b1 ^ bw);
            b0 ^= c0 & (b0 ^ bw);
            cp = c0;
            c0 = c1;
            c1 &= ((aw | bw).wrapping_add(MASK31) >> 31).wrapping_sub(1);
        }
        let s = lzcnt(a1 | b1 | ((cp & c0) >> 1));
        let ha = a1.wrapping_shl(s) | a0.wrapping_shr(31u32.wrapping_sub(s));
        let hb = b1.wrapping_shl(s) | b0.wrapping_shr(31u32.wrapping_sub(s));
        let ha = (ha ^ (cp & (ha ^ a1))) & !c0;
        let hb = (hb ^ (cp & (hb ^ b1))) & !c0;

        // 31 steps on the approximations, the updates packed in fg0, fg1.
        let mut xa = u64::from(ha) << 31 | u64::from(rd(a, 0));
        let mut xb = u64::from(hb) << 31 | u64::from(rd(b, 0));
        let (mut fg0, mut fg1) = (1u64, 1u64 << 32);
        for _ in 0..31 {
            let a_odd = (xa & 1).wrapping_neg();
            let swap = a_odd & (xa.wrapping_sub(xb).cast_signed() >> 63).cast_unsigned();
            let t1 = swap & (xa ^ xb);
            xa ^= t1;
            xb ^= t1;
            let t2 = swap & (fg0 ^ fg1);
            fg0 ^= t2;
            fg1 ^= t2;
            xa = xa.wrapping_sub(a_odd & xb);
            fg0 = fg0.wrapping_sub(a_odd & fg1);
            xa >>= 1;
            fg1 <<= 1;
        }
        let fg0 = fg0.wrapping_add(0x7fff_ffff_7fff_ffff);
        let fg1 = fg1.wrapping_add(0x7fff_ffff_7fff_ffff);
        let unpack = |x: u64| i64::from(lo32(x)).wrapping_sub(0x7fff_ffff);
        let (f0, g0) = (unpack(fg0), unpack(fg0 >> 32));
        let (f1, g1) = (unpack(fg1), unpack(fg1 >> 32));

        // Apply them to a and b, and to the coefficients.
        let negs = co_lin_div31_abs(a, b, f0, g0, f1, g1);
        let fix = |x: i64, neg: u32| {
            let neg = i64::from(neg);
            x.wrapping_sub(x.wrapping_add(x) & (neg | neg.wrapping_shl(32)))
        };
        let (f0, g0) = (fix(f0, negs.0), fix(g0, negs.0));
        let (f1, g1) = (fix(f1, negs.1), fix(g1, negs.1));
        co_lin_mod(u0, u1, y, y0i, f0, g0, f1, g1);
        co_lin_mod(v0, v1, x, x0i, f0, g0, f1, g1);
    }

    // b holds gcd(x, y), which must be one.
    let mut r = rd(b, 0) ^ 1;
    for &w in b.iter().skip(1) {
        r |= w;
    }
    r |= (rd(x, 0) & rd(y, 0) & 1) ^ 1;
    ((r | r.wrapping_neg()) >> 31).wrapping_sub(1)
}

/// `x += k (y << (31 sch + scl))`, truncated to `xlen` words; `x` and `y`
/// signed, at stride `xystride`, `scl < 31`.
#[expect(
    clippy::many_single_char_names,
    reason = "the reference's names, for review side by side"
)]
#[expect(clippy::too_many_arguments, reason = "the reference's layout")]
pub(super) fn add_scaled_mul_small(
    x: &mut [u32],
    xlen: usize,
    y: &[u32],
    ylen: usize,
    xystride: usize,
    k: i32,
    sch: u32,
    scl: u32,
) {
    let Ok(sch) = usize::try_from(sch) else {
        return;
    };
    if ylen == 0 || sch >= xlen {
        return;
    }
    let ysign = (rd(y, ylen.wrapping_sub(1).wrapping_mul(xystride)) >> 30).wrapping_neg() >> 1;
    let (mut tw, mut cc) = (0u32, 0i32);
    let ija = sch.wrapping_mul(xystride);
    let mut i = ija;
    for u in sch..xlen {
        let j = i.wrapping_sub(ija);
        let wy = if u < sch.wrapping_add(ylen) {
            rd(y, j)
        } else {
            ysign
        };
        let wys = (wy.wrapping_shl(scl) & MASK31) | tw;
        tw = wy.wrapping_shr(31u32.wrapping_sub(scl));
        let z = i64::from(wys)
            .wrapping_mul(i64::from(k))
            .wrapping_add(i64::from(rd(x, i)))
            .wrapping_add(i64::from(cc));
        wr(x, i, lo32(z.cast_unsigned()) & MASK31);
        cc = lo32((z >> 31).cast_unsigned()).cast_signed();
        i = i.wrapping_add(xystride);
    }
}

/// `x -= y << (31 sch + scl)`, as [`add_scaled_mul_small`] with `k = -1`.
#[expect(
    clippy::many_single_char_names,
    reason = "the reference's names, for review side by side"
)]
pub(super) fn sub_scaled(
    x: &mut [u32],
    xlen: usize,
    y: &[u32],
    ylen: usize,
    xystride: usize,
    sch: u32,
    scl: u32,
) {
    let Ok(sch) = usize::try_from(sch) else {
        return;
    };
    if ylen == 0 || sch >= xlen {
        return;
    }
    let ysign = (rd(y, ylen.wrapping_sub(1).wrapping_mul(xystride)) >> 30).wrapping_neg() >> 1;
    let (mut tw, mut cc) = (0u32, 0u32);
    let ija = sch.wrapping_mul(xystride);
    let mut i = ija;
    for u in sch..xlen {
        let j = i.wrapping_sub(ija);
        let wy = if u < sch.wrapping_add(ylen) {
            rd(y, j)
        } else {
            ysign
        };
        let wys = (wy.wrapping_shl(scl) & MASK31) | tw;
        tw = wy.wrapping_shr(31u32.wrapping_sub(scl));
        let z = rd(x, i).wrapping_sub(wys).wrapping_sub(cc);
        wr(x, i, z & MASK31);
        cc = z >> 31;
        i = i.wrapping_add(xystride);
    }
}
