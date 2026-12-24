//! Fixed-point reals (32.32, signed, wrapping) and the FFT over them. The
//! steps follow the reference exactly: key generation must be reproducible.

use super::gm_tab::GM_TAB;
use crate::platform::buffer::blocks_mut;
use crate::platform::ct::opaque;

#[derive(Clone, Copy, Default)]
pub(super) struct Fxr(pub(super) u64);

impl Fxr {
    pub(super) const ZERO: Self = Self(0);

    pub(super) fn from_i32(j: i32) -> Self {
        Self(u64::from(j.cast_unsigned()) << 32)
    }

    /// Rounds to nearest, halves up.
    pub(super) const fn round(self) -> i32 {
        let [_, _, _, _, b4, b5, b6, b7] = self.0.wrapping_add(0x8000_0000).to_le_bytes();
        i32::from_le_bytes([b4, b5, b6, b7])
    }

    pub(super) const fn fadd(self, other: Self) -> Self {
        Self(self.0.wrapping_add(other.0))
    }

    pub(super) const fn fsub(self, other: Self) -> Self {
        Self(self.0.wrapping_sub(other.0))
    }

    pub(super) const fn fneg(self) -> Self {
        Self(self.0.wrapping_neg())
    }

    pub(super) fn fmul(self, other: Self) -> Self {
        let z = i128::from(self.0.cast_signed()).wrapping_mul(i128::from(other.0.cast_signed()));
        let [_, _, _, _, b4, b5, b6, b7, b8, b9, b10, b11, ..] = z.to_le_bytes();
        Self(u64::from_le_bytes([b4, b5, b6, b7, b8, b9, b10, b11]))
    }

    pub(super) fn sqr(self) -> Self {
        self.fmul(self)
    }

    /// Division by `2^e`, rounded, `e < 64`.
    pub(super) const fn div2e(self, e: u32) -> Self {
        let z = self.0.wrapping_add(1u64.wrapping_shl(e) >> 1);
        Self(z.cast_signed().wrapping_shr(e).cast_unsigned())
    }

    pub(super) const fn half(self) -> Self {
        self.div2e(1)
    }

    pub(super) const fn mul2e(self, e: u32) -> Self {
        Self(self.0.wrapping_shl(e))
    }

    pub(super) fn fdiv(self, other: Self) -> Self {
        Self(inner_div(self.0, other.0))
    }

    /// All ones if `self < other`, as signed values that differ by less
    /// than `2^63`.
    pub(super) const fn lt_mask(self, other: Self) -> u64 {
        (self.0.wrapping_sub(other.0).cast_signed() >> 63).cast_unsigned()
    }
}

/// `x / y`, bit by bit, rounded: the reference's steps, overflow included.
fn inner_div(x: u64, y: u64) -> u64 {
    let sx = (x.cast_signed() >> 63).cast_unsigned();
    let x = (x ^ sx).wrapping_sub(sx);
    let sy = (y.cast_signed() >> 63).cast_unsigned();
    let y = (y ^ sy).wrapping_sub(sy);
    // LLVM otherwise branches on the quotient bit.
    let fits = |num: u64| opaque((num.wrapping_sub(y) >> 63) ^ 1);

    let (mut q, mut num) = (0u64, x >> 31);
    for i in (33..64u32).rev() {
        let b = fits(num);
        q |= b.wrapping_shl(i);
        num = num.wrapping_sub(y & b.wrapping_neg());
        num = (num << 1) | (x.wrapping_shr(i.wrapping_sub(33)) & 1);
    }
    for i in (0..33u32).rev() {
        let b = fits(num);
        q |= b.wrapping_shl(i);
        num = num.wrapping_sub(y & b.wrapping_neg());
        num <<= 1;
    }
    q = q.wrapping_add(fits(num));
    let s = sx ^ sy;
    (q ^ s).wrapping_sub(s)
}

#[derive(Clone, Copy)]
struct Fxc {
    re: Fxr,
    im: Fxr,
}

impl Fxc {
    fn root(k: usize) -> Self {
        let [re, im] = GM_TAB.get(k).copied().unwrap_or_default();
        Self {
            re: Fxr(re.cast_unsigned()),
            im: Fxr(im.cast_unsigned()),
        }
    }

    const fn fadd(self, o: Self) -> Self {
        Self {
            re: self.re.fadd(o.re),
            im: self.im.fadd(o.im),
        }
    }

    const fn fsub(self, o: Self) -> Self {
        Self {
            re: self.re.fsub(o.re),
            im: self.im.fsub(o.im),
        }
    }

    const fn half(self) -> Self {
        Self {
            re: self.re.half(),
            im: self.im.half(),
        }
    }

    const fn conj(self) -> Self {
        Self {
            re: self.re,
            im: self.im.fneg(),
        }
    }

    /// The reference's three-multiplication product.
    fn fmul(self, o: Self) -> Self {
        let z0 = self.re.fmul(o.re);
        let z1 = self.im.fmul(o.im);
        let z2 = self.re.fadd(self.im).fmul(o.re.fadd(o.im));
        Self {
            re: z0.fsub(z1),
            im: z2.fsub(z0.fadd(z1)),
        }
    }
}

// In FFT form a real vector of `n` keeps `n/2` complex values: real parts
// in the low half, imaginary parts in the high half.

/// `(f[j], f[j + hn])` and `(f[j + ht], f[j + ht + hn])` as two complex
/// values of each block of `t` in the low half, with their write-back.
#[expect(
    clippy::many_single_char_names,
    reason = "the reference's names, for review side by side"
)]
fn butterflies(
    f: &mut [Fxr],
    hn: usize,
    t: usize,
    roots: usize,
    op: impl Fn(Fxc, Fxc, Fxc) -> (Fxc, Fxc),
) {
    let (re, im) = f.split_at_mut(hn.min(f.len()));
    let ht = t >> 1;
    for (k, (re_block, im_block)) in
        (roots..roots.wrapping_mul(2)).zip(blocks_mut(re, t).zip(blocks_mut(im, t)))
    {
        let s = Fxc::root(k);
        let (re_lo, re_hi) = re_block.split_at_mut(ht.min(re_block.len()));
        let (im_lo, im_hi) = im_block.split_at_mut(ht.min(im_block.len()));
        for ((xr, yr), (xi, yi)) in re_lo.iter_mut().zip(re_hi).zip(im_lo.iter_mut().zip(im_hi)) {
            let x = Fxc { re: *xr, im: *xi };
            let y = Fxc { re: *yr, im: *yi };
            let (a, b) = op(s, x, y);
            (*xr, *xi, *yr, *yi) = (a.re, a.im, b.re, b.im);
        }
    }
}

pub(super) fn fft(logn: u32, f: &mut [Fxr]) {
    let hn = 1usize.wrapping_shl(logn.wrapping_sub(1));
    let mut t = hn;
    for lm in 1..logn {
        butterflies(f, hn, t, 1usize.wrapping_shl(lm), |s, x, y| {
            let z = s.fmul(y);
            (x.fadd(z), x.fsub(z))
        });
        t >>= 1;
    }
}

pub(super) fn ifft(logn: u32, f: &mut [Fxr]) {
    let hn = 1usize.wrapping_shl(logn.wrapping_sub(1));
    let mut t = 2usize;
    for lm in (1..logn).rev() {
        butterflies(f, hn, t, 1usize.wrapping_shl(lm), |s, x, y| {
            (x.fadd(y).half(), s.conj().fmul(x.fsub(y).half()))
        });
        t <<= 1;
    }
}

pub(super) fn from_small(d: &mut [Fxr], f: &[i8]) {
    for (d, &x) in d.iter_mut().zip(f) {
        *d = Fxr::from_i32(i32::from(x));
    }
}

pub(super) fn mul_realconst(a: &mut [Fxr], c: Fxr) {
    for x in a {
        *x = x.fmul(c);
    }
}

fn halves(a: &mut [Fxr], hn: usize) -> (&mut [Fxr], &mut [Fxr]) {
    a.split_at_mut(hn.min(a.len()))
}

pub(super) fn mul_fft(logn: u32, a: &mut [Fxr], b: &[Fxr]) {
    let hn = 1usize.wrapping_shl(logn.wrapping_sub(1));
    let (are, aim) = halves(a, hn);
    let (bre, bim) = b.split_at(hn.min(b.len()));
    for ((xr, xi), (&yr, &yi)) in are.iter_mut().zip(aim).zip(bre.iter().zip(bim)) {
        let z = Fxc { re: *xr, im: *xi }.fmul(Fxc { re: yr, im: yi });
        (*xr, *xi) = (z.re, z.im);
    }
}

pub(super) fn adj_fft(logn: u32, a: &mut [Fxr]) {
    let hn = 1usize.wrapping_shl(logn.wrapping_sub(1));
    for x in a.iter_mut().skip(hn) {
        *x = x.fneg();
    }
}

/// `a *= b` for a self-adjoint `b`, whose FFT is real: only `b`'s low
/// half is read.
pub(super) fn mul_selfadj_fft(logn: u32, a: &mut [Fxr], b: &[Fxr]) {
    let hn = 1usize.wrapping_shl(logn.wrapping_sub(1));
    let (are, aim) = halves(a, hn);
    for ((xr, xi), &c) in are.iter_mut().zip(aim).zip(b) {
        (*xr, *xi) = (xr.fmul(c), xi.fmul(c));
    }
}

/// `a /= b` for a self-adjoint `b`, two divisions as the reference.
pub(super) fn div_selfadj_fft(logn: u32, a: &mut [Fxr], b: &[Fxr]) {
    let hn = 1usize.wrapping_shl(logn.wrapping_sub(1));
    let (are, aim) = halves(a, hn);
    for ((xr, xi), &c) in are.iter_mut().zip(aim).zip(b) {
        (*xr, *xi) = (xr.fdiv(c), xi.fdiv(c));
    }
}

/// `d = 2^e / (a adj(a) + b adj(b))`, half size (self-adjoint).
#[expect(
    clippy::many_single_char_names,
    reason = "the reference's names, for review side by side"
)]
pub(super) fn invnorm_fft(logn: u32, d: &mut [Fxr], a: &[Fxr], b: &[Fxr], e: u32) {
    let hn = 1usize.wrapping_shl(logn.wrapping_sub(1));
    let r = Fxr::from_i32(1i32.wrapping_shl(e));
    let (are, aim) = a.split_at(hn.min(a.len()));
    let (bre, bim) = b.split_at(hn.min(b.len()));
    for (d, ((&ar, &ai), (&br, &bi))) in d
        .iter_mut()
        .zip(are.iter().zip(aim).zip(bre.iter().zip(bim)))
    {
        let z1 = ar.sqr().fadd(ai.sqr());
        let z2 = br.sqr().fadd(bi.sqr());
        *d = r.fdiv(z1.fadd(z2));
    }
}

/// `a = 2^e / a`.
pub(super) fn inv_mul2e_fft(logn: u32, a: &mut [Fxr], e: u32) {
    let hn = 1usize.wrapping_shl(logn.wrapping_sub(1));
    let (are, aim) = halves(a, hn);
    for (xr, xi) in are.iter_mut().zip(aim) {
        let (re, im) = (*xr, xi.fneg());
        let z = xr.sqr().fadd(xi.sqr());
        (*xr, *xi) = (re.mul2e(e).fdiv(z), im.mul2e(e).fdiv(z));
    }
}
