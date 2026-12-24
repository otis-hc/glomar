//! Polynomials in FFT form over [`Flr`], from the reference's portable
//! paths, operation for operation: a real polynomial of `n` keeps `n/2`
//! complex values, real parts in the low half, imaginary in the high.

use super::flr::Flr;
use super::gm::GM;
use crate::platform::buffer::blocks_mut;

fn at(f: &[Flr], i: usize) -> Flr {
    f.get(i).copied().unwrap_or_default()
}

fn put(f: &mut [Flr], i: usize, v: Flr) {
    if let Some(x) = f.get_mut(i) {
        *x = v;
    }
}

/// Root `k` of [`GM`].
fn root(k: usize) -> (Flr, Flr) {
    let bits = |i: usize| Flr::from_bits(GM.get(i).copied().unwrap_or(0));
    (
        bits(k.wrapping_mul(2)),
        bits(k.wrapping_mul(2).wrapping_add(1)),
    )
}

/// The reference's `flc_mul`.
pub(super) fn cmul(x_re: Flr, x_im: Flr, y_re: Flr, y_im: Flr) -> (Flr, Flr) {
    (
        x_re.fmul(y_re).fsub(x_im.fmul(y_im)),
        x_re.fmul(y_im).fadd(x_im.fmul(y_re)),
    )
}

const fn half_n(logn: u32) -> usize {
    1usize.wrapping_shl(logn.wrapping_sub(1))
}

/// Applies `op(s, x, y) -> (x', y')` to each pair `(j, j + block/2)` of
/// each block of `block` in the low half, `s` the block's root.
fn butterflies(
    f: &mut [Flr],
    hn: usize,
    block: usize,
    first_root: usize,
    count: usize,
    op: impl Fn((Flr, Flr), (Flr, Flr), (Flr, Flr)) -> ((Flr, Flr), (Flr, Flr)),
) {
    let (re, im) = f.split_at_mut(hn.min(f.len()));
    let half = block >> 1;
    let blocks = blocks_mut(re, block).zip(blocks_mut(im, block));
    for (k, (re, im)) in (first_root..first_root.wrapping_add(count)).zip(blocks) {
        let s = root(k);
        let (re_lo, re_hi) = re.split_at_mut(half.min(re.len()));
        let (im_lo, im_hi) = im.split_at_mut(half.min(im.len()));
        for ((xr, yr), (xi, yi)) in re_lo.iter_mut().zip(re_hi).zip(im_lo.iter_mut().zip(im_hi)) {
            let ((ar, ai), (br, bi)) = op(s, (*xr, *xi), (*yr, *yi));
            (*xr, *xi, *yr, *yi) = (ar, ai, br, bi);
        }
    }
}

pub(super) fn fft(logn: u32, f: &mut [Flr]) {
    let hn = half_n(logn);
    let mut t = hn;
    for lm in 1..logn {
        let m = 1usize.wrapping_shl(lm);
        butterflies(
            f,
            hn,
            t,
            m,
            m >> 1,
            |(s_re, s_im), (x_re, x_im), (y_re, y_im)| {
                let (z_re, z_im) = cmul(y_re, y_im, s_re, s_im);
                (
                    (x_re.fadd(z_re), x_im.fadd(z_im)),
                    (x_re.fsub(z_re), x_im.fsub(z_im)),
                )
            },
        );
        t >>= 1;
    }
}

pub(super) fn ifft(logn: u32, f: &mut [Flr]) {
    let hn = half_n(logn);
    let mut dt = 2usize;
    for lm in 1..logn {
        let hm = 1usize.wrapping_shl(logn.wrapping_sub(lm));
        butterflies(
            f,
            hn,
            dt,
            hm,
            hm >> 1,
            |(s_re, s_im), (x_re, x_im), (y_re, y_im)| {
                let sum = (x_re.fadd(y_re), x_im.fadd(y_im));
                let (d_re, d_im) = (x_re.fsub(y_re), x_im.fsub(y_im));
                (sum, cmul(d_re, d_im, s_re, s_im.fneg()))
            },
        );
        dt <<= 1;
    }
    let n = 1usize.wrapping_shl(logn);
    Flr::slice_div2e(f.get_mut(..n).unwrap_or_default(), logn.wrapping_sub(1));
}

pub(super) fn set_small(d: &mut [Flr], f: &[i8]) {
    for (d, &x) in d.iter_mut().zip(f) {
        *d = Flr::from_i32(i32::from(x));
    }
}

pub(super) fn add(a: &mut [Flr], b: &[Flr]) {
    for (a, &b) in a.iter_mut().zip(b) {
        *a = a.fadd(b);
    }
}

pub(super) fn sub(a: &mut [Flr], b: &[Flr]) {
    for (a, &b) in a.iter_mut().zip(b) {
        *a = a.fsub(b);
    }
}

pub(super) fn neg(a: &mut [Flr]) {
    for a in a {
        *a = a.fneg();
    }
}

pub(super) fn mulconst(a: &mut [Flr], x: Flr) {
    for a in a {
        *a = a.fmul(x);
    }
}

/// `(a, b)`'s complex halves, `hn` each.
fn complex_pairs<'a>(
    logn: u32,
    a: &'a mut [Flr],
    b: &'a [Flr],
) -> impl Iterator<Item = ((&'a mut Flr, &'a mut Flr), (Flr, Flr))> {
    let hn = half_n(logn);
    let (are, aim) = a.split_at_mut(hn.min(a.len()));
    let (bre, bim) = b.split_at(hn.min(b.len()));
    are.iter_mut()
        .zip(aim)
        .zip(bre.iter().copied().zip(bim.iter().copied()))
}

pub(super) fn mul_fft(logn: u32, a: &mut [Flr], b: &[Flr]) {
    for ((xr, xi), (yr, yi)) in complex_pairs(logn, a, b) {
        (*xr, *xi) = cmul(*xr, *xi, yr, yi);
    }
}

/// `a *= adj(b)`.
pub(super) fn muladj_fft(logn: u32, a: &mut [Flr], b: &[Flr]) {
    for ((xr, xi), (yr, yi)) in complex_pairs(logn, a, b) {
        (*xr, *xi) = cmul(*xr, *xi, yr, yi.fneg());
    }
}

/// `a *= adj(a)`, self-adjoint: the imaginary half becomes zero.
pub(super) fn mulownadj_fft(logn: u32, a: &mut [Flr]) {
    let hn = half_n(logn);
    let (re, im) = a.split_at_mut(hn.min(a.len()));
    for (r, i) in re.iter_mut().zip(im) {
        (*r, *i) = (r.square().fadd(i.square()), Flr::ZERO);
    }
}

/// LDL decomposition of the self-adjoint 2x2 Gram matrix: `g01` becomes
/// `l10 = adj(g01) / g00`, `g11` becomes `d11 = g11 - g01 adj(g01) / g00`.
pub(super) fn ldl_fft(logn: u32, g00: &[Flr], g01: &mut [Flr], g11: &mut [Flr]) {
    for ((g01_re, g01_im), (&g00_re, g11_re)) in
        complex_pairs_mut(logn, g01).zip(g00.iter().zip(g11.iter_mut()))
    {
        let inv_g00_re = Flr::ONE.fdiv(g00_re);
        let (mu_re, mu_im) = (g01_re.fmul(inv_g00_re), g01_im.fmul(inv_g00_re));
        let zo_re = mu_re.fmul(*g01_re).fadd(mu_im.fmul(*g01_im));
        *g11_re = g11_re.fsub(zo_re);
        (*g01_re, *g01_im) = (mu_re, mu_im.fneg());
    }
}

fn complex_pairs_mut(logn: u32, a: &mut [Flr]) -> impl Iterator<Item = (&mut Flr, &mut Flr)> {
    let hn = half_n(logn);
    let (re, im) = a.split_at_mut(hn.min(a.len()));
    re.iter_mut().zip(im)
}

/// `f = f0(X^2) + X f1(X^2)`, in FFT form: `f0`, `f1` of `n/2`.
pub(super) fn split_fft(logn: u32, f0: &mut [Flr], f1: &mut [Flr], f: &[Flr]) {
    if logn == 1 {
        put(f0, 0, at(f, 0));
        put(f1, 0, at(f, 1));
        return;
    }
    let hn = half_n(logn);
    let qn = hn >> 1;
    for i in 0..qn {
        let i2 = i.wrapping_mul(2);
        let (a_re, a_im) = (at(f, i2), at(f, i2.wrapping_add(hn)));
        let (b_re, b_im) = (
            at(f, i2.wrapping_add(1)),
            at(f, i2.wrapping_add(1).wrapping_add(hn)),
        );
        put(f0, i, a_re.fadd(b_re).half());
        put(f0, i.wrapping_add(qn), a_im.fadd(b_im).half());
        let (s_re, s_im) = root(i.wrapping_add(hn));
        let (u_re, u_im) = cmul(a_re.fsub(b_re), a_im.fsub(b_im), s_re, s_im.fneg());
        put(f1, i, u_re.half());
        put(f1, i.wrapping_add(qn), u_im.half());
    }
}

/// [`split_fft`] of a self-adjoint `f` (real FFT).
pub(super) fn split_selfadj_fft(logn: u32, f0: &mut [Flr], f1: &mut [Flr], f: &[Flr]) {
    if logn == 1 {
        put(f0, 0, at(f, 0));
        put(f1, 0, Flr::ZERO);
        return;
    }
    let hn = half_n(logn);
    let qn = hn >> 1;
    for i in 0..qn {
        let i2 = i.wrapping_mul(2);
        let (a_re, b_re) = (at(f, i2), at(f, i2.wrapping_add(1)));
        put(f0, i, a_re.fadd(b_re).half());
        put(f0, i.wrapping_add(qn), Flr::ZERO);
        let t_re = a_re.fsub(b_re).half();
        let (s_re, s_im) = root(i.wrapping_add(hn));
        put(f1, i, t_re.fmul(s_re));
        put(f1, i.wrapping_add(qn), t_re.fmul(s_im.fneg()));
    }
}

/// The inverse of [`split_fft`].
pub(super) fn merge_fft(logn: u32, f: &mut [Flr], f0: &[Flr], f1: &[Flr]) {
    if logn == 1 {
        put(f, 0, at(f0, 0));
        put(f, 1, at(f1, 0));
        return;
    }
    let hn = half_n(logn);
    let qn = hn >> 1;
    for i in 0..qn {
        let i2 = i.wrapping_mul(2);
        let (a_re, a_im) = (at(f0, i), at(f0, i.wrapping_add(qn)));
        let (s_re, s_im) = root(i.wrapping_add(hn));
        let (b_re, b_im) = cmul(at(f1, i), at(f1, i.wrapping_add(qn)), s_re, s_im);
        put(f, i2, a_re.fadd(b_re));
        put(f, i2.wrapping_add(hn), a_im.fadd(b_im));
        put(f, i2.wrapping_add(1), a_re.fsub(b_re));
        put(f, i2.wrapping_add(1).wrapping_add(hn), a_im.fsub(b_im));
    }
}
