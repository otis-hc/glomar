//! The discrete Gaussian sampler and fast Fourier sampling, from the
//! reference's `sampler.rs` (portable path).
//!
//! Two branches are on secret-derived values, as in the reference: the
//! Bernoulli test compares random bytes with `z` and stops at the first
//! difference, whose position is independent of `z` (the bytes are
//! uniform); and the sampler retries until a draw is accepted, with a
//! probability scaled by `sigma_min / sigma` so that it is independent of
//! the centre and of `sigma` (Howe et al., "Isochronous Gaussian
//! Sampling"). Both are declassified.

use super::super::Prng;
use super::fft::{self, cmul};
use super::flr::Flr;
use crate::platform::ct::Choice;

/// `1 / (2 sigma0^2)`, `sigma0 = 1.8205`.
const INV_2SQRSIGMA0: Flr = Flr::constant(5_435_486_223_186_882, -55);
const LOG2: Flr = Flr::constant(6_243_314_768_165_359, -53);
const INV_LOG2: Flr = Flr::constant(6_497_320_848_556_798, -52);

/// `(1 / sigma, sigma_min)` at the top level.
const fn sigmas(logn: u32) -> (Flr, Flr) {
    if logn == 10 {
        (
            Flr::constant(6_846_791_885_593_314, -60),
            Flr::constant(5_846_934_829_975_396, -52),
        )
    } else {
        (
            Flr::constant(6_956_347_512_113_097, -60),
            Flr::constant(5_754_851_361_258_101, -52),
        )
    }
}

/// The half-Gaussian's reverse cumulative table, 72 bits per entry as
/// three 24-bit words, high first.
const GAUSS0: [[u32; 3]; 18] = [
    [1_375_468_055, 6_936_092, 9_176_346],
    [711_562_636, 1_023_934, 15_582_455],
    [289_335_016, 4_826_132, 14_746_371],
    [90_749_601, 12_313_548, 10_843_417],
    [21_676_598, 5_732_767, 9_419_414],
    [3_908_963, 11_171_514, 6_206_010],
    [529_006, 11_146_683, 11_891_888],
    [53_503, 15_610_582, 11_661_180],
    [4_032, 7_095_613, 11_671_091],
    [225, 16_701_698, 407_118],
    [9, 6_787_688, 1_638_204],
    [0, 4_870_085, 8_687_822],
    [0, 111_406, 13_946_073],
    [0, 1_887, 12_017_202],
    [0, 23, 11_452_285],
    [0, 0, 3_689_579],
    [0, 0, 25_354],
    [0, 0, 129],
];

const fn lo32(x: u64) -> u32 {
    let [b0, b1, b2, b3, ..] = x.to_le_bytes();
    u32::from_le_bytes([b0, b1, b2, b3])
}

pub(super) struct Sampler {
    rng: Prng,
    logn: u32,
}

impl Sampler {
    pub(super) const fn new(rng: Prng, logn: u32) -> Self {
        Self { rng, logn }
    }

    pub(super) fn bytes(&mut self, out: &mut [u8]) {
        self.rng.bytes(out);
    }

    /// A draw from the half-Gaussian of `sigma0` and a sign bit.
    fn gaussian0(&mut self) -> (i32, i32) {
        let lo = self.rng.next_u64();
        let hi = u32::from(self.rng.next_u16());
        let b = (lo32(lo) & 1).cast_signed();
        let v0 = (lo32(lo) >> 1) & 0x00ff_ffff;
        let v1 = lo32(lo >> 25) & 0x00ff_ffff;
        let v2 = lo32(lo >> 49) | hi << 15;
        let z = GAUSS0.iter().fold(0u32, |z, &[w2, w1, w0]| {
            let cc = v0.wrapping_sub(w0) >> 31;
            let cc = v1.wrapping_sub(w1).wrapping_sub(cc) >> 31;
            let cc = v2.wrapping_sub(w2).wrapping_sub(cc) >> 31;
            z.wrapping_add(cc)
        });
        (z.cast_signed(), b)
    }

    /// A Bernoulli draw with probability `ccs exp(-x)`, `x >= 0`.
    #[expect(
        clippy::many_single_char_names,
        reason = "the reference's names, for review side by side"
    )]
    fn ber_exp(&mut self, x: Flr, ccs: Flr) -> Choice {
        let s = x.fmul(INV_LOG2).trunc();
        let r = x.fsub(Flr::from_i64(s).fmul(LOG2));
        // s > 63 saturates to 63: exp(-x) is then below 2^-63 anyway.
        let [b0, b1, b2, b3, ..] = s.to_le_bytes();
        let sw = u32::from_le_bytes([b0, b1, b2, b3]);
        let s = (sw | (63u32.wrapping_sub(sw) >> 16)) & 63;
        let z = (r.expm_p63(ccs) << 1).wrapping_sub(1).wrapping_shr(s);
        for bz in z.to_be_bytes() {
            let w = self.rng.next_u8();
            if !Choice::equal(w, bz).declassify() {
                let [_, borrow] = u16::from(w).wrapping_sub(u16::from(bz)).to_le_bytes();
                return Choice::from_bit(borrow >> 7);
            }
        }
        Choice::from_bit(0)
    }

    /// An integer from the discrete Gaussian of centre `mu` and
    /// deviation `1 / isigma`.
    #[expect(
        clippy::many_single_char_names,
        reason = "the reference's names, for review side by side"
    )]
    pub(super) fn next(&mut self, mu: Flr, isigma: Flr) -> i32 {
        let s = mu.floor();
        let r = mu.fsub(Flr::from_i64(s));
        let [b0, b1, b2, b3, ..] = s.to_le_bytes();
        let s = i32::from_le_bytes([b0, b1, b2, b3]);
        let dss = isigma.square().half();
        let ccs = isigma.fmul(sigmas(self.logn).1);
        loop {
            let (z0, b) = self.gaussian0();
            let z = b.wrapping_add(b.wrapping_shl(1).wrapping_sub(1).wrapping_mul(z0));
            let x = Flr::from_i32(z).fsub(r).square().fmul(dss);
            let x = x.fsub(Flr::from_i32(z0.wrapping_mul(z0)).fmul(INV_2SQRSIGMA0));
            if self.ber_exp(x, ccs).declassify() {
                return s.wrapping_add(z);
            }
        }
    }

    /// Fast Fourier sampling of `(t0, t1)` against the Gram matrix
    /// `(g00, g01, g11)` (all FFT form, consumed); `tmp` holds `7n`.
    pub(super) fn ffsamp(
        &mut self,
        t0: &mut [Flr],
        t1: &mut [Flr],
        g00: &mut [Flr],
        g01: &mut [Flr],
        g11: &mut [Flr],
        tmp: &mut [Flr],
    ) {
        self.ffsamp_inner(self.logn, t0, t1, g00, g01, g11, tmp);
    }

    #[expect(clippy::too_many_arguments, reason = "the reference's recursion")]
    fn ffsamp_inner(
        &mut self,
        logn: u32,
        t0: &mut [Flr],
        t1: &mut [Flr],
        g00: &mut [Flr],
        g01: &mut [Flr],
        g11: &mut [Flr],
        tmp: &mut [Flr],
    ) {
        let isigma = sigmas(self.logn).0;
        if logn == 1 {
            let at = |f: &[Flr], i: usize| f.get(i).copied().unwrap_or_default();
            let (g00_re, g01_re, g01_im, g11_re) = (at(g00, 0), at(g01, 0), at(g01, 1), at(g11, 0));
            let inv_g00_re = Flr::ONE.fdiv(g00_re);
            let (mu_re, mu_im) = (g01_re.fmul(inv_g00_re), g01_im.fmul(inv_g00_re));
            let zo_re = mu_re.fmul(g01_re).fadd(mu_im.fmul(g01_im));
            let (l01_re, l01_im) = (mu_re, mu_im.fneg());
            let d11_re = g11_re.fsub(zo_re);
            let (w0, w1) = (at(t1, 0), at(t1, 1));
            let leaf = d11_re.sqrt().fmul(isigma);
            let y0 = Flr::from_i32(self.next(w0, leaf));
            let y1 = Flr::from_i32(self.next(w1, leaf));
            let (b_re, b_im) = cmul(w0.fsub(y0), w1.fsub(y1), l01_re, l01_im);
            let (x0, x1) = (at(t0, 0).fadd(b_re), at(t0, 1).fadd(b_im));
            if let [t1_0, t1_1, ..] = t1 {
                (*t1_0, *t1_1) = (y0, y1);
            }
            let leaf = g00_re.sqrt().fmul(isigma);
            let z0 = Flr::from_i32(self.next(x0, leaf));
            let z1 = Flr::from_i32(self.next(x1, leaf));
            if let [t0_0, t0_1, ..] = t0 {
                (*t0_0, *t0_1) = (z0, z1);
            }
            return;
        }

        let n = 1usize.wrapping_shl(logn);
        let hn = n >> 1;
        let logn_child = logn.wrapping_sub(1);
        // LDL; split d00 (in g00) and d11 (in g11) into their halves.
        fft::ldl_fft(logn, g00, g01, g11);
        for g in [&mut *g00, &mut *g11] {
            let (w0, w1) = tmp.split_at_mut(hn.min(tmp.len()));
            fft::split_selfadj_fft(logn, w0, w1, g);
            let (lo, hi) = g.split_at_mut(hn.min(g.len()));
            crate::platform::array::copy(lo, w0);
            crate::platform::array::copy(hi, w1.get(..hn).unwrap_or_default());
        }
        // l10 to tmp; g01 takes the two d00 halves' first parts.
        crate::platform::array::copy(
            tmp.get_mut(..n).unwrap_or_default(),
            g01.get(..n).unwrap_or_default(),
        );
        {
            let (g01_lo, g01_hi) = g01.split_at_mut(hn.min(g01.len()));
            crate::platform::array::copy(g01_lo, g00.get(..hn).unwrap_or_default());
            crate::platform::array::copy(g01_hi, g11.get(..hn).unwrap_or_default());
        }
        let (left_00, left_01) = g00.split_at_mut(hn.min(g00.len()));
        let (right_00, right_01) = g11.split_at_mut(hn.min(g11.len()));
        let (left_11, right_11) = g01.split_at_mut(hn.min(g01.len()));

        // Right child: t1.
        {
            let rest = tmp.get_mut(n..).unwrap_or_default();
            let (w0, rest) = rest.split_at_mut(hn.min(rest.len()));
            let (w1, rest) = rest.split_at_mut(hn.min(rest.len()));
            fft::split_fft(logn, w0, w1, t1);
            self.ffsamp_inner(logn_child, w0, w1, right_00, right_01, right_11, rest);
            fft::merge_fft(logn, rest, w0, w1);
        }
        // t0 += (t1 - z1) l10; t1 = z1.
        {
            let (l10, rest) = tmp.split_at_mut(n.min(tmp.len()));
            let (w, z1) = rest.split_at_mut(n.min(rest.len()));
            crate::platform::array::copy(w, t1.get(..n).unwrap_or_default());
            fft::sub(w, z1);
            crate::platform::array::copy(
                t1.get_mut(..n).unwrap_or_default(),
                z1.get(..n).unwrap_or_default(),
            );
            fft::mul_fft(logn, l10, w);
            fft::add(t0.get_mut(..n).unwrap_or_default(), l10);
        }
        // Left child: t0.
        {
            let (w0, rest) = tmp.split_at_mut(hn.min(tmp.len()));
            let (w1, rest) = rest.split_at_mut(hn.min(rest.len()));
            fft::split_fft(logn, w0, w1, t0);
            self.ffsamp_inner(logn_child, w0, w1, left_00, left_01, left_11, rest);
            fft::merge_fft(logn, t0, w0, w1);
        }
    }
}
