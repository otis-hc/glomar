//! [`super::arith`]'s products and inversions with AVX2 (Intel Intrinsics
//! Guide), for every parameter set.
//!
//! Products scan the output: VPMADDWD multiplies a broadcast pair
//! `(f_2s, f_2s+1)` by pairs `(g_t, g_t-1)`, two terms into each 32-bit sum,
//! and eight registers of sums stay put while `s` runs. The exact sums are
//! folded mod `x^p - x - 1` and reduced once.
//!
//! The inversions are [`super::arith`]'s division steps sixteen coefficients
//! wide. `g / x` and `v x` are unaligned loads one coefficient off, so no
//! step shuffles, and each step works only on the coefficients that can
//! still be nonzero, a count that depends on the step number alone.

mod decode;
mod sort;

pub(super) use decode::decode_pairs;
pub(super) use sort::sort;

use super::arith::{Divsteps, Modulus, low_i16, negative_mask, nonzero_mask};
use super::{P_MAX, Poly};
use crate::platform::cpu;
use crate::platform::simd::arch::{
    __m256i, _mm256_add_epi8, _mm256_add_epi16, _mm256_add_epi32, _mm256_and_si256,
    _mm256_cmpgt_epi8, _mm256_cmpgt_epi16, _mm256_madd_epi16, _mm256_mulhi_epi16,
    _mm256_mulhi_epu16, _mm256_mullo_epi16, _mm256_packs_epi32, _mm256_permute4x64_epi64,
    _mm256_set1_epi8, _mm256_set1_epi16, _mm256_set1_epi32, _mm256_setzero_si256,
    _mm256_slli_epi32, _mm256_srai_epi16, _mm256_srai_epi32, _mm256_sub_epi8, _mm256_sub_epi16,
    _mm256_xor_si256,
};
use crate::platform::simd::{
    load_i16x16, load_i32x8, load_u8x32, opaque256, store_i16x16, store_i32x8, store_u8x32,
};

/// `q` and the constants of its 16-bit Montgomery and Barrett reductions.
#[derive(Clone, Copy, Default)]
pub(super) struct Lanes {
    q: i16,
    q12: i16,
    /// `q^-1 mod 2^16`.
    qinv: i16,
    /// `2^32 mod q`.
    r2: i16,
    /// `round(2^26 / q)`.
    barrett: i16,
}

impl Lanes {
    pub(super) fn new(q: Modulus) -> Self {
        let m = q.get();
        // Newton's iteration doubles the correct low bits; `m m = 1 mod 8`.
        let mut qinv = m;
        for _ in 0..4 {
            qinv = qinv.wrapping_mul(2u32.wrapping_sub(m.wrapping_mul(qinv)));
        }
        let (_, r) = q.divmod(1 << 16);
        let (_, r2) = q.divmod(r.wrapping_mul(r));
        let (barrett, _) = q.divmod((1 << 26) | (m >> 1));
        let lane = |x: u32| low_i16(x.cast_signed());
        Self {
            q: lane(m),
            q12: lane(m >> 1),
            qinv: lane(qinv),
            r2: lane(r2),
            barrett: lane(barrett),
        }
    }
}

/// Output blocks of eight sums held in registers at once.
const GROUP: usize = 8;
const WINDOW: usize = 8 * GROUP;
/// `g`'s pairs, with a window of zero pairs on either side.
const PAIRS_LEN: usize = WINDOW + P_MAX + 1 + WINDOW;
/// A product folded mod `x^p - x - 1`, and room for the last block's loads.
const FOLDED_LEN: usize = P_MAX + 16;
const P_ROUND: usize = P_MAX.next_multiple_of(16);

cpu::kernel! { NtruPrimeAvx2 =>
    /// `Rq_mult_small` into `f`, for `|f| <= q12` and `g` in `[-1, 2]`.
    pub(super) fn mult_q(p: usize, l: Lanes, f: &mut Poly, g: &Poly) {
        let sums = product(p, f, g);
        reduce(p, &sums, f, |x0, x1| reduce_q(x0, x1, &l));
    }
}

cpu::kernel! { NtruPrimeAvx2 =>
    /// `R3_mult` into `f`, for `f` in `[-1, 1]` and `g` in `[-1, 2]`.
    pub(super) fn mult_3(p: usize, f: &mut Poly, g: &Poly) {
        let sums = product(p, f, g);
        reduce(p, &sums, f, |x0, x1| {
            _mm256_permute4x64_epi64::<0xd8>(freeze_3(_mm256_packs_epi32(x0, x1)))
        });
    }
}

cpu::kernel! { NtruPrimeAvx2 =>
    /// `(3 a mod q) mod 3` of each coefficient, for `|a| <= q12`.
    pub(super) fn triple_mod3(l: Lanes, a: &mut Poly) {
        let mut padded = [0; P_ROUND];
        padded.get_mut(..P_MAX).unwrap_or_default().copy_from_slice(a);
        for block in padded.as_chunks_mut::<16>().0 {
            let tripled = _mm256_mullo_epi16(load_i16x16(block), _mm256_set1_epi16(3));
            *block = store_i16x16(freeze_3(freeze_q(tripled, &l)));
        }
        a.copy_from_slice(padded.get(..P_MAX).unwrap_or_default());
    }
}

cpu::kernel! { NtruPrimeAvx2 =>
    /// The division steps mod `q`, for `input` in `[-q12, q12]`.
    pub(super) fn divsteps_q(
        p: usize,
        l: Lanes,
        input: &Poly,
        r0: i16,
        freeze: impl Fn(i32) -> i16,
    ) -> Divsteps {
        divsteps_q_avx2(p, &l, input, r0, freeze)
    }
}

cpu::kernel! { NtruPrimeAvx2 =>
    /// The division steps mod 3, for `input` in `[-1, 1]`.
    pub(super) fn divsteps_3(p: usize, input: &Poly) -> Divsteps {
        divsteps_3_avx2(p, input)
    }
}

/// `f g` in `Z[x] / (x^p - x - 1)`, unreduced: the sums `sum f_i g_(k - i)`,
/// folded as they leave the registers. Exact in 32 bits, as each folded
/// coefficient is below `4 p q12 < 2^25`.
#[target_feature(enable = "avx2")]
fn product(p: usize, f: &Poly, g: &Poly) -> [i32; FOLDED_LEN] {
    let (f, g) = (
        f.get(..p).unwrap_or_default(),
        g.get(..p).unwrap_or_default(),
    );
    // `pairs[WINDOW + t] = (g_t, g_(t - 1))`, nonzero for `t` in `[0, p]`.
    let mut pairs = [0; PAIRS_LEN];
    let mut below = 0;
    for (pair, &g_t) in pairs.iter_mut().skip(WINDOW).zip(g.iter().chain([&0])) {
        *pair = pack(g_t, below);
        below = g_t;
    }
    // `(f_2s, f_2s+1)`, with `f_p = 0`.
    let (f_pairs, f_last) = f.as_chunks::<2>();
    let f_last = [f_last.first().copied().unwrap_or(0), 0];
    let f_count = p.wrapping_add(1) >> 1;

    let mut h = [0; FOLDED_LEN];
    let sums = p.wrapping_mul(2).wrapping_sub(1);
    for first in (0..sums).step_by(WINDOW) {
        // The pairs `s` with `k - 2s` in `[0, p]` for some `k` of the window.
        let low = first.saturating_sub(p) >> 1;
        let high = (first.wrapping_add(WINDOW - 1) >> 1)
            .wrapping_add(1)
            .min(f_count);
        // Pair `s` takes `g`'s window from `WINDOW + first - 2s`: the
        // highest `s` takes the lowest.
        let start = |s: usize| WINDOW.wrapping_add(first).wrapping_sub(s.wrapping_mul(2));
        let region = start(high.wrapping_sub(1))..start(low).wrapping_add(WINDOW);
        let Some(region) = pairs.get(region) else {
            continue;
        };
        let mut acc = [_mm256_setzero_si256(); GROUP];
        let windows = region.windows(WINDOW).step_by(2);
        for (window, s) in windows.zip((low..high).rev()) {
            let [f0, f1] = f_pairs.get(s).copied().unwrap_or(f_last);
            let f_pair = _mm256_set1_epi32(pack(f0, f1));
            for (acc, g_pairs) in acc.iter_mut().zip(window.as_chunks().0) {
                // Unfused: VNNI targets would make this VPDPWSSD, not in DOIT.
                let terms = opaque256(_mm256_madd_epi16(f_pair, load_i32x8(g_pairs)));
                *acc = _mm256_add_epi32(*acc, terms);
            }
        }
        for (k, acc) in (first..sums).step_by(8).zip(acc) {
            fold(&mut h, p, k, acc);
        }
    }
    h
}

/// `(lo, hi)` as one 32-bit lane, `lo` in its low half.
const fn pack(lo: i16, hi: i16) -> i32 {
    let ([b0, b1], [b2, b3]) = (lo.to_le_bytes(), hi.to_le_bytes());
    i32::from_le_bytes([b0, b1, b2, b3])
}

/// Adds the sums `c_k`, `k` from `k0`, to `h` mod `x^p - x - 1`:
/// `x^(p + m) = x^(m + 1) + x^m`.
#[target_feature(enable = "avx2")]
fn fold(h: &mut [i32; FOLDED_LEN], p: usize, k0: usize, sums: __m256i) {
    let mut add = |at: usize| {
        if let Some(chunk) = h.get_mut(at..).and_then(<[i32]>::first_chunk_mut) {
            *chunk = store_i32x8(_mm256_add_epi32(load_i32x8(chunk), sums));
        }
    };
    if k0.wrapping_add(8) <= p {
        add(k0);
    } else if let Some(m) = k0.checked_sub(p) {
        add(m);
        add(m.wrapping_add(1));
    } else {
        for (i, sum) in store_i32x8(sums).into_iter().enumerate() {
            let k = k0.wrapping_add(i);
            let targets = k
                .checked_sub(p)
                .map_or([Some(k), None], |m| [Some(m), Some(m.wrapping_add(1))]);
            for at in targets.into_iter().flatten() {
                if let Some(x) = h.get_mut(at) {
                    *x = x.wrapping_add(sum);
                }
            }
        }
    }
}

/// `h` reduced into `out`, sixteen coefficients at a time; `reduce` takes
/// the two halves' sums. Zeroes `out` past `p`, as the reference does.
#[target_feature(enable = "avx2")]
fn reduce(
    p: usize,
    h: &[i32; FOLDED_LEN],
    out: &mut Poly,
    reduce: impl Fn(__m256i, __m256i) -> __m256i,
) {
    let at = |i: usize| {
        h.get(i..)
            .and_then(<[i32]>::first_chunk)
            .map_or_else(|| _mm256_setzero_si256(), |x| load_i32x8(x))
    };
    let (used, rest) = out.split_at_mut(p.min(P_MAX));
    let (whole, tail) = used.as_chunks_mut::<16>();
    let block = |j: usize| store_i16x16(reduce(at(j << 4), at((j << 4) | 8)));
    for (j, chunk) in whole.iter_mut().enumerate() {
        *chunk = block(j);
    }
    for (t, x) in tail.iter_mut().zip(block(whole.len())) {
        *t = x;
    }
    rest.fill(0);
}

/// Sums below `q 2^15` mod `q`, in `[-q12, q12]`: Montgomery's reduction,
/// then a multiplication by `2^32` to undo its `2^-16`. VPACKSSDW saturates
/// nothing, as the sums are below `2^25`, and interleaves the halves'
/// 64-bit blocks, which VPERMQ puts back in order.
#[target_feature(enable = "avx2")]
fn reduce_q(x0: __m256i, x1: __m256i, l: &Lanes) -> __m256i {
    let low_half = |x| _mm256_srai_epi32::<16>(_mm256_slli_epi32::<16>(x));
    let low = _mm256_packs_epi32(low_half(x0), low_half(x1));
    let high = _mm256_packs_epi32(_mm256_srai_epi32::<16>(x0), _mm256_srai_epi32::<16>(x1));
    let t = _mm256_mullo_epi16(low, _mm256_set1_epi16(l.qinv));
    let scaled = _mm256_sub_epi16(high, _mm256_mulhi_epi16(t, _mm256_set1_epi16(l.q)));
    let x = fqmul(scaled, l.r2, l);
    _mm256_permute4x64_epi64::<0xd8>(freeze_q(x, l))
}

/// `a b 2^-16` mod `q`, in `(-q, q)`, for `|a b| < q 2^15`.
#[target_feature(enable = "avx2")]
fn fqmul(a: __m256i, b: i16, l: &Lanes) -> __m256i {
    let t = _mm256_mullo_epi16(a, _mm256_set1_epi16(b.wrapping_mul(l.qinv)));
    _mm256_sub_epi16(
        _mm256_mulhi_epi16(a, _mm256_set1_epi16(b)),
        _mm256_mulhi_epi16(t, _mm256_set1_epi16(l.q)),
    )
}

/// `x` mod `q`, in `[-q12, q12]`: `Fq_freeze`. The quotient is `x / q`
/// rounded, give or take one, as `|x V / 2^26 - x / q| <= 2^-12`; one `q`
/// either way corrects it.
#[target_feature(enable = "avx2")]
fn freeze_q(x: __m256i, l: &Lanes) -> __m256i {
    let estimate = _mm256_mulhi_epi16(x, _mm256_set1_epi16(l.barrett));
    let quotient = _mm256_srai_epi16::<10>(_mm256_add_epi16(estimate, _mm256_set1_epi16(1 << 9)));
    let q = _mm256_set1_epi16(l.q);
    let r = _mm256_sub_epi16(x, _mm256_mullo_epi16(quotient, q));
    let above = _mm256_cmpgt_epi16(r, _mm256_set1_epi16(l.q12));
    let r = _mm256_sub_epi16(r, _mm256_and_si256(above, q));
    let below = _mm256_cmpgt_epi16(_mm256_set1_epi16(l.q12.wrapping_neg()), r);
    _mm256_add_epi16(r, _mm256_and_si256(below, q))
}

/// `x` mod 3, in `{-1, 0, 1}`, for `|x| <= 6144`: `F3_freeze`. `y = x +
/// 6145` is in `[1, 2^15)`, where VPMULHUW by `21846 = (2^16 + 2) / 3` gives
/// `floor(y / 3)` exactly; the result is `(y mod 3) - 1`.
#[target_feature(enable = "avx2")]
fn freeze_3(x: __m256i) -> __m256i {
    let y = _mm256_add_epi16(x, _mm256_set1_epi16(6145));
    let quotient = _mm256_mulhi_epu16(y, _mm256_set1_epi16(21846));
    _mm256_sub_epi16(
        _mm256_add_epi16(x, _mm256_set1_epi16(6144)),
        _mm256_mullo_epi16(quotient, _mm256_set1_epi16(3)),
    )
}

/// Coefficient 0's index in the inversion's polynomials: `v x` reads the
/// zero below it.
const ZERO: usize = 16;
const DIVSTEPS_LEN: usize = ZERO + (P_MAX + 1).next_multiple_of(16) + 16;
/// As [`ZERO`] and [`DIVSTEPS_LEN`], for 32 coefficients a register.
const ZERO_3: usize = 32;
const DIVSTEPS_3_LEN: usize = ZERO_3 + (P_MAX + 1).next_multiple_of(32) + 32;

/// [`super::arith`]'s division steps mod `q`, `2p - 1` of them, sixteen
/// 16-bit coefficients a register.
///
/// `g` and `r` are updated with Montgomery products, so each step
/// also scales them by `2^-16`. That is harmless: `(g, r)` and `(f, v)` are
/// only ever scaled together, so `v / f0` comes out the same. They stay in
/// `(-2q, 2q)`; `f0` and `g0` are frozen before use.
///
/// After `k` steps, `v` and `r` have degree at most `k`, and `f` and `g`
/// have formal degrees adding up to `2p - 1 - k`. Past that, `f` may hold
/// stale coefficients, but only once `g` is zero, which multiplies them by
/// zero. So each step updates `min(p, 2p - 1 - k) + 1` coefficients of `f`
/// and `g` and `min(k, p) + 1` of `v` and `r`, rounded up to a register.
#[target_feature(enable = "avx2")]
fn divsteps_q_avx2(
    p: usize,
    lanes: &Lanes,
    input: &Poly,
    r0: i16,
    freeze: impl Fn(i32) -> i16,
) -> Divsteps {
    let mut polys = [[0; DIVSTEPS_LEN]; 4];
    let [fs, gs, vs, rs] = &mut polys;
    // f = x^p - x - 1 and g = input, both reversed.
    for (i, x) in fs.iter_mut().skip(ZERO).take(p.wrapping_add(1)).enumerate() {
        *x = if i == 0 {
            1
        } else if i.wrapping_add(1) >= p {
            -1
        } else {
            0
        };
    }
    for (x, &y) in gs.iter_mut().skip(ZERO).take(p).rev().zip(input) {
        *x = y;
    }
    if let Some(x) = rs.get_mut(ZERO) {
        *x = r0;
    }

    let mut delta = 1i32;
    for step in 0..p.wrapping_mul(2).wrapping_sub(1) {
        let first = |x: &[i16]| freeze(i32::from(x.get(ZERO).copied().unwrap_or(0)));
        let (f0, g0) = (first(fs), first(gs));
        let swap = negative_mask(delta.wrapping_neg()) & nonzero_mask(i32::from(g0));
        delta ^= i32::from(swap) & (delta ^ delta.wrapping_neg());
        delta = delta.wrapping_add(1);
        let flip = swap & (f0 ^ g0);
        let (f0, g0) = (f0 ^ flip, g0 ^ flip);
        if let Some(x) = fs.get_mut(ZERO) {
            *x = f0;
        }
        let swap = _mm256_set1_epi16(swap);
        // `f0 upper - g0 lower`.
        let combine = |upper: __m256i, lower: __m256i| {
            _mm256_sub_epi16(fqmul(upper, f0, lanes), fqmul(lower, g0, lanes))
        };
        let exchange = |a: &mut __m256i, b: &mut __m256i| exchange(a, b, swap);

        // g = (f0 g - g0 f) / x, upwards: each load is above every store.
        let live = p.wrapping_add(1).min(p.wrapping_mul(2).wrapping_sub(step));
        for i in (0..live).step_by(16) {
            let at = ZERO.wrapping_add(i);
            let above = at.wrapping_add(1);
            let (mut f, mut g) = (load(fs, above), load(gs, above));
            exchange(&mut f, &mut g);
            store(fs, above, f);
            store(gs, at, combine(g, f));
        }
        // v = v x and r = f0 r - g0 v, downwards: each load is below every
        // store.
        let live = step.min(p).wrapping_add(1);
        for i in (0..live).step_by(16).rev() {
            let at = ZERO.wrapping_add(i);
            let (mut v, mut r) = (load(vs, at.wrapping_sub(1)), load(rs, at));
            exchange(&mut v, &mut r);
            store(vs, at, v);
            store(rs, at, combine(r, v));
        }
    }

    let mut out = Divsteps {
        delta,
        f0: fs.get(ZERO).copied().unwrap_or(0),
        v: [0; P_MAX + 1],
    };
    for (o, &x) in out.v.iter_mut().zip(vs.iter().skip(ZERO)) {
        *o = x;
    }
    out
}

/// The division steps mod 3, as [`divsteps_q_avx2`] but 32 coefficients a
/// register, each an `i8` in `{-1, 0, 1}`. Scaling by `c` in `{-1, 0, 1}` is
/// `((x ^ s) - s) & n`, `s` and `n` the masks of `c < 0` and `c != 0`.
#[target_feature(enable = "avx2")]
fn divsteps_3_avx2(p: usize, input: &Poly) -> Divsteps {
    let mut polys = [[0u8; DIVSTEPS_3_LEN]; 4];
    let [fs, gs, vs, rs] = &mut polys;
    let byte = |x: i16| {
        let [low, _] = x.to_le_bytes();
        low
    };
    for (i, x) in fs
        .iter_mut()
        .skip(ZERO_3)
        .take(p.wrapping_add(1))
        .enumerate()
    {
        *x = byte(if i == 0 {
            1
        } else if i.wrapping_add(1) >= p {
            -1
        } else {
            0
        });
    }
    for (x, &y) in gs.iter_mut().skip(ZERO_3).take(p).rev().zip(input) {
        *x = byte(y);
    }
    if let Some(x) = rs.get_mut(ZERO_3) {
        *x = 1;
    }

    let mut delta = 1i32;
    for step in 0..p.wrapping_mul(2).wrapping_sub(1) {
        let (f0, g0) = (first_i16(fs), first_i16(gs));
        let swap = negative_mask(delta.wrapping_neg()) & nonzero_mask(i32::from(g0));
        delta ^= i32::from(swap) & (delta ^ delta.wrapping_neg());
        delta = delta.wrapping_add(1);
        let flip = swap & (f0 ^ g0);
        let (f0, g0) = (f0 ^ flip, g0 ^ flip);
        if let Some(x) = fs.get_mut(ZERO_3) {
            *x = byte(f0);
        }
        let swap = _mm256_set1_epi16(swap);
        let masks = |c: i16| {
            let [sign, _] = negative_mask(i32::from(c)).to_le_bytes();
            let [nonzero, _] = nonzero_mask(i32::from(c)).to_le_bytes();
            (
                _mm256_set1_epi8(sign.cast_signed()),
                _mm256_set1_epi8(nonzero.cast_signed()),
            )
        };
        let (f0, minus_g0) = (masks(f0), masks(g0.wrapping_neg()));
        let scale = |x: __m256i, (sign, nonzero): (__m256i, __m256i)| {
            _mm256_and_si256(_mm256_sub_epi8(_mm256_xor_si256(x, sign), sign), nonzero)
        };
        // `f0 upper - g0 lower`, in `[-2, 2]`, then mod 3.
        let combine = |upper: __m256i, lower: __m256i| {
            let x = _mm256_add_epi8(scale(upper, f0), scale(lower, minus_g0));
            let three = _mm256_set1_epi8(3);
            let above = _mm256_and_si256(_mm256_cmpgt_epi8(x, _mm256_set1_epi8(1)), three);
            let below = _mm256_and_si256(_mm256_cmpgt_epi8(_mm256_set1_epi8(-1), x), three);
            _mm256_add_epi8(_mm256_sub_epi8(x, above), below)
        };

        let live = p.wrapping_add(1).min(p.wrapping_mul(2).wrapping_sub(step));
        for i in (0..live).step_by(32) {
            let at = ZERO_3.wrapping_add(i);
            let above = at.wrapping_add(1);
            let (mut f, mut g) = (load_bytes(fs, above), load_bytes(gs, above));
            exchange(&mut f, &mut g, swap);
            store_bytes(fs, above, f);
            store_bytes(gs, at, combine(g, f));
        }
        let live = step.min(p).wrapping_add(1);
        for i in (0..live).step_by(32).rev() {
            let at = ZERO_3.wrapping_add(i);
            let (mut v, mut r) = (load_bytes(vs, at.wrapping_sub(1)), load_bytes(rs, at));
            exchange(&mut v, &mut r, swap);
            store_bytes(vs, at, v);
            store_bytes(rs, at, combine(r, v));
        }
    }

    let mut out = Divsteps {
        delta,
        f0: first_i16(fs),
        v: [0; P_MAX + 1],
    };
    for (o, &x) in out.v.iter_mut().zip(vs.iter().skip(ZERO_3)) {
        *o = i16::from(x.cast_signed());
    }
    out
}

fn first_i16(x: &[u8]) -> i16 {
    i16::from(x.get(ZERO_3).copied().unwrap_or(0).cast_signed())
}

/// Swaps `a` and `b` where `swap` is all ones.
#[target_feature(enable = "avx2")]
fn exchange(a: &mut __m256i, b: &mut __m256i, swap: __m256i) {
    let diff = _mm256_and_si256(_mm256_xor_si256(*a, *b), swap);
    *a = _mm256_xor_si256(*a, diff);
    *b = _mm256_xor_si256(*b, diff);
}

#[target_feature(enable = "avx2")]
fn load_bytes(x: &[u8], at: usize) -> __m256i {
    x.get(at..)
        .and_then(<[u8]>::first_chunk)
        .map_or_else(|| _mm256_setzero_si256(), |x| load_u8x32(x))
}

#[target_feature(enable = "avx2")]
fn store_bytes(x: &mut [u8], at: usize, v: __m256i) {
    if let Some(chunk) = x.get_mut(at..).and_then(<[u8]>::first_chunk_mut) {
        *chunk = store_u8x32(v);
    }
}

#[target_feature(enable = "avx2")]
fn load(x: &[i16], at: usize) -> __m256i {
    x.get(at..)
        .and_then(<[i16]>::first_chunk)
        .map_or_else(|| _mm256_setzero_si256(), |x| load_i16x16(x))
}

#[target_feature(enable = "avx2")]
fn store(x: &mut [i16], at: usize, v: __m256i) {
    if let Some(chunk) = x.get_mut(at..).and_then(<[i16]>::first_chunk_mut) {
        *chunk = store_i16x16(v);
    }
}
