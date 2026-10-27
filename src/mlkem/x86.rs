//! The NTT, its inverse, the base case products and the transpose with AVX2
//! (Intel Intrinsics Guide): [`super::soft`]'s steps, a polynomial row per
//! register, the same arithmetic lane by lane.

use super::poly::{
    GAMMA_ROWS, INVERSE_LANE_ZETAS, N, NTT_LANE_ZETAS, Poly, Q, QINV, Row, SPLAT_ZETAS,
};
use crate::platform::cpu;
use crate::platform::simd::arch::{
    __m256i, _mm256_add_epi16, _mm256_add_epi32, _mm256_madd_epi16, _mm256_mulhi_epi16,
    _mm256_mullo_epi16, _mm256_packs_epi32, _mm256_permute2x128_si256, _mm256_set1_epi16,
    _mm256_setzero_si256, _mm256_slli_epi32, _mm256_srai_epi16, _mm256_srai_epi32,
    _mm256_sub_epi16, _mm256_unpackhi_epi16, _mm256_unpackhi_epi32, _mm256_unpackhi_epi64,
    _mm256_unpacklo_epi16, _mm256_unpacklo_epi32, _mm256_unpacklo_epi64,
};
use crate::platform::simd::{load_i16x16, store_i16x16};
use crate::platform::zeroize::overwrite;

type Rows = [__m256i; 16];

pub(super) fn ntt(_: cpu::MlKemAvx2, f: &mut Poly) {
    #[allow(unsafe_code, reason = "calls an AVX2 function")]
    // SAFETY: the token proves AVX2 is available.
    unsafe {
        ntt_avx2(f);
    }
}

pub(super) fn inverse_ntt(_: cpu::MlKemAvx2, f: &mut Poly) {
    #[allow(unsafe_code, reason = "calls an AVX2 function")]
    // SAFETY: the token proves AVX2 is available.
    unsafe {
        inverse_ntt_avx2(f);
    }
}

pub(super) fn transpose(_: cpu::MlKemAvx2, f: &mut Poly) {
    #[allow(unsafe_code, reason = "calls an AVX2 function")]
    // SAFETY: the token proves AVX2 is available.
    unsafe {
        transpose_avx2(f);
    }
}

pub(super) fn inner_product(_: cpu::MlKemAvx2, a: &[Poly], b: &[Poly]) -> Poly {
    #[allow(unsafe_code, reason = "calls an AVX2 function")]
    // SAFETY: the token proves AVX2 is available.
    unsafe {
        inner_product_avx2(a, b)
    }
}

#[target_feature(enable = "avx2")]
fn ntt_avx2(f: &mut Poly) {
    let mut r = load(f);
    ntt_layer::<8>(&mut r, &SPLAT_ZETAS[..1]);
    ntt_layer::<4>(&mut r, &SPLAT_ZETAS[1..3]);
    ntt_layer::<2>(&mut r, &SPLAT_ZETAS[3..7]);
    ntt_layer::<1>(&mut r, &SPLAT_ZETAS[7..]);
    transpose16(&mut r);
    ntt_layer::<8>(&mut r, &NTT_LANE_ZETAS[..1]);
    ntt_layer::<4>(&mut r, &NTT_LANE_ZETAS[1..3]);
    ntt_layer::<2>(&mut r, &NTT_LANE_ZETAS[3..]);
    for row in &mut r {
        *row = barrett_reduce(*row);
    }
    store(&r, f);
    overwrite(&mut r, [_mm256_setzero_si256(); 16]);
}

#[target_feature(enable = "avx2")]
fn inverse_ntt_avx2(f: &mut Poly) {
    let mut r = load(f);
    inverse_ntt_layer::<2>(&mut r, INVERSE_LANE_ZETAS[..4].iter());
    inverse_ntt_layer::<4>(&mut r, INVERSE_LANE_ZETAS[4..6].iter());
    inverse_ntt_layer::<8>(&mut r, INVERSE_LANE_ZETAS[6..].iter());
    transpose16(&mut r);
    inverse_ntt_layer::<1>(&mut r, SPLAT_ZETAS[7..].iter().rev());
    inverse_ntt_layer::<2>(&mut r, SPLAT_ZETAS[3..7].iter().rev());
    inverse_ntt_layer::<4>(&mut r, SPLAT_ZETAS[1..3].iter().rev());
    inverse_ntt_layer::<8>(&mut r, SPLAT_ZETAS[..1].iter());
    // R^2 / 128 mod q.
    let f_scale = _mm256_set1_epi16(1441);
    for row in &mut r {
        *row = fqmul(*row, f_scale);
    }
    store(&r, f);
    overwrite(&mut r, [_mm256_setzero_si256(); 16]);
}

#[target_feature(enable = "avx2")]
fn transpose_avx2(f: &mut Poly) {
    let mut r = load(f);
    transpose16(&mut r);
    store(&r, f);
    overwrite(&mut r, [_mm256_setzero_si256(); 16]);
}

/// Each output row pair `2j`, `2j + 1` summed over `k` in four registers of
/// 32-bit lanes: VPMADDWD on the row pairs interleaved by VPUNPCKLWD and
/// VPUNPCKHWD gives `a0 b0 + a1 b1 γ` and `a0 b1 + a1 b0` at once.
#[target_feature(enable = "avx2")]
fn inner_product_avx2(a: &[Poly], b: &[Poly]) -> Poly {
    let row_pair = |f: &Poly, j: usize| {
        let pair = f.as_chunks::<16>().0.as_chunks::<2>().0.get(j);
        pair.map_or_else(
            || [_mm256_setzero_si256(); 2],
            |[f0, f1]| [load_i16x16(f0), load_i16x16(f1)],
        )
    };
    let mut f = [0; N];
    let pairs = f.as_chunks_mut::<16>().0.as_chunks_mut::<2>().0;
    for (j, (out, gamma)) in pairs.iter_mut().zip(&GAMMA_ROWS).enumerate() {
        let gamma = load_i16x16(gamma);
        let mut acc = [_mm256_setzero_si256(); 4];
        for (a, b) in a.iter().zip(b) {
            let ([a0, a1], [b0, b1]) = (row_pair(a, j), row_pair(b, j));
            let b1_gamma = fqmul(b1, gamma);
            let (a_lo, a_hi) = (_mm256_unpacklo_epi16(a0, a1), _mm256_unpackhi_epi16(a0, a1));
            let [c0_lo, c0_hi, c1_lo, c1_hi] = &mut acc;
            let products = [
                (c0_lo, a_lo, _mm256_unpacklo_epi16(b0, b1_gamma)),
                (c0_hi, a_hi, _mm256_unpackhi_epi16(b0, b1_gamma)),
                (c1_lo, a_lo, _mm256_unpacklo_epi16(b1, b0)),
                (c1_hi, a_hi, _mm256_unpackhi_epi16(b1, b0)),
            ];
            for (c, x, y) in products {
                *c = _mm256_add_epi32(*c, _mm256_madd_epi16(x, y));
            }
        }
        let [c0_lo, c0_hi, c1_lo, c1_hi] = acc;
        let [out0, out1] = out;
        *out0 = store_i16x16(montgomery_reduce(c0_lo, c0_hi));
        *out1 = store_i16x16(montgomery_reduce(c1_lo, c1_hi));
    }
    f
}

/// Cooley-Tukey butterflies between rows `D` apart, a zeta row per block.
#[target_feature(enable = "avx2")]
fn ntt_layer<const D: usize>(r: &mut Rows, zetas: &[Row]) {
    for ([lo, hi], zeta) in blocks::<D>(r).zip(zetas) {
        let zeta = load_i16x16(zeta);
        for (a, b) in lo.iter_mut().zip(hi) {
            let t = fqmul(*b, zeta);
            *b = _mm256_sub_epi16(*a, t);
            *a = _mm256_add_epi16(*a, t);
        }
    }
}

/// Gentleman-Sande butterflies between rows `D` apart, a zeta row per block.
#[target_feature(enable = "avx2")]
fn inverse_ntt_layer<'a, const D: usize>(r: &mut Rows, zetas: impl Iterator<Item = &'a Row>) {
    for ([lo, hi], zeta) in blocks::<D>(r).zip(zetas) {
        let zeta = load_i16x16(zeta);
        for (a, b) in lo.iter_mut().zip(hi) {
            let t = *a;
            *a = barrett_reduce(_mm256_add_epi16(t, *b));
            *b = fqmul(_mm256_sub_epi16(*b, t), zeta);
        }
    }
}

/// The rows in blocks of `2D`, each split into halves.
fn blocks<const D: usize>(r: &mut Rows) -> impl Iterator<Item = &mut [[__m256i; D]; 2]> {
    r.as_chunks_mut::<D>().0.as_chunks_mut::<2>().0.iter_mut()
}

/// In-lane unpacks transpose the 8 x 8 blocks of rows 0-7 and of rows 8-15,
/// both 128-bit lanes at once; VPERM2I128 then swaps the off-diagonal
/// blocks' halves into place.
#[target_feature(enable = "avx2")]
fn transpose16(r: &mut Rows) {
    let (top, bottom) = r.split_at_mut(8);
    let t = transpose8x2(top);
    let u = transpose8x2(bottom);
    for (((low, high), t), u) in top.iter_mut().zip(bottom).zip(t).zip(u) {
        *low = _mm256_permute2x128_si256::<0x20>(t, u);
        *high = _mm256_permute2x128_si256::<0x31>(t, u);
    }
}

/// The 8 x 8 transpose of the eight `rows` in each 128-bit lane: rows
/// interleaved by 16, 32, then 64 bits.
#[target_feature(enable = "avx2")]
fn transpose8x2(rows: &[__m256i]) -> [__m256i; 8] {
    let row = |i: usize| {
        rows.get(i)
            .copied()
            .unwrap_or_else(|| _mm256_setzero_si256())
    };
    let (lo16, hi16) = (_mm256_unpacklo_epi16, _mm256_unpackhi_epi16);
    let (lo32, hi32) = (_mm256_unpacklo_epi32, _mm256_unpackhi_epi32);
    let (lo64, hi64) = (_mm256_unpacklo_epi64, _mm256_unpackhi_epi64);
    let b = [
        lo16(row(0), row(1)),
        hi16(row(0), row(1)),
        lo16(row(2), row(3)),
        hi16(row(2), row(3)),
        lo16(row(4), row(5)),
        hi16(row(4), row(5)),
        lo16(row(6), row(7)),
        hi16(row(6), row(7)),
    ];
    let [b0, b1, b2, b3, b4, b5, b6, b7] = b;
    let c = [
        lo32(b0, b2),
        hi32(b0, b2),
        lo32(b1, b3),
        hi32(b1, b3),
        lo32(b4, b6),
        hi32(b4, b6),
        lo32(b5, b7),
        hi32(b5, b7),
    ];
    let [c0, c1, c2, c3, c4, c5, c6, c7] = c;
    [
        lo64(c0, c4),
        hi64(c0, c4),
        lo64(c1, c5),
        hi64(c1, c5),
        lo64(c2, c6),
        hi64(c2, c6),
        lo64(c3, c7),
        hi64(c3, c7),
    ]
}

/// [`super::poly::fqmul`]: `t` from `b q^-1`, which folds for a constant `b`.
#[target_feature(enable = "avx2")]
fn fqmul(a: __m256i, b: __m256i) -> __m256i {
    let t = _mm256_mullo_epi16(a, _mm256_mullo_epi16(b, _mm256_set1_epi16(QINV)));
    _mm256_sub_epi16(
        _mm256_mulhi_epi16(a, b),
        _mm256_mulhi_epi16(t, _mm256_set1_epi16(Q)),
    )
}

/// [`super::poly::barrett_reduce`].
#[target_feature(enable = "avx2")]
fn barrett_reduce(a: __m256i) -> __m256i {
    let high = _mm256_mulhi_epi16(a, _mm256_set1_epi16(20159));
    let quotient = _mm256_srai_epi16::<10>(_mm256_add_epi16(high, _mm256_set1_epi16(1 << 9)));
    _mm256_sub_epi16(a, _mm256_mullo_epi16(quotient, _mm256_set1_epi16(Q)))
}

/// [`super::poly::montgomery_reduce`] of the 32-bit lanes of `lo` and `hi`,
/// from the VPUNPCKLWD and VPUNPCKHWD halves of a row: VPACKSSDW restores
/// the row's order, and saturates nothing, as each half fits in 16 bits.
#[target_feature(enable = "avx2")]
fn montgomery_reduce(lo: __m256i, hi: __m256i) -> __m256i {
    let low_half = |x| _mm256_srai_epi32::<16>(_mm256_slli_epi32::<16>(x));
    let low = _mm256_packs_epi32(low_half(lo), low_half(hi));
    let high = _mm256_packs_epi32(_mm256_srai_epi32::<16>(lo), _mm256_srai_epi32::<16>(hi));
    let t = _mm256_mullo_epi16(low, _mm256_set1_epi16(QINV));
    _mm256_sub_epi16(high, _mm256_mulhi_epi16(t, _mm256_set1_epi16(Q)))
}

#[target_feature(enable = "avx2")]
fn load(f: &Poly) -> Rows {
    let mut r = [_mm256_setzero_si256(); 16];
    for (r, row) in r.iter_mut().zip(f.as_chunks::<16>().0) {
        *r = load_i16x16(row);
    }
    r
}

#[target_feature(enable = "avx2")]
fn store(r: &Rows, f: &mut Poly) {
    for (row, &r) in f.as_chunks_mut::<16>().0.iter_mut().zip(r) {
        *row = store_i16x16(r);
    }
}
