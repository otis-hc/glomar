//! The NTT, its inverse, the base case products and the transpose with AVX2
//! (Intel Intrinsics Guide): [`super::soft`]'s steps, a polynomial row per
//! register, the same arithmetic lane by lane.

use super::poly::{
    GAMMA_ROWS, INVERSE_LANE_ZETAS, N, NTT_LANE_ZETAS, Poly, Q, QINV, Row, SPLAT_ZETAS,
};
use crate::keccak::sponge::RATE_128;
use crate::platform::array::copy;
use crate::platform::cpu;
use crate::platform::simd::arch::{
    __m256i, _mm256_add_epi16, _mm256_add_epi32, _mm256_and_si256, _mm256_blend_epi16,
    _mm256_cmpgt_epi16, _mm256_madd_epi16, _mm256_movemask_epi8, _mm256_mulhi_epi16,
    _mm256_mullo_epi16, _mm256_packs_epi16, _mm256_packs_epi32, _mm256_permute2x128_si256,
    _mm256_permute4x64_epi64, _mm256_set1_epi16, _mm256_setzero_si256, _mm256_shuffle_epi8,
    _mm256_slli_epi32, _mm256_srai_epi16, _mm256_srai_epi32, _mm256_srli_epi16, _mm256_sub_epi16,
    _mm256_unpackhi_epi16, _mm256_unpackhi_epi32, _mm256_unpackhi_epi64, _mm256_unpacklo_epi16,
    _mm256_unpacklo_epi32, _mm256_unpacklo_epi64,
};
use crate::platform::simd::{load_i16x16, load_u8x32, load256, opaque256, store_i16x16};
use crate::platform::zeroize::overwrite;

type Rows = [__m256i; 16];

cpu::kernel! { MlKemAvx2 =>
    pub(super) fn ntt(f: &mut Poly) {
        ntt_avx2(f);
    }
}

cpu::kernel! { MlKemAvx2 =>
    pub(super) fn inverse_ntt(f: &mut Poly) {
        inverse_ntt_avx2(f);
    }
}

cpu::kernel! { MlKemAvx2 =>
    pub(super) fn transpose(f: &mut Poly) {
        transpose_avx2(f);
    }
}

cpu::kernel! { MlKemAvx2 =>
    pub(super) fn inner_product(a: &[Poly], b: &[Poly]) -> Poly {
        inner_product_avx2(a, b)
    }
}

cpu::kernel! { MlKemAvx2 =>
    pub(super) fn sample_ntt(f: &mut Poly, filled: usize, bytes: &[u8; RATE_128]) -> usize {
        sample_ntt_avx2(f, filled, bytes)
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
    for (j, (out, gamma)) in (0..GAMMA_ROWS.len()).zip(pairs.iter_mut().zip(&GAMMA_ROWS)) {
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
            // Unfused: VNNI targets would make this one VPDPWSSD.
            for (c, x, y) in products {
                *c = _mm256_add_epi32(*c, opaque256(_mm256_madd_epi16(x, y)));
            }
        }
        let [c0_lo, c0_hi, c1_lo, c1_hi] = acc;
        let [out0, out1] = out;
        *out0 = store_i16x16(montgomery_reduce(c0_lo, c0_hi));
        *out1 = store_i16x16(montgomery_reduce(c1_lo, c1_hi));
    }
    f
}

/// [`super::soft::sample_ntt`], sixteen candidates from each 24 bytes:
/// VPSHUFB spreads each 128-bit lane's twelve bytes over eight 16-bit
/// words, and a second VPSHUFB, from [`COMPRESS`] by the lane's acceptance
/// mask, packs the accepted ones to its front. On public data (`ρ`).
#[target_feature(enable = "avx2")]
fn sample_ntt_avx2(f: &mut Poly, mut filled: usize, bytes: &[u8; RATE_128]) -> usize {
    let spread = load_u8x32(&SPREAD);
    let low12 = _mm256_set1_epi16(0xfff);
    let q = _mm256_set1_epi16(Q);
    for group in bytes.as_chunks::<24>().0 {
        if filled >= N {
            break;
        }
        let mut padded = [0; 32];
        copy(&mut padded, group);
        // Bytes 0-15 in the low lane, 8-23 in the high one.
        let v = _mm256_permute4x64_epi64::<0x94>(load_u8x32(&padded));
        let pairs = _mm256_shuffle_epi8(v, spread);
        let d = _mm256_blend_epi16::<0xaa>(
            _mm256_and_si256(pairs, low12),
            _mm256_srli_epi16::<4>(pairs),
        );
        let accepted = _mm256_cmpgt_epi16(q, d);
        let mask = _mm256_movemask_epi8(_mm256_packs_epi16(accepted, accepted));
        let [low, _, high, _] = mask.to_le_bytes();
        let compress = |m: u8| COMPRESS.get(usize::from(m)).copied().unwrap_or_default();
        let packed = store_i16x16(_mm256_shuffle_epi8(
            d,
            load256(&[compress(low), compress(high)]),
        ));
        for (words, m) in packed.as_chunks::<8>().0.iter().zip([low, high]) {
            let count = usize::from(ACCEPTED.get(usize::from(m)).copied().unwrap_or(0));
            // All eight while they fit: the rejected ones are overwritten.
            match f.get_mut(filled..).and_then(<[i16]>::first_chunk_mut) {
                Some(out) => *out = *words,
                None => copy(
                    f.get_mut(filled..).unwrap_or_default(),
                    words.get(..count).unwrap_or_default(),
                ),
            }
            filled = filled.wrapping_add(count);
        }
    }
    filled
}

/// Each pair of 12-bit candidates' three bytes into two 16-bit words, of
/// which the low 12 bits of the first and the high 12 of the second hold
/// them; the high lane's bytes start four in.
static SPREAD: [u8; 32] = [
    0, 1, 1, 2, 3, 4, 4, 5, 6, 7, 7, 8, 9, 10, 10, 11, 4, 5, 5, 6, 7, 8, 8, 9, 10, 11, 11, 12, 13,
    14, 14, 15,
];

/// For each 8-bit mask, the VPSHUFB control that moves the 16-bit words
/// whose bits are set, in order, to the front.
static COMPRESS: [[u8; 16]; 256] = {
    let mut table = [[0x80; 16]; 256];
    let (mut mask, mut rows) = (0u32, table.as_mut_slice());
    while let [row, rest @ ..] = rows {
        let (mut word, mut out) = (0u8, row.as_mut_slice());
        while word < 8 {
            if mask >> word & 1 == 1
                && let [low, high, tail @ ..] = out
            {
                *low = word.wrapping_mul(2);
                *high = word.wrapping_mul(2).wrapping_add(1);
                out = tail;
            }
            word = word.wrapping_add(1);
        }
        mask = mask.wrapping_add(1);
        rows = rest;
    }
    table
};

/// Each 8-bit mask's number of set bits: `count_ones` compiles to POPCNT,
/// which is not in Intel's DOIT list.
static ACCEPTED: [u8; 256] = {
    let mut table = [0; 256];
    let (mut mask, mut rows) = (0u32, table.as_mut_slice());
    while let [row, rest @ ..] = rows {
        [*row, ..] = mask.count_ones().to_le_bytes();
        mask = mask.wrapping_add(1);
        rows = rest;
    }
    table
};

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
