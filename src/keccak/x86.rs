//! Keccak-f\[1600\] on four states in AVX2 registers and eight in AVX-512
//! ones, a state per 64-bit lane (Intel Intrinsics Guide). The lane
//! operations are plain shifts, AND-NOT and XOR; LLVM fuses them into
//! VPROLQ and VPTERNLOGQ where AVX-512 has them. The one-state permutation
//! is the portable code compiled with BMI1 and BMI2, whose ANDN computes
//! `!a & b` and whose RORX rotates without a copy.

use super::scalar_rounds;
use crate::platform::cpu;
use crate::platform::simd::arch::{
    __m256i, __m512i, _mm256_andnot_si256, _mm256_or_si256, _mm256_set1_epi64x,
    _mm256_setzero_si256, _mm256_slli_epi64, _mm256_srli_epi64, _mm256_xor_si256,
    _mm512_andnot_si512, _mm512_or_si512, _mm512_set1_epi64, _mm512_setzero_si512,
    _mm512_slli_epi64, _mm512_srli_epi64, _mm512_xor_si512,
};
use crate::platform::simd::{load_u64x4, load_u64x8, store_u64x4, store_u64x8};
use crate::platform::zeroize::overwrite;

cpu::kernel! { KeccakBmi2 =>
    pub(super) fn permute_bmi2(state: &mut [u64; 25]) {
        permute_scalar_bmi2(state);
    }
}

#[target_feature(enable = "bmi1,bmi2")]
fn permute_scalar_bmi2(state: &mut [u64; 25]) {
    scalar_rounds!(state, super::ROUND_CONSTANTS.as_chunks().0);
}

/// The 24 rounds of Keccak-f\[1600\] on `$state`, 25 SIMD lanes, from the
/// lane operations `$xor(a, b)`, `$andn(a, b) = !a & b`, `$rotl!(a, n)`
/// (rotate each 64-bit lane left by a literal `n`) and `$splat(rc)` (a
/// round constant in every lane). θ is folded into ρ and π, which become one
/// fixed assignment per lane: `B[y, 2x + 3y] = rot(A[x, y] ^ D[x], r[x, y])`.
macro_rules! keccak_rounds {
    ($state:expr, $xor:path, $andn:path, $rotl:ident, $splat:path) => {{
        let a = $state;
        for rc in super::ROUND_CONSTANTS {
            // θ: column parities C[x], then D[x] = C[x - 1] ^ rot(C[x + 1], 1).
            let c = [
                $xor($xor($xor(a[0], a[5]), $xor(a[10], a[15])), a[20]),
                $xor($xor($xor(a[1], a[6]), $xor(a[11], a[16])), a[21]),
                $xor($xor($xor(a[2], a[7]), $xor(a[12], a[17])), a[22]),
                $xor($xor($xor(a[3], a[8]), $xor(a[13], a[18])), a[23]),
                $xor($xor($xor(a[4], a[9]), $xor(a[14], a[19])), a[24]),
            ];
            let d = [
                $xor(c[4], $rotl!(c[1], 1)),
                $xor(c[0], $rotl!(c[2], 1)),
                $xor(c[1], $rotl!(c[3], 1)),
                $xor(c[2], $rotl!(c[4], 1)),
                $xor(c[3], $rotl!(c[0], 1)),
            ];
            // θ, ρ and π.
            let b = [
                $rotl!($xor(a[0], d[0]), 0),
                $rotl!($xor(a[6], d[1]), 44),
                $rotl!($xor(a[12], d[2]), 43),
                $rotl!($xor(a[18], d[3]), 21),
                $rotl!($xor(a[24], d[4]), 14),
                $rotl!($xor(a[3], d[3]), 28),
                $rotl!($xor(a[9], d[4]), 20),
                $rotl!($xor(a[10], d[0]), 3),
                $rotl!($xor(a[16], d[1]), 45),
                $rotl!($xor(a[22], d[2]), 61),
                $rotl!($xor(a[1], d[1]), 1),
                $rotl!($xor(a[7], d[2]), 6),
                $rotl!($xor(a[13], d[3]), 25),
                $rotl!($xor(a[19], d[4]), 8),
                $rotl!($xor(a[20], d[0]), 18),
                $rotl!($xor(a[4], d[4]), 27),
                $rotl!($xor(a[5], d[0]), 36),
                $rotl!($xor(a[11], d[1]), 10),
                $rotl!($xor(a[17], d[2]), 15),
                $rotl!($xor(a[23], d[3]), 56),
                $rotl!($xor(a[2], d[2]), 62),
                $rotl!($xor(a[8], d[3]), 55),
                $rotl!($xor(a[14], d[4]), 39),
                $rotl!($xor(a[15], d[0]), 41),
                $rotl!($xor(a[21], d[1]), 2),
            ];
            // χ, then ι.
            *a = [
                $xor(b[0], $andn(b[1], b[2])),
                $xor(b[1], $andn(b[2], b[3])),
                $xor(b[2], $andn(b[3], b[4])),
                $xor(b[3], $andn(b[4], b[0])),
                $xor(b[4], $andn(b[0], b[1])),
                $xor(b[5], $andn(b[6], b[7])),
                $xor(b[6], $andn(b[7], b[8])),
                $xor(b[7], $andn(b[8], b[9])),
                $xor(b[8], $andn(b[9], b[5])),
                $xor(b[9], $andn(b[5], b[6])),
                $xor(b[10], $andn(b[11], b[12])),
                $xor(b[11], $andn(b[12], b[13])),
                $xor(b[12], $andn(b[13], b[14])),
                $xor(b[13], $andn(b[14], b[10])),
                $xor(b[14], $andn(b[10], b[11])),
                $xor(b[15], $andn(b[16], b[17])),
                $xor(b[16], $andn(b[17], b[18])),
                $xor(b[17], $andn(b[18], b[19])),
                $xor(b[18], $andn(b[19], b[15])),
                $xor(b[19], $andn(b[15], b[16])),
                $xor(b[20], $andn(b[21], b[22])),
                $xor(b[21], $andn(b[22], b[23])),
                $xor(b[22], $andn(b[23], b[24])),
                $xor(b[23], $andn(b[24], b[20])),
                $xor(b[24], $andn(b[20], b[21])),
            ];
            a[0] = $xor(a[0], $splat(rc));
        }
    }};
}

cpu::kernel! { KeccakAvx2 =>
    pub(super) fn permute_avx2<const N: usize>(lanes: &mut [[u64; N]; 25]) {
        permute4(lanes);
    }
}

cpu::kernel! { KeccakAvx512 =>
    pub(super) fn permute_avx512<const N: usize>(lanes: &mut [[u64; N]; 25]) {
        permute8(lanes);
    }
}

/// Each group of four states of `lanes`: in AVX2 encodings, and in
/// AVX-512VL ones under the AVX-512 tier, where LLVM fuses each rotation
/// into a VPROLQ and χ's and θ's logic into VPTERNLOGQ.
macro_rules! permute4 {
    ($name:ident, $features:literal) => {
        #[target_feature(enable = $features)]
        fn $name<const N: usize>(lanes: &mut [[u64; N]; 25]) {
            for group in 0..N >> 2 {
                let mut v = [_mm256_setzero_si256(); 25];
                for (v, row) in v.iter_mut().zip(lanes.iter()) {
                    *v = load_u64x4(row.as_chunks::<4>().0.get(group).unwrap_or(&[0; 4]));
                }
                keccak_rounds!(&mut v, xor256, andn256, rotl256, splat256);
                for (v, row) in v.iter().zip(lanes.iter_mut()) {
                    if let Some(chunk) = row.as_chunks_mut::<4>().0.get_mut(group) {
                        *chunk = store_u64x4(*v);
                    }
                }
                overwrite(&mut v, [_mm256_setzero_si256(); 25]);
            }
        }
    };
}
permute4!(permute4, "avx2");
permute4!(permute4_vl, "avx512f,avx512vl");

/// Each group of eight states of `lanes`; four states take 256-bit
/// registers.
#[target_feature(enable = "avx512f,avx512vl")]
fn permute8<const N: usize>(lanes: &mut [[u64; N]; 25]) {
    if N & 7 != 0 {
        permute4_vl(lanes);
        return;
    }
    for group in 0..N >> 3 {
        let mut v = [_mm512_setzero_si512(); 25];
        for (v, row) in v.iter_mut().zip(lanes.iter()) {
            *v = load_u64x8(row.as_chunks::<8>().0.get(group).unwrap_or(&[0; 8]));
        }
        keccak_rounds!(&mut v, xor512, andn512, rotl512, splat512);
        for (v, row) in v.iter().zip(lanes.iter_mut()) {
            if let Some(chunk) = row.as_chunks_mut::<8>().0.get_mut(group) {
                *chunk = store_u64x8(*v);
            }
        }
        overwrite(&mut v, [_mm512_setzero_si512(); 25]);
    }
}

#[target_feature(enable = "avx2")]
fn xor256(a: __m256i, b: __m256i) -> __m256i {
    _mm256_xor_si256(a, b)
}

/// `!a & b`.
#[target_feature(enable = "avx2")]
fn andn256(a: __m256i, b: __m256i) -> __m256i {
    _mm256_andnot_si256(a, b)
}

#[target_feature(enable = "avx2")]
fn splat256(rc: u64) -> __m256i {
    _mm256_set1_epi64x(rc.cast_signed())
}

macro_rules! rotl256 {
    ($x:expr, $n:literal) => {{
        let x = $x;
        _mm256_or_si256(
            _mm256_slli_epi64::<$n>(x),
            _mm256_srli_epi64::<{ 64 - $n }>(x),
        )
    }};
}
use rotl256;

#[target_feature(enable = "avx512f")]
fn xor512(a: __m512i, b: __m512i) -> __m512i {
    _mm512_xor_si512(a, b)
}

/// `!a & b`.
#[target_feature(enable = "avx512f")]
fn andn512(a: __m512i, b: __m512i) -> __m512i {
    _mm512_andnot_si512(a, b)
}

#[target_feature(enable = "avx512f")]
fn splat512(rc: u64) -> __m512i {
    _mm512_set1_epi64(rc.cast_signed())
}

macro_rules! rotl512 {
    ($x:expr, $n:literal) => {{
        let x = $x;
        _mm512_or_si512(
            _mm512_slli_epi64::<$n>(x),
            _mm512_srli_epi64::<{ 64 - $n }>(x),
        )
    }};
}
use rotl512;
