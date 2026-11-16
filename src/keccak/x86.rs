//! Keccak-f\[1600\] on four states in AVX2 registers and eight in AVX-512
//! ones, a state per 64-bit lane (Intel Intrinsics Guide). The lane
//! operations are plain shifts, AND-NOT and XOR; LLVM fuses them into
//! VPROLQ and VPTERNLOGQ where AVX-512 has them. The one-state permutation
//! is the portable code compiled with BMI1, whose ANDN computes `!a & b`.

use super::keccak_rounds;
use crate::platform::cpu;
use crate::platform::simd::arch::{
    __m256i, __m512i, _mm256_andnot_si256, _mm256_or_si256, _mm256_set1_epi64x,
    _mm256_setzero_si256, _mm256_slli_epi64, _mm256_srli_epi64, _mm256_xor_si256,
    _mm512_andnot_si512, _mm512_or_si512, _mm512_set1_epi64, _mm512_setzero_si512,
    _mm512_slli_epi64, _mm512_srli_epi64, _mm512_xor_si512,
};
use crate::platform::simd::{load_u64x4, load_u64x8, store_u64x4, store_u64x8};
use crate::platform::zeroize::overwrite;

cpu::kernel! { KeccakBmi1 =>
    pub(super) fn permute_bmi1(state: &mut [u64; 25]) {
        permute_scalar_bmi1(state);
    }
}

/// The portable lane operations, where χ's `!a & b` becomes one ANDN.
#[target_feature(enable = "bmi1")]
fn permute_scalar_bmi1(state: &mut [u64; 25]) {
    keccak_rounds!(state, xor64, andn64, rotl64, splat64);
}

#[target_feature(enable = "bmi1")]
const fn xor64(a: u64, b: u64) -> u64 {
    a ^ b
}

#[target_feature(enable = "bmi1")]
const fn andn64(a: u64, b: u64) -> u64 {
    !a & b
}

#[target_feature(enable = "bmi1")]
const fn splat64(rc: u64) -> u64 {
    rc
}

macro_rules! rotl64 {
    ($x:expr, $n:literal) => {
        $x.rotate_left($n)
    };
}
use rotl64;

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
