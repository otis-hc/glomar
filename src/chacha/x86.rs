//! `ChaCha20` on four, eight or sixteen blocks at once in SSSE3, AVX2 or
//! AVX-512 registers (Intel Intrinsics Guide), a block per 32-bit lane: the
//! portable rounds on vectors. Rotations are shifts and OR, which LLVM turns
//! into PSHUFB for 8 and 16 bits, and into VPROLD on AVX-512.
//!
//! Back in block order, each group of four words is transposed with in-lane
//! unpacks only, so 128-bit lane `l` of transposed row `r` is block `4l + r`.

use super::{BLOCK_LEN, chacha_rounds, quarter_round, xor_blocks};
use crate::platform::cpu;
use crate::platform::simd::arch::{
    __m128i, __m256i, __m512i, _mm_add_epi32, _mm_or_si128, _mm_set1_epi32, _mm_setr_epi32,
    _mm_slli_epi32, _mm_srli_epi32, _mm_unpackhi_epi32, _mm_unpackhi_epi64, _mm_unpacklo_epi32,
    _mm_unpacklo_epi64, _mm_xor_si128, _mm256_add_epi32, _mm256_or_si256, _mm256_set1_epi32,
    _mm256_setr_epi32, _mm256_slli_epi32, _mm256_srli_epi32, _mm256_unpackhi_epi32,
    _mm256_unpackhi_epi64, _mm256_unpacklo_epi32, _mm256_unpacklo_epi64, _mm256_xor_si256,
    _mm512_add_epi32, _mm512_or_si512, _mm512_set1_epi32, _mm512_setr_epi32, _mm512_slli_epi32,
    _mm512_srli_epi32, _mm512_unpackhi_epi32, _mm512_unpackhi_epi64, _mm512_unpacklo_epi32,
    _mm512_unpacklo_epi64, _mm512_xor_si512,
};
use crate::platform::simd::{store128, store256, store512};
use crate::platform::zeroize::overwrite;

type Block = [u8; 16];

pub(super) fn apply_avx512(_: cpu::ChaChaAvx512, state: &mut [u32; 16], in_out: &mut [u8]) {
    #[allow(unsafe_code, reason = "calls an AVX-512 function")]
    // SAFETY: the token proves AVX-512 F is available, which implies AVX2.
    unsafe {
        apply16(state, in_out);
    }
}

pub(super) fn apply_avx2(_: cpu::ChaChaAvx2, state: &mut [u32; 16], in_out: &mut [u8]) {
    #[allow(unsafe_code, reason = "calls an AVX2 function")]
    // SAFETY: the token proves AVX2 is available, which implies SSSE3.
    unsafe {
        apply8(state, in_out);
    }
}

pub(super) fn apply_ssse3(_: cpu::ChaChaSsse3, state: &mut [u32; 16], in_out: &mut [u8]) {
    #[allow(unsafe_code, reason = "calls an SSSE3 function")]
    // SAFETY: the token proves SSSE3 is available.
    unsafe {
        apply4(state, in_out);
    }
}

/// Sixteen blocks at a time while more than eight remain, then narrower.
#[target_feature(enable = "avx512f")]
fn apply16(state: &mut [u32; 16], in_out: &mut [u8]) {
    let rest = xor_blocks(state, in_out, size_of::<[[u8; BLOCK_LEN]; 8]>(), |s| {
        blocks16(s)
    });
    apply8(state, rest);
}

/// Eight blocks at a time while more than four remain, then four.
#[target_feature(enable = "avx2")]
fn apply8(state: &mut [u32; 16], in_out: &mut [u8]) {
    let rest = xor_blocks(state, in_out, size_of::<[[u8; BLOCK_LEN]; 4]>(), |s| {
        blocks8(s)
    });
    apply4(state, rest);
}

#[target_feature(enable = "ssse3")]
fn apply4(state: &mut [u32; 16], in_out: &mut [u8]) {
    xor_blocks(state, in_out, 0, |s| blocks4(s));
}

/// `4 * $lanes` keystream blocks from `$state`, the block counter (word 12)
/// stepping by `$offsets` across 32-bit lanes.
macro_rules! blocks {
    ($state:expr, $lanes:literal, $splat:path, $offsets:expr, $add:path, $xor:path, $rotl:ident, $transpose:path, $store:path) => {{
        let mut input = (*$state).map(|w| $splat(w.cast_signed()));
        input[12] = $add(input[12], $offsets);
        let mut x = input;
        chacha_rounds!(x, $add, $xor, $rotl);
        let mut out = [[0; BLOCK_LEN]; 4 * $lanes];
        let groups = x.as_chunks::<4>().0.iter().zip(input.as_chunks::<4>().0);
        for (g, ([a, b, c, d], [ia, ib, ic, id])) in groups.enumerate() {
            let words = [$add(*a, *ia), $add(*b, *ib), $add(*c, *ic), $add(*d, *id)];
            let rows = $transpose(words).map(|row| $store(row));
            for (lane, quad) in out.as_chunks_mut::<4>().0.iter_mut().enumerate() {
                for (block, row) in quad.iter_mut().zip(&rows) {
                    if let (Some(dst), Some(src)) =
                        (block.as_chunks_mut::<16>().0.get_mut(g), row.get(lane))
                    {
                        *dst = *src;
                    }
                }
            }
        }
        overwrite(&mut x, [$splat(0); 16]);
        overwrite(&mut input, [$splat(0); 16]);
        out
    }};
}

#[target_feature(enable = "ssse3")]
fn blocks4(state: &[u32; 16]) -> [[u8; BLOCK_LEN]; 4] {
    let offsets = _mm_setr_epi32(0, 1, 2, 3);
    blocks!(
        state,
        1,
        _mm_set1_epi32,
        offsets,
        add128,
        xor128,
        rotl128,
        transpose128,
        store1
    )
}

#[target_feature(enable = "avx2")]
fn blocks8(state: &[u32; 16]) -> [[u8; BLOCK_LEN]; 8] {
    let offsets = _mm256_setr_epi32(0, 1, 2, 3, 4, 5, 6, 7);
    blocks!(
        state,
        2,
        _mm256_set1_epi32,
        offsets,
        add256,
        xor256,
        rotl256,
        transpose256,
        store256
    )
}

#[target_feature(enable = "avx512f")]
fn blocks16(state: &[u32; 16]) -> [[u8; BLOCK_LEN]; 16] {
    let offsets = _mm512_setr_epi32(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
    blocks!(
        state,
        4,
        _mm512_set1_epi32,
        offsets,
        add512,
        xor512,
        rotl512,
        transpose512,
        store512
    )
}

#[target_feature(enable = "ssse3")]
fn add128(a: __m128i, b: __m128i) -> __m128i {
    _mm_add_epi32(a, b)
}

#[target_feature(enable = "ssse3")]
fn xor128(a: __m128i, b: __m128i) -> __m128i {
    _mm_xor_si128(a, b)
}

macro_rules! rotl128 {
    ($x:expr, $n:literal) => {{
        let x = $x;
        _mm_or_si128(_mm_slli_epi32::<$n>(x), _mm_srli_epi32::<{ 32 - $n }>(x))
    }};
}
use rotl128;

/// Rows `r` of four words of each block `r`.
#[target_feature(enable = "ssse3")]
fn transpose128([a, b, c, d]: [__m128i; 4]) -> [__m128i; 4] {
    let (ab_lo, cd_lo) = (_mm_unpacklo_epi32(a, b), _mm_unpacklo_epi32(c, d));
    let (ab_hi, cd_hi) = (_mm_unpackhi_epi32(a, b), _mm_unpackhi_epi32(c, d));
    [
        _mm_unpacklo_epi64(ab_lo, cd_lo),
        _mm_unpackhi_epi64(ab_lo, cd_lo),
        _mm_unpacklo_epi64(ab_hi, cd_hi),
        _mm_unpackhi_epi64(ab_hi, cd_hi),
    ]
}

#[target_feature(enable = "ssse3")]
fn store1(v: __m128i) -> [Block; 1] {
    [store128(v)]
}

#[target_feature(enable = "avx2")]
fn add256(a: __m256i, b: __m256i) -> __m256i {
    _mm256_add_epi32(a, b)
}

#[target_feature(enable = "avx2")]
fn xor256(a: __m256i, b: __m256i) -> __m256i {
    _mm256_xor_si256(a, b)
}

macro_rules! rotl256 {
    ($x:expr, $n:literal) => {{
        let x = $x;
        _mm256_or_si256(
            _mm256_slli_epi32::<$n>(x),
            _mm256_srli_epi32::<{ 32 - $n }>(x),
        )
    }};
}
use rotl256;

#[target_feature(enable = "avx2")]
fn transpose256([a, b, c, d]: [__m256i; 4]) -> [__m256i; 4] {
    let (ab_lo, cd_lo) = (_mm256_unpacklo_epi32(a, b), _mm256_unpacklo_epi32(c, d));
    let (ab_hi, cd_hi) = (_mm256_unpackhi_epi32(a, b), _mm256_unpackhi_epi32(c, d));
    [
        _mm256_unpacklo_epi64(ab_lo, cd_lo),
        _mm256_unpackhi_epi64(ab_lo, cd_lo),
        _mm256_unpacklo_epi64(ab_hi, cd_hi),
        _mm256_unpackhi_epi64(ab_hi, cd_hi),
    ]
}

#[target_feature(enable = "avx512f")]
fn add512(a: __m512i, b: __m512i) -> __m512i {
    _mm512_add_epi32(a, b)
}

#[target_feature(enable = "avx512f")]
fn xor512(a: __m512i, b: __m512i) -> __m512i {
    _mm512_xor_si512(a, b)
}

macro_rules! rotl512 {
    ($x:expr, $n:literal) => {{
        let x = $x;
        _mm512_or_si512(
            _mm512_slli_epi32::<$n>(x),
            _mm512_srli_epi32::<{ 32 - $n }>(x),
        )
    }};
}
use rotl512;

#[target_feature(enable = "avx512f")]
fn transpose512([a, b, c, d]: [__m512i; 4]) -> [__m512i; 4] {
    let (ab_lo, cd_lo) = (_mm512_unpacklo_epi32(a, b), _mm512_unpacklo_epi32(c, d));
    let (ab_hi, cd_hi) = (_mm512_unpackhi_epi32(a, b), _mm512_unpackhi_epi32(c, d));
    [
        _mm512_unpacklo_epi64(ab_lo, cd_lo),
        _mm512_unpackhi_epi64(ab_lo, cd_lo),
        _mm512_unpacklo_epi64(ab_hi, cd_hi),
        _mm512_unpackhi_epi64(ab_hi, cd_hi),
    ]
}
