//! `ChaCha20` on four, eight or sixteen blocks at once in SSSE3, AVX2 or
//! AVX-512 registers (Intel Intrinsics Guide), a block per 32-bit lane: the
//! portable rounds on vectors. Rotations are shifts and OR, which LLVM turns
//! into PSHUFB for 8 and 16 bits, and into VPROLD on AVX-512. A barrier after
//! each PSHUFB keeps LLVM from pushing it through the next XOR, which costs
//! a second shuffle on port 5.
//!
//! Back in block order, each group of four words is transposed with in-lane
//! unpacks only, so 128-bit lane `l` of transposed row `r` is block `4l + r`,
//! and each 16-byte piece of it goes straight into the data.

use super::{
    BLOCK_LEN, advance, chacha_rounds, quarter_round, xor_chunks, xor_keystream, xor_lanes,
};
use crate::platform::cpu;
use crate::platform::simd::arch::{
    __m128i, __m256i, __m512i, _mm_add_epi32, _mm_set1_epi32, _mm_setr_epi32, _mm_unpackhi_epi32,
    _mm_unpackhi_epi64, _mm_unpacklo_epi32, _mm_unpacklo_epi64, _mm_xor_si128, _mm256_add_epi32,
    _mm256_broadcastsi128_si256, _mm256_permute2x128_si256, _mm256_set1_epi32, _mm256_setr_epi32,
    _mm256_shuffle_epi32, _mm256_unpackhi_epi32, _mm256_unpackhi_epi64, _mm256_unpacklo_epi32,
    _mm256_unpacklo_epi64, _mm256_xor_si256, _mm512_add_epi32, _mm512_set1_epi32,
    _mm512_setr_epi32, _mm512_unpackhi_epi32, _mm512_unpackhi_epi64, _mm512_unpacklo_epi32,
    _mm512_unpacklo_epi64, _mm512_xor_si512,
};
use crate::platform::simd::{
    load_u8x32, load_u32x4, load_u32x8, load128, load256, load512, store_u8x32, store128, store256,
    store512,
};
use crate::platform::zeroize::overwrite;
use cpu_dispatch::cast;

type Block = [u8; 16];

cpu::kernel! { ChaChaAvx512 =>
    pub(super) fn apply_avx512(state: &mut [u32; 16], in_out: &mut [u8]) {
        if in_out.len() > size_of::<[[u8; BLOCK_LEN]; 8]>() {
            apply16(state, in_out);
        } else {
            apply8(state, in_out);
        }
    }
}

cpu::kernel! { ChaChaAvx2 =>
    pub(super) fn apply_avx2(state: &mut [u32; 16], in_out: &mut [u8]) {
        apply8(state, in_out);
    }
}

cpu::kernel! { ChaChaSsse3 =>
    pub(super) fn apply_ssse3(state: &mut [u32; 16], in_out: &mut [u8]) {
        apply4(state, in_out);
    }
}

/// Sixteen blocks at a time while more than eight remain, then narrower.
/// Out of line: its frame, 2 KiB of spilled zmm, would otherwise sit under
/// every short input's call too.
#[inline(never)]
#[target_feature(enable = "avx512f")]
fn apply16(state: &mut [u32; 16], in_out: &mut [u8]) {
    let offsets = _mm512_setr_epi32(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
    let rest = xor_lanes!(
        state,
        in_out,
        size_of::<[[u8; BLOCK_LEN]; 8]>(),
        4,
        _mm512_set1_epi32,
        offsets,
        add512,
        xor512,
        rotl512,
        transpose512,
        load512,
        store512
    );
    apply8(state, rest);
}

/// Eight blocks at a time while more than four remain, then four.
#[target_feature(enable = "avx2")]
fn apply8(state: &mut [u32; 16], in_out: &mut [u8]) {
    let offsets = _mm256_setr_epi32(0, 1, 2, 3, 4, 5, 6, 7);
    let rest = xor_lanes!(
        state,
        in_out,
        size_of::<[[u8; BLOCK_LEN]; 4]>(),
        2,
        _mm256_set1_epi32,
        offsets,
        add256,
        xor256,
        rotl256,
        transpose256,
        load256,
        store256
    );
    apply_rows(state, rest);
}

/// Four blocks at a time, for the SSSE3 tier.
#[target_feature(enable = "ssse3")]
fn apply4(state: &mut [u32; 16], in_out: &mut [u8]) {
    let offsets = _mm_setr_epi32(0, 1, 2, 3);
    xor_lanes!(
        state,
        in_out,
        0,
        1,
        _mm_set1_epi32,
        offsets,
        add128,
        xor128,
        rotl128,
        transpose128,
        load1,
        store1
    );
}

/// Four blocks at a time in row form, for the at most four that the wide
/// kernels leave: a register holds one row of two consecutive blocks, and
/// two such pairs run side by side. Eight live vectors fit the registers,
/// so a short input waits only on the rounds' latency, where a four-lane
/// pass, with 32 live vectors, spills.
#[target_feature(enable = "avx2")]
fn apply_rows(state: &mut [u32; 16], in_out: &mut [u8]) {
    if in_out.is_empty() {
        return;
    }
    let rows: [[u32; 4]; 4] = cast(*state);
    let [a, b, c, d] = rows.map(|row| _mm256_broadcastsi128_si256(load_u32x4(&row)));
    let d = add256(d, load_u32x8(&[0, 0, 0, 0, 1, 0, 0, 0]));
    let mut inputs = [
        [a, b, c, d],
        [a, b, c, add256(d, load_u32x8(&[2, 0, 0, 0, 2, 0, 0, 0]))],
    ];
    let step = load_u32x8(&[4, 0, 0, 0, 4, 0, 0, 0]);
    xor_chunks::<{ 4 * BLOCK_LEN }>(state, in_out, 0, advance, |chunk| {
        let mut keystream = keystream_rows(inputs);
        let pieces = chunk.as_chunks_mut::<32>().0;
        for (piece, k) in pieces.iter_mut().zip(keystream.as_flattened()) {
            *piece = store_u8x32(xor256(load_u8x32(piece), *k));
        }
        overwrite(&mut keystream, [[_mm256_set1_epi32(0); 4]; 2]);
        for [.., d] in &mut inputs {
            *d = add256(*d, step);
        }
    });
    overwrite(&mut inputs, [[_mm256_set1_epi32(0); 4]; 2]);
}

/// The keystream of the two pairs of blocks whose rows are `inputs`, in
/// order. Both pairs share one round loop, so their latencies overlap.
#[target_feature(enable = "avx2")]
fn keystream_rows(inputs: [[__m256i; 4]; 2]) -> [[__m256i; 4]; 2] {
    let mut pairs = inputs;
    for _ in 0..10 {
        pairs = pairs.map(|rows| double_round_rows(rows));
    }
    let mut keystream = [[_mm256_set1_epi32(0); 4]; 2];
    for (out, (rows, input)) in keystream.iter_mut().zip(pairs.into_iter().zip(inputs)) {
        let ([a, b, c, d], [ia, ib, ic, id]) = (rows, input);
        let [a, b, c, d] = [add256(a, ia), add256(b, ib), add256(c, ic), add256(d, id)];
        // Low lanes hold the first block, high lanes the second.
        *out = [
            _mm256_permute2x128_si256::<0x20>(a, b),
            _mm256_permute2x128_si256::<0x20>(c, d),
            _mm256_permute2x128_si256::<0x31>(a, b),
            _mm256_permute2x128_si256::<0x31>(c, d),
        ];
    }
    keystream
}

/// A column round, then a diagonal one, on rows `[a, b, c, d]`: rotating
/// `b`, `c` and `d` by one, two and three words lines the diagonals up as
/// columns.
#[target_feature(enable = "avx2")]
fn double_round_rows(mut rows: [__m256i; 4]) -> [__m256i; 4] {
    quarter_round!(rows, 0, 1, 2, 3, add256, xor256, rotl256);
    let [a, b, c, d] = rows;
    rows = [
        a,
        _mm256_shuffle_epi32::<0x39>(b),
        _mm256_shuffle_epi32::<0x4e>(c),
        _mm256_shuffle_epi32::<0x93>(d),
    ];
    quarter_round!(rows, 0, 1, 2, 3, add256, xor256, rotl256);
    let [a, b, c, d] = rows;
    [
        a,
        _mm256_shuffle_epi32::<0x93>(b),
        _mm256_shuffle_epi32::<0x4e>(c),
        _mm256_shuffle_epi32::<0x39>(d),
    ]
}

#[target_feature(enable = "ssse3")]
pub(crate) fn add128(a: __m128i, b: __m128i) -> __m128i {
    _mm_add_epi32(a, b)
}

#[target_feature(enable = "ssse3")]
pub(crate) fn xor128(a: __m128i, b: __m128i) -> __m128i {
    _mm_xor_si128(a, b)
}

macro_rules! rotl128 {
    ($x:expr, $n:literal) => {{
        use $crate::platform::simd::arch::{_mm_or_si128, _mm_slli_epi32, _mm_srli_epi32};
        let x = $x;
        let r = _mm_or_si128(_mm_slli_epi32::<$n>(x), _mm_srli_epi32::<{ 32 - $n }>(x));
        if matches!($n, 8 | 16) {
            $crate::platform::simd::opaque128(r)
        } else {
            r
        }
    }};
}
pub(crate) use rotl128;

/// Rows `r` of four words of each block `r`.
#[target_feature(enable = "ssse3")]
pub(crate) fn transpose128([a, b, c, d]: [__m128i; 4]) -> [__m128i; 4] {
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
pub(crate) const fn load1([piece]: &[Block; 1]) -> __m128i {
    load128(piece)
}

#[target_feature(enable = "ssse3")]
pub(crate) const fn store1(v: __m128i) -> [Block; 1] {
    [store128(v)]
}

#[target_feature(enable = "avx2")]
pub(crate) fn add256(a: __m256i, b: __m256i) -> __m256i {
    _mm256_add_epi32(a, b)
}

#[target_feature(enable = "avx2")]
pub(crate) fn xor256(a: __m256i, b: __m256i) -> __m256i {
    _mm256_xor_si256(a, b)
}

macro_rules! rotl256 {
    ($x:expr, $n:literal) => {{
        use $crate::platform::simd::arch::{_mm256_or_si256, _mm256_slli_epi32, _mm256_srli_epi32};
        let x = $x;
        let r = _mm256_or_si256(
            _mm256_slli_epi32::<$n>(x),
            _mm256_srli_epi32::<{ 32 - $n }>(x),
        );
        if matches!($n, 8 | 16) {
            $crate::platform::simd::opaque256(r)
        } else {
            r
        }
    }};
}
pub(crate) use rotl256;

#[target_feature(enable = "avx2")]
pub(crate) fn transpose256([a, b, c, d]: [__m256i; 4]) -> [__m256i; 4] {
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
pub(crate) fn add512(a: __m512i, b: __m512i) -> __m512i {
    _mm512_add_epi32(a, b)
}

#[target_feature(enable = "avx512f")]
pub(crate) fn xor512(a: __m512i, b: __m512i) -> __m512i {
    _mm512_xor_si512(a, b)
}

macro_rules! rotl512 {
    ($x:expr, $n:literal) => {{
        use $crate::platform::simd::arch::{_mm512_or_si512, _mm512_slli_epi32, _mm512_srli_epi32};
        let x = $x;
        _mm512_or_si512(
            _mm512_slli_epi32::<$n>(x),
            _mm512_srli_epi32::<{ 32 - $n }>(x),
        )
    }};
}
pub(crate) use rotl512;

#[target_feature(enable = "avx512f")]
pub(crate) fn transpose512([a, b, c, d]: [__m512i; 4]) -> [__m512i; 4] {
    let (ab_lo, cd_lo) = (_mm512_unpacklo_epi32(a, b), _mm512_unpacklo_epi32(c, d));
    let (ab_hi, cd_hi) = (_mm512_unpackhi_epi32(a, b), _mm512_unpackhi_epi32(c, d));
    [
        _mm512_unpacklo_epi64(ab_lo, cd_lo),
        _mm512_unpackhi_epi64(ab_lo, cd_lo),
        _mm512_unpacklo_epi64(ab_hi, cd_hi),
        _mm512_unpackhi_epi64(ab_hi, cd_hi),
    ]
}
