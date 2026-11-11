//! `BLAKE2b` and `BLAKE2s` compression (RFC 7693 §3.2) a state row per
//! register, as Neves's SIMD BLAKE2: the four `G` of a column step run in
//! the lanes of one register, and rows 1 to 3 rotate into place for the
//! diagonal step and back. The message permutation `SIGMA` is fixed at
//! compile time: `BLAKE2s` inserts each word from memory, and `BLAKE2b`
//! holds its block as eight word pairs, each in both 128-bit halves, so
//! that any two words take one unpack, blend or align.
//!
//! AVX2 has no vector rotate: the byte-multiple ones are shuffles, the rest
//! a shift each way. The 64-bit ones are shared with Argon2's `G`.

use super::engine::SIGMA;
use crate::platform::cpu;
use crate::platform::simd::arch::{
    __m128i, __m256i, _mm_add_epi32, _mm_or_si128, _mm_set_epi32, _mm_setr_epi8, _mm_shuffle_epi8,
    _mm_shuffle_epi32, _mm_slli_epi32, _mm_srli_epi32, _mm_xor_si128, _mm256_add_epi64,
    _mm256_alignr_epi8, _mm256_blend_epi32, _mm256_broadcastsi128_si256, _mm256_permute4x64_epi64,
    _mm256_set_epi64x, _mm256_setr_epi8, _mm256_setzero_si256, _mm256_shuffle_epi8,
    _mm256_shuffle_epi32, _mm256_srli_epi64, _mm256_unpackhi_epi64, _mm256_unpacklo_epi64,
    _mm256_xor_si256,
};
use crate::platform::simd::{
    load_u32x4, load_u64x4, load128, opaque128, opaque256, store_u32x4, store_u64x4,
};
use crate::sha2::{SHA256_IV, SHA512_IV};

cpu::kernel! { Blake2Avx2 =>
    pub(super) fn blake2b(h: &mut [u64; 8], block: &[u8; 128], t: [u64; 2], f: u64) {
        compress_b(h, block, t, f);
    }
}

cpu::kernel! { Blake2Avx2 =>
    pub(super) fn blake2s(h: &mut [u32; 8], block: &[u8; 64], t: [u32; 2], f: u32) {
        compress_s(h, block, t, f);
    }
}

/// `SIGMA[R][I]`, `[I + 2]`, `[I + 4]` and `[I + 6]`, at compile time: a
/// run-time `SIGMA` row makes LLVM gather.
macro_rules! sigma {
    ($r:ident, $i:literal) => {
        const {
            match SIGMA.split_at_checked($r) {
                Some((_, [row, ..])) => [row[$i], row[$i + 2], row[$i + 4], row[$i + 6]],
                _ => [0; 4],
            }
        }
    };
}

/// The message words of `sigma!($r, $i)` of `$block`, through `$word` and
/// `$set`.
macro_rules! message {
    ($block:expr, $word:ident, $set:ident, $r:ident, $i:literal) => {{
        let [w0, w2, w4, w6] = sigma!($r, $i);
        $set(
            $word($block, w6),
            $word($block, w4),
            $word($block, w2),
            $word($block, w0),
        )
    }};
}

/// `BLAKE2b` words `$a` and `$b` in each 128-bit half, from `$pairs`, which
/// holds words `2k` and `2k + 1` in register `k`.
macro_rules! two_words {
    ($pairs:ident, $a:ident, $b:ident) => {{
        let pair = |w: u8| $pairs.get(usize::from(w >> 1)).copied();
        match (pair($a), pair($b)) {
            (Some(x), Some(y)) => match ($a & 1, $b & 1) {
                (0, 0) => _mm256_unpacklo_epi64(x, y),
                (1, 1) => _mm256_unpackhi_epi64(x, y),
                (0, _) => _mm256_blend_epi32::<0b1100_1100>(x, y),
                _ => _mm256_alignr_epi8::<8>(y, x),
            },
            _ => _mm256_setzero_si256(),
        }
    }};
}

/// The `BLAKE2b` message words of `sigma!($r, $i)`.
macro_rules! message_b {
    ($pairs:ident, $r:ident, $i:literal) => {{
        let [w0, w2, w4, w6] = sigma!($r, $i);
        _mm256_blend_epi32::<0b1111_0000>(two_words!($pairs, w0, w2), two_words!($pairs, w4, w6))
    }};
}

#[target_feature(enable = "avx2")]
#[allow(clippy::many_single_char_names, reason = "RFC 7693's names")]
fn compress_b(h: &mut [u64; 8], block: &[u8; 128], [t0, t1]: [u64; 2], f: u64) {
    let ([low, high], []) = h.as_chunks::<4>() else {
        return;
    };
    let ([iv_low, iv_high], []) = SHA512_IV.as_chunks::<4>() else {
        return;
    };
    let counter = _mm256_set_epi64x(0, f.cast_signed(), t1.cast_signed(), t0.cast_signed());
    let mut v = [
        load_u64x4(low),
        load_u64x4(high),
        load_u64x4(iv_low),
        _mm256_xor_si256(load_u64x4(iv_high), counter),
    ];
    // Opaque, or LLVM rebuilds each message vector from broadcast words.
    let mut pairs = [_mm256_setzero_si256(); 8];
    for (pair, words) in pairs.iter_mut().zip(block.as_chunks::<16>().0) {
        *pair = opaque256(_mm256_broadcastsi128_si256(load128(words)));
    }
    round_b::<0>(&mut v, &pairs);
    round_b::<1>(&mut v, &pairs);
    round_b::<2>(&mut v, &pairs);
    round_b::<3>(&mut v, &pairs);
    round_b::<4>(&mut v, &pairs);
    round_b::<5>(&mut v, &pairs);
    round_b::<6>(&mut v, &pairs);
    round_b::<7>(&mut v, &pairs);
    round_b::<8>(&mut v, &pairs);
    round_b::<9>(&mut v, &pairs);
    round_b::<10>(&mut v, &pairs);
    round_b::<11>(&mut v, &pairs);
    let [a, b, c, d] = v;
    let low = _mm256_xor_si256(load_u64x4(low), _mm256_xor_si256(a, c));
    let high = _mm256_xor_si256(load_u64x4(high), _mm256_xor_si256(b, d));
    if let ([low_out, high_out], []) = h.as_chunks_mut::<4>() {
        *low_out = store_u64x4(low);
        *high_out = store_u64x4(high);
    }
}

#[target_feature(enable = "avx2")]
#[allow(clippy::many_single_char_names, reason = "RFC 7693's names")]
fn round_b<const R: usize>([a, b, c, d]: &mut [__m256i; 4], pairs: &[__m256i; 8]) {
    let (x, y) = (message_b!(pairs, R, 0), message_b!(pairs, R, 1));
    g_b(a, b, c, d, x, y);
    *b = _mm256_permute4x64_epi64::<0b00_11_10_01>(*b);
    *c = _mm256_permute4x64_epi64::<0b01_00_11_10>(*c);
    *d = _mm256_permute4x64_epi64::<0b10_01_00_11>(*d);
    let (x, y) = (message_b!(pairs, R, 8), message_b!(pairs, R, 9));
    g_b(a, b, c, d, x, y);
    *b = _mm256_permute4x64_epi64::<0b10_01_00_11>(*b);
    *c = _mm256_permute4x64_epi64::<0b01_00_11_10>(*c);
    *d = _mm256_permute4x64_epi64::<0b00_11_10_01>(*d);
}

#[target_feature(enable = "avx2")]
#[allow(clippy::many_single_char_names, reason = "RFC 7693's names")]
fn g_b(a: &mut __m256i, b: &mut __m256i, c: &mut __m256i, d: &mut __m256i, x: __m256i, y: __m256i) {
    *a = _mm256_add_epi64(_mm256_add_epi64(*a, x), *b);
    *d = rotr32(_mm256_xor_si256(*d, *a));
    *c = _mm256_add_epi64(*c, *d);
    *b = rotr24(_mm256_xor_si256(*b, *c));
    *a = _mm256_add_epi64(_mm256_add_epi64(*a, y), *b);
    *d = rotr16(_mm256_xor_si256(*d, *a));
    *c = _mm256_add_epi64(*c, *d);
    *b = rotr63(_mm256_xor_si256(*b, *c));
}

#[target_feature(enable = "avx2")]
pub(crate) fn rotr32(x: __m256i) -> __m256i {
    _mm256_shuffle_epi32::<0b10_11_00_01>(x)
}

#[target_feature(enable = "avx2")]
pub(crate) fn rotr24(x: __m256i) -> __m256i {
    let bytes = _mm256_setr_epi8(
        3, 4, 5, 6, 7, 0, 1, 2, 11, 12, 13, 14, 15, 8, 9, 10, //
        3, 4, 5, 6, 7, 0, 1, 2, 11, 12, 13, 14, 15, 8, 9, 10,
    );
    _mm256_shuffle_epi8(x, bytes)
}

#[target_feature(enable = "avx2")]
pub(crate) fn rotr16(x: __m256i) -> __m256i {
    let bytes = _mm256_setr_epi8(
        2, 3, 4, 5, 6, 7, 0, 1, 10, 11, 12, 13, 14, 15, 8, 9, //
        2, 3, 4, 5, 6, 7, 0, 1, 10, 11, 12, 13, 14, 15, 8, 9,
    );
    _mm256_shuffle_epi8(x, opaque256(bytes))
}

/// `x <<< 1`, as `x + x` and the top bit.
#[target_feature(enable = "avx2")]
pub(crate) fn rotr63(x: __m256i) -> __m256i {
    _mm256_xor_si256(_mm256_add_epi64(x, x), _mm256_srli_epi64::<63>(x))
}

#[target_feature(enable = "avx2")]
#[allow(clippy::many_single_char_names, reason = "RFC 7693's names")]
fn compress_s(h: &mut [u32; 8], block: &[u8; 64], [t0, t1]: [u32; 2], f: u32) {
    let ([low, high], []) = h.as_chunks::<4>() else {
        return;
    };
    let ([iv_low, iv_high], []) = SHA256_IV.as_chunks::<4>() else {
        return;
    };
    let counter = _mm_set_epi32(0, f.cast_signed(), t1.cast_signed(), t0.cast_signed());
    let mut v = [
        load_u32x4(low),
        load_u32x4(high),
        load_u32x4(iv_low),
        _mm_xor_si128(load_u32x4(iv_high), counter),
    ];
    round_s::<0>(&mut v, block);
    round_s::<1>(&mut v, block);
    round_s::<2>(&mut v, block);
    round_s::<3>(&mut v, block);
    round_s::<4>(&mut v, block);
    round_s::<5>(&mut v, block);
    round_s::<6>(&mut v, block);
    round_s::<7>(&mut v, block);
    round_s::<8>(&mut v, block);
    round_s::<9>(&mut v, block);
    let [a, b, c, d] = v;
    let low = _mm_xor_si128(load_u32x4(low), _mm_xor_si128(a, c));
    let high = _mm_xor_si128(load_u32x4(high), _mm_xor_si128(b, d));
    if let ([low_out, high_out], []) = h.as_chunks_mut::<4>() {
        *low_out = store_u32x4(low);
        *high_out = store_u32x4(high);
    }
}

/// Message word `i` of a `BLAKE2s` block.
#[target_feature(enable = "avx2")]
fn word_s(block: &[u8; 64], i: u8) -> i32 {
    block
        .as_chunks::<4>()
        .0
        .get(usize::from(i))
        .map_or(0, |w| i32::from_le_bytes(*w))
}

#[target_feature(enable = "avx2")]
#[allow(clippy::many_single_char_names, reason = "RFC 7693's names")]
fn round_s<const R: usize>([a, b, c, d]: &mut [__m128i; 4], block: &[u8; 64]) {
    let (x, y) = (
        message!(block, word_s, _mm_set_epi32, R, 0),
        message!(block, word_s, _mm_set_epi32, R, 1),
    );
    g_s(a, b, c, d, x, y);
    *b = _mm_shuffle_epi32::<0b00_11_10_01>(*b);
    *c = _mm_shuffle_epi32::<0b01_00_11_10>(*c);
    *d = _mm_shuffle_epi32::<0b10_01_00_11>(*d);
    let (x, y) = (
        message!(block, word_s, _mm_set_epi32, R, 8),
        message!(block, word_s, _mm_set_epi32, R, 9),
    );
    g_s(a, b, c, d, x, y);
    *b = _mm_shuffle_epi32::<0b10_01_00_11>(*b);
    *c = _mm_shuffle_epi32::<0b01_00_11_10>(*c);
    *d = _mm_shuffle_epi32::<0b00_11_10_01>(*d);
}

#[target_feature(enable = "avx2")]
#[allow(clippy::many_single_char_names, reason = "RFC 7693's names")]
fn g_s(a: &mut __m128i, b: &mut __m128i, c: &mut __m128i, d: &mut __m128i, x: __m128i, y: __m128i) {
    let rotr16 = opaque128(_mm_setr_epi8(
        2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13,
    ));
    let rotr8 = _mm_setr_epi8(1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12);
    *a = _mm_add_epi32(_mm_add_epi32(*a, x), *b);
    *d = _mm_shuffle_epi8(_mm_xor_si128(*d, *a), rotr16);
    *c = _mm_add_epi32(*c, *d);
    let bc = _mm_xor_si128(*b, *c);
    *b = _mm_or_si128(_mm_srli_epi32::<12>(bc), _mm_slli_epi32::<20>(bc));
    *a = _mm_add_epi32(_mm_add_epi32(*a, y), *b);
    *d = _mm_shuffle_epi8(_mm_xor_si128(*d, *a), rotr8);
    *c = _mm_add_epi32(*c, *d);
    let bc = _mm_xor_si128(*b, *c);
    *b = _mm_or_si128(_mm_srli_epi32::<7>(bc), _mm_slli_epi32::<25>(bc));
}
