//! `BLAKE2b` compression (RFC 7693 §3.2) a state row per 256-bit
//! register, as Neves's SIMD BLAKE2: the four `G` of a column step run in
//! the lanes of one register, and rows 1 to 3 rotate into place for the
//! diagonal step and back. The message permutation `SIGMA` is fixed at
//! compile time, and the block is held as eight word pairs, each in both
//! 128-bit halves, so that any two words take one unpack, blend or align.
//! `BLAKE2s`, and `BLAKE2b` without AVX2, are in `xmm`.
//!
//! AVX2 has no vector rotate: the byte-multiple ones are shuffles, the rest
//! a shift each way. They are shared with Argon2's `G`.

use super::engine::SIGMA;
use crate::platform::cpu;
use crate::platform::simd::arch::{
    __m256i, _mm256_add_epi64, _mm256_alignr_epi8, _mm256_blend_epi32, _mm256_broadcastsi128_si256,
    _mm256_permute4x64_epi64, _mm256_set_epi64x, _mm256_setr_epi8, _mm256_setzero_si256,
    _mm256_shuffle_epi8, _mm256_shuffle_epi32, _mm256_srli_epi64, _mm256_unpackhi_epi64,
    _mm256_unpacklo_epi64, _mm256_xor_si256,
};
use crate::platform::simd::{load_u64x4, load128, opaque256, store_u64x4};
use crate::sha2::SHA512_IV;

cpu::kernel! { Blake2Avx2 =>
    pub(super) fn blake2b(h: &mut [u64; 8], block: &[u8; 128], t: [u64; 2], f: u64) {
        compress_b(h, block, t, f);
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

pub(super) use sigma;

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
