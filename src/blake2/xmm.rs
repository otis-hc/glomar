//! `BLAKE2b` and `BLAKE2s` compression in 128-bit registers, laid out as
//! the AVX2 kernels in `x86`: a `BLAKE2s` row per register, a `BLAKE2b` row
//! in two, whose diagonal steps move words between the pair. SSSE3 rotates
//! by whole bytes with PSHUFB; SSE2 by 16 bits with PSHUFLW and PSHUFHW,
//! and by anything else with a shift each way. The AVX2 tier runs the SSSE3
//! `BLAKE2s` code in VEX encodings. Argon2's `G` shares the `BLAKE2b`
//! rotations and diagonal steps.

use super::engine::SIGMA;
use super::x86::sigma;
use crate::platform::cpu;
use crate::platform::simd::arch::{
    __m128i, _mm_add_epi64, _mm_or_si128, _mm_shuffle_epi32, _mm_slli_epi32, _mm_srli_epi32,
    _mm_srli_epi64, _mm_unpackhi_epi64, _mm_unpacklo_epi64, _mm_xor_si128,
};

cpu::kernel! { Blake2Avx2 =>
    pub(super) fn blake2s_avx2(h: &mut [u32; 8], block: &[u8; 64], t: [u32; 2], f: u32) {
        avx2::compress_s(h, block, t, f);
    }
}

cpu::kernel! { Blake2Ssse3 =>
    pub(super) fn blake2b_ssse3(h: &mut [u64; 8], block: &[u8; 128], t: [u64; 2], f: u64) {
        ssse3::compress_b(h, block, t, f);
    }
}

cpu::kernel! { Blake2Ssse3 =>
    pub(super) fn blake2s_ssse3(h: &mut [u32; 8], block: &[u8; 64], t: [u32; 2], f: u32) {
        ssse3::compress_s(h, block, t, f);
    }
}

// SSE2 is baseline on x86-64: inlined, its frame would stack under the
// caller's.
cpu::kernel! { Blake2Sse2 =>
    #[inline(never)]
    pub(super) fn blake2b_sse2(h: &mut [u64; 8], block: &[u8; 128], t: [u64; 2], f: u64) {
        sse2::compress_b(h, block, t, f);
    }
}

cpu::kernel! { Blake2Sse2 =>
    #[inline(never)]
    pub(super) fn blake2s_sse2(h: &mut [u32; 8], block: &[u8; 64], t: [u32; 2], f: u32) {
        sse2::compress_s(h, block, t, f);
    }
}

/// Words 1 and 2 of `x:y`: `x`'s high word, then `y`'s low one.
#[target_feature(enable = "sse2")]
fn middle_sse2(x: __m128i, y: __m128i) -> __m128i {
    _mm_unpacklo_epi64(_mm_unpackhi_epi64(x, x), y)
}

#[target_feature(enable = "sse2")]
pub(crate) fn rotr32(x: __m128i) -> __m128i {
    _mm_shuffle_epi32::<0b10_11_00_01>(x)
}

/// `x <<< 1`, as `x + x` and the top bit.
#[target_feature(enable = "sse2")]
pub(crate) fn rotr63(x: __m128i) -> __m128i {
    _mm_xor_si128(_mm_add_epi64(x, x), _mm_srli_epi64::<63>(x))
}

#[target_feature(enable = "sse2")]
fn rotr12_s(x: __m128i) -> __m128i {
    _mm_or_si128(_mm_srli_epi32::<12>(x), _mm_slli_epi32::<20>(x))
}

#[target_feature(enable = "sse2")]
fn rotr7_s(x: __m128i) -> __m128i {
    _mm_or_si128(_mm_srli_epi32::<7>(x), _mm_slli_epi32::<25>(x))
}

/// The `BLAKE2b` message words of `sigma!($r, $i)`, low pair and high
/// pair, from `$pairs`, which holds words `2k` and `2k + 1` in register `k`.
/// A low word and a high one take an opaque copy of the high one: LLVM
/// otherwise blends with MOVSD, and folds a spilled pair's reload into it as
/// MOVLPD, which is not in Intel's DOIT list.
macro_rules! message_b {
    ($pairs:ident, $r:ident, $i:literal) => {{
        let two_words = |a: u8, b: u8| {
            let pair = |w: u8| $pairs.get(usize::from(w >> 1)).copied();
            match (pair(a), pair(b)) {
                (Some(x), Some(y)) => match (a & 1, b & 1) {
                    (0, 0) => _mm_unpacklo_epi64(x, y),
                    (1, 1) => _mm_unpackhi_epi64(x, y),
                    (1, _) => middle(x, y),
                    _ => _mm_unpacklo_epi64(x, opaque128(_mm_unpackhi_epi64(y, y))),
                },
                _ => _mm_setzero_si128(),
            }
        };
        let [w0, w2, w4, w6] = sigma!($r, $i);
        [two_words(w0, w2), two_words(w4, w6)]
    }};
}

/// The `BLAKE2s` message words of `sigma!($r, $i)`, each moved into a
/// register on its own: LLVM otherwise takes words from earlier message
/// vectors, with shuffles outside Intel's DOIT list (MOVSHDUP).
macro_rules! message_s {
    ($block:ident, $r:ident, $i:literal) => {{
        let word = |i: u8| {
            let word = $block
                .as_chunks::<4>()
                .0
                .get(usize::from(i))
                .map_or(0, |w| i32::from_le_bytes(*w));
            opaque128(_mm_cvtsi32_si128(word))
        };
        let [w0, w2, w4, w6] = sigma!($r, $i);
        _mm_unpacklo_epi64(
            _mm_unpacklo_epi32(word(w0), word(w2)),
            _mm_unpacklo_epi32(word(w4), word(w6)),
        )
    }};
}

/// `BLAKE2b` under `$feature`, with `middle`, `rotr24`, `rotr16` and the
/// intrinsics from the module it is in.
macro_rules! blake2b {
    ($feature:literal) => {
        #[target_feature(enable = $feature)]
        pub(super) fn compress_b(h: &mut [u64; 8], block: &[u8; 128], [t0, t1]: [u64; 2], f: u64) {
            let ([h0, h1, h2, h3], []) = h.as_chunks::<2>() else {
                return;
            };
            let ([i0, i1, i2, i3], []) = SHA512_IV.as_chunks::<2>() else {
                return;
            };
            let mut v = [
                load_u64x2(h0),
                load_u64x2(h1),
                load_u64x2(h2),
                load_u64x2(h3),
                load_u64x2(i0),
                load_u64x2(i1),
                _mm_xor_si128(load_u64x2(i2), load_u64x2(&[t0, t1])),
                _mm_xor_si128(load_u64x2(i3), load_u64x2(&[f, 0])),
            ];
            // Opaque, or LLVM rebuilds each message vector from loaded words.
            let mut pairs = [_mm_setzero_si128(); 8];
            for (pair, words) in pairs.iter_mut().zip(block.as_chunks::<16>().0) {
                *pair = opaque128(load128(words));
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
            let [a0, a1, b0, b1, c0, c1, d0, d1] = v;
            let sums = [
                _mm_xor_si128(a0, c0),
                _mm_xor_si128(a1, c1),
                _mm_xor_si128(b0, d0),
                _mm_xor_si128(b1, d1),
            ];
            for (h, sum) in h.as_chunks_mut::<2>().0.iter_mut().zip(sums) {
                *h = store_u64x2(_mm_xor_si128(load_u64x2(h), sum));
            }
        }

        /// A round on rows `a` to `d`, each in two registers.
        #[target_feature(enable = $feature)]
        #[allow(clippy::many_single_char_names, reason = "RFC 7693's names")]
        fn round_b<const R: usize>(
            [a0, a1, b0, b1, c0, c1, d0, d1]: &mut [__m128i; 8],
            pairs: &[__m128i; 8],
        ) {
            let ([x0, x1], [y0, y1]) = (message_b!(pairs, R, 0), message_b!(pairs, R, 1));
            g_b(a0, b0, c0, d0, x0, y0);
            g_b(a1, b1, c1, d1, x1, y1);
            diagonalize(b0, b1, d0, d1);
            let ([x0, x1], [y0, y1]) = (message_b!(pairs, R, 8), message_b!(pairs, R, 9));
            g_b(a0, b0, c1, d0, x0, y0);
            g_b(a1, b1, c0, d1, x1, y1);
            undiagonalize(b0, b1, d0, d1);
        }

        #[target_feature(enable = $feature)]
        #[allow(clippy::many_single_char_names, reason = "RFC 7693's names")]
        fn g_b(
            a: &mut __m128i,
            b: &mut __m128i,
            c: &mut __m128i,
            d: &mut __m128i,
            x: __m128i,
            y: __m128i,
        ) {
            *a = _mm_add_epi64(_mm_add_epi64(*a, x), *b);
            *d = rotr32(_mm_xor_si128(*d, *a));
            *c = _mm_add_epi64(*c, *d);
            *b = rotr24(_mm_xor_si128(*b, *c));
            *a = _mm_add_epi64(_mm_add_epi64(*a, y), *b);
            *d = rotr16(_mm_xor_si128(*d, *a));
            *c = _mm_add_epi64(*c, *d);
            *b = rotr63(_mm_xor_si128(*b, *c));
        }

        /// Rotates row `b` a word left and row `d` a word right, each row
        /// in two registers; row `c`'s registers swap at the caller.
        #[target_feature(enable = $feature)]
        pub(crate) fn diagonalize(
            b0: &mut __m128i,
            b1: &mut __m128i,
            d0: &mut __m128i,
            d1: &mut __m128i,
        ) {
            (*b0, *b1) = (middle(*b0, *b1), middle(*b1, *b0));
            (*d0, *d1) = (middle(*d1, *d0), middle(*d0, *d1));
        }

        /// Undoes `diagonalize`.
        #[target_feature(enable = $feature)]
        pub(crate) fn undiagonalize(
            b0: &mut __m128i,
            b1: &mut __m128i,
            d0: &mut __m128i,
            d1: &mut __m128i,
        ) {
            (*b0, *b1) = (middle(*b1, *b0), middle(*b0, *b1));
            (*d0, *d1) = (middle(*d0, *d1), middle(*d1, *d0));
        }
    };
}

/// `BLAKE2s` under `$feature`, with `rotr16_s`, `rotr8_s` and the
/// intrinsics from the module it is in.
macro_rules! blake2s {
    ($feature:literal) => {
        #[target_feature(enable = $feature)]
        #[allow(clippy::many_single_char_names, reason = "RFC 7693's names")]
        pub(super) fn compress_s(h: &mut [u32; 8], block: &[u8; 64], [t0, t1]: [u32; 2], f: u32) {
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

        #[target_feature(enable = $feature)]
        #[allow(clippy::many_single_char_names, reason = "RFC 7693's names")]
        fn round_s<const R: usize>([a, b, c, d]: &mut [__m128i; 4], block: &[u8; 64]) {
            let (x, y) = (message_s!(block, R, 0), message_s!(block, R, 1));
            g_s(a, b, c, d, x, y);
            *b = _mm_shuffle_epi32::<0b00_11_10_01>(*b);
            *c = _mm_shuffle_epi32::<0b01_00_11_10>(*c);
            *d = _mm_shuffle_epi32::<0b10_01_00_11>(*d);
            let (x, y) = (message_s!(block, R, 8), message_s!(block, R, 9));
            g_s(a, b, c, d, x, y);
            *b = _mm_shuffle_epi32::<0b10_01_00_11>(*b);
            *c = _mm_shuffle_epi32::<0b01_00_11_10>(*c);
            *d = _mm_shuffle_epi32::<0b00_11_10_01>(*d);
        }

        #[target_feature(enable = $feature)]
        #[allow(clippy::many_single_char_names, reason = "RFC 7693's names")]
        fn g_s(
            a: &mut __m128i,
            b: &mut __m128i,
            c: &mut __m128i,
            d: &mut __m128i,
            x: __m128i,
            y: __m128i,
        ) {
            *a = _mm_add_epi32(_mm_add_epi32(*a, x), *b);
            *d = rotr16_s(_mm_xor_si128(*d, *a));
            *c = _mm_add_epi32(*c, *d);
            *b = rotr12_s(_mm_xor_si128(*b, *c));
            *a = _mm_add_epi32(_mm_add_epi32(*a, y), *b);
            *d = rotr8_s(_mm_xor_si128(*d, *a));
            *c = _mm_add_epi32(*c, *d);
            *b = rotr7_s(_mm_xor_si128(*b, *c));
        }
    };
}

/// PSHUFB for the byte rotations.
pub(crate) mod ssse3 {
    use super::{SIGMA, rotr7_s, rotr12_s, rotr32, rotr63, sigma};
    use crate::platform::simd::arch::{
        __m128i, _mm_add_epi32, _mm_add_epi64, _mm_alignr_epi8, _mm_cvtsi32_si128, _mm_set_epi32,
        _mm_setr_epi8, _mm_setzero_si128, _mm_shuffle_epi8, _mm_shuffle_epi32, _mm_unpackhi_epi64,
        _mm_unpacklo_epi32, _mm_unpacklo_epi64, _mm_xor_si128,
    };
    use crate::platform::simd::{
        load_u32x4, load_u64x2, load128, opaque128, store_u32x4, store_u64x2,
    };
    use crate::sha2::{SHA256_IV, SHA512_IV};

    blake2b!("ssse3");
    blake2s!("ssse3");

    #[target_feature(enable = "ssse3")]
    fn middle(x: __m128i, y: __m128i) -> __m128i {
        _mm_alignr_epi8::<8>(y, x)
    }

    #[target_feature(enable = "ssse3")]
    pub(crate) fn rotr24(x: __m128i) -> __m128i {
        let bytes = _mm_setr_epi8(3, 4, 5, 6, 7, 0, 1, 2, 11, 12, 13, 14, 15, 8, 9, 10);
        _mm_shuffle_epi8(x, bytes)
    }

    #[target_feature(enable = "ssse3")]
    pub(crate) fn rotr16(x: __m128i) -> __m128i {
        let bytes = _mm_setr_epi8(2, 3, 4, 5, 6, 7, 0, 1, 10, 11, 12, 13, 14, 15, 8, 9);
        _mm_shuffle_epi8(x, opaque128(bytes))
    }

    #[target_feature(enable = "ssse3")]
    pub(super) fn rotr16_s(x: __m128i) -> __m128i {
        let bytes = _mm_setr_epi8(2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13);
        _mm_shuffle_epi8(x, opaque128(bytes))
    }

    #[target_feature(enable = "ssse3")]
    pub(super) fn rotr8_s(x: __m128i) -> __m128i {
        let bytes = _mm_setr_epi8(1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12);
        _mm_shuffle_epi8(x, bytes)
    }
}

/// Word shuffles and shifts for the rotations.
pub(crate) mod sse2 {
    use super::middle_sse2 as middle;
    use super::{SIGMA, rotr7_s, rotr12_s, rotr32, rotr63, sigma};
    use crate::platform::simd::arch::{
        __m128i, _mm_add_epi32, _mm_add_epi64, _mm_cvtsi32_si128, _mm_or_si128, _mm_set_epi32,
        _mm_setzero_si128, _mm_shuffle_epi32, _mm_shufflehi_epi16, _mm_shufflelo_epi16,
        _mm_slli_epi32, _mm_slli_epi64, _mm_srli_epi32, _mm_srli_epi64, _mm_unpackhi_epi64,
        _mm_unpacklo_epi32, _mm_unpacklo_epi64, _mm_xor_si128,
    };
    use crate::platform::simd::{
        load_u32x4, load_u64x2, load128, opaque128, store_u32x4, store_u64x2,
    };
    use crate::sha2::{SHA256_IV, SHA512_IV};

    blake2b!("sse2");
    blake2s!("sse2");

    #[target_feature(enable = "sse2")]
    pub(crate) fn rotr24(x: __m128i) -> __m128i {
        _mm_or_si128(_mm_srli_epi64::<24>(x), _mm_slli_epi64::<40>(x))
    }

    #[target_feature(enable = "sse2")]
    pub(crate) fn rotr16(x: __m128i) -> __m128i {
        _mm_shufflehi_epi16::<0b00_11_10_01>(_mm_shufflelo_epi16::<0b00_11_10_01>(x))
    }

    #[target_feature(enable = "sse2")]
    fn rotr16_s(x: __m128i) -> __m128i {
        _mm_shufflehi_epi16::<0b10_11_00_01>(_mm_shufflelo_epi16::<0b10_11_00_01>(x))
    }

    #[target_feature(enable = "sse2")]
    fn rotr8_s(x: __m128i) -> __m128i {
        _mm_or_si128(_mm_srli_epi32::<8>(x), _mm_slli_epi32::<24>(x))
    }
}

/// The SSSE3 `BLAKE2s` code, in VEX encodings.
mod avx2 {
    use super::ssse3::{rotr8_s, rotr16_s};
    use super::{SIGMA, rotr7_s, rotr12_s, sigma};
    use crate::platform::simd::arch::{
        __m128i, _mm_add_epi32, _mm_cvtsi32_si128, _mm_set_epi32, _mm_shuffle_epi32,
        _mm_unpacklo_epi32, _mm_unpacklo_epi64, _mm_xor_si128,
    };
    use crate::platform::simd::{load_u32x4, opaque128, store_u32x4};
    use crate::sha2::SHA256_IV;

    blake2s!("avx2");
}
