//! Twofish on x86 (Intel Intrinsics Guide): two blocks per 128-bit
//! register with SSSE3, four per 256-bit one with AVX2, PSHUFB for the
//! 4-bit S-boxes, the MDS products and the byte moves (see [`super::vector`]).

use super::Twofish;
use super::vector::Nibbles;
use crate::block::Block;
use crate::platform::cpu;

cpu::kernel! { TwofishSsse3 =>
    pub(super) fn crypt_ssse3(key: &Twofish, blocks: &mut [Block], decrypt: bool) {
        ssse3::run(key, blocks, decrypt);
    }
}

cpu::kernel! { TwofishSsse3 =>
    pub(super) fn expand_ssse3(me_mo: &Nibbles, words: usize) -> [u32; 40] {
        ssse3::expand(me_mo, words)
    }
}

cpu::kernel! { TwofishAvx2 =>
    pub(super) fn crypt_avx2(key: &Twofish, blocks: &mut [Block], decrypt: bool) {
        avx2::run(key, blocks, decrypt);
    }
}

cpu::kernel! { TwofishAvx2 =>
    pub(super) fn expand_avx2(me_mo: &Nibbles, words: usize) -> [u32; 40] {
        avx2::expand(me_mo, words)
    }
}

mod ssse3 {
    use crate::platform::simd::arch::{
        __m128i, _mm_add_epi32, _mm_and_si128, _mm_andnot_si128, _mm_or_si128, _mm_set1_epi8,
        _mm_set1_epi64x, _mm_shuffle_epi8, _mm_shuffle_epi32, _mm_slli_epi16, _mm_slli_epi32,
        _mm_srli_epi16, _mm_srli_epi32, _mm_unpackhi_epi64, _mm_unpacklo_epi64, _mm_xor_si128,
    };
    use crate::platform::simd::{load_u32x4, load128, store_u32x4, store128};
    use crate::twofish::vector::{ODD, TAG};

    type V = __m128i;
    const BLOCKS: usize = 2;
    const LANES: usize = 4;
    const PAIRS: usize = 2;

    #[target_feature(enable = "ssse3")]
    fn xor(a: V, b: V) -> V {
        _mm_xor_si128(a, b)
    }

    #[target_feature(enable = "ssse3")]
    fn and(a: V, b: V) -> V {
        _mm_and_si128(a, b)
    }

    #[target_feature(enable = "ssse3")]
    fn add32(a: V, b: V) -> V {
        _mm_add_epi32(a, b)
    }

    #[target_feature(enable = "ssse3")]
    fn splat16(t: &[u8; 16]) -> V {
        load128(t)
    }

    #[target_feature(enable = "ssse3")]
    fn splat64(x: u64) -> V {
        _mm_set1_epi64x(x.cast_signed())
    }

    #[target_feature(enable = "ssse3")]
    fn shuffle(v: V, i: V) -> V {
        _mm_shuffle_epi8(v, i)
    }

    #[target_feature(enable = "ssse3")]
    fn lookup([q0, q1]: &[[u8; 16]; 2], i: V) -> V {
        let flipped = xor(i, _mm_set1_epi8(TAG.cast_signed()));
        _mm_or_si128(shuffle(load128(q0), i), shuffle(load128(q1), flipped))
    }

    #[target_feature(enable = "ssse3")]
    fn swap_pairs(v: V) -> V {
        _mm_shuffle_epi32::<0b10_11_00_01>(v)
    }

    #[target_feature(enable = "ssse3")]
    fn blend_odd(even: V, odd: V) -> V {
        let mask = load128(&ODD);
        _mm_or_si128(_mm_and_si128(mask, odd), _mm_andnot_si128(mask, even))
    }

    #[target_feature(enable = "ssse3")]
    fn rol1(v: V) -> V {
        _mm_or_si128(_mm_slli_epi32::<1>(v), _mm_srli_epi32::<31>(v))
    }

    #[target_feature(enable = "ssse3")]
    fn ror1(v: V) -> V {
        _mm_or_si128(_mm_srli_epi32::<1>(v), _mm_slli_epi32::<31>(v))
    }

    #[target_feature(enable = "ssse3")]
    fn split(v: V) -> (V, V) {
        let low = _mm_set1_epi8(0x0f);
        (and(_mm_srli_epi16::<4>(v), low), and(v, low))
    }

    #[target_feature(enable = "ssse3")]
    fn eight(a: V) -> V {
        and(_mm_slli_epi16::<3>(a), _mm_set1_epi8(8))
    }

    #[target_feature(enable = "ssse3")]
    fn join(high: V, low: V) -> V {
        _mm_or_si128(_mm_slli_epi16::<4>(high), low)
    }

    #[target_feature(enable = "ssse3")]
    fn load([a, b]: &[Block; BLOCKS]) -> (V, V) {
        let (a, b) = (load128(a), load128(b));
        (_mm_unpacklo_epi64(a, b), _mm_unpackhi_epi64(a, b))
    }

    #[target_feature(enable = "ssse3")]
    fn store(low: V, high: V) -> [Block; BLOCKS] {
        [
            store128(_mm_unpacklo_epi64(low, high)),
            store128(_mm_unpackhi_epi64(low, high)),
        ]
    }

    #[target_feature(enable = "ssse3")]
    fn from_words(w: &[u32; LANES]) -> V {
        load_u32x4(w)
    }

    #[target_feature(enable = "ssse3")]
    fn to_words(v: V) -> [u32; LANES] {
        store_u32x4(v)
    }

    crate::twofish::vector::rounds!("ssse3");
}

mod avx2 {
    use crate::platform::simd::arch::{
        __m256i, _mm256_add_epi32, _mm256_and_si256, _mm256_blend_epi32,
        _mm256_broadcastsi128_si256, _mm256_castsi128_si256, _mm256_inserti128_si256,
        _mm256_or_si256, _mm256_set1_epi8, _mm256_set1_epi64x, _mm256_shuffle_epi8,
        _mm256_shuffle_epi32, _mm256_slli_epi16, _mm256_slli_epi32, _mm256_srli_epi16,
        _mm256_srli_epi32, _mm256_unpackhi_epi64, _mm256_unpacklo_epi64, _mm256_xor_si256,
    };
    use crate::platform::simd::{load_u32x8, load128, store_u32x8, store256};
    use crate::twofish::vector::TAG;

    type V = __m256i;
    const BLOCKS: usize = 4;
    const LANES: usize = 8;
    const PAIRS: usize = 4;

    #[target_feature(enable = "avx2")]
    fn xor(a: V, b: V) -> V {
        _mm256_xor_si256(a, b)
    }

    #[target_feature(enable = "avx2")]
    fn and(a: V, b: V) -> V {
        _mm256_and_si256(a, b)
    }

    #[target_feature(enable = "avx2")]
    fn add32(a: V, b: V) -> V {
        _mm256_add_epi32(a, b)
    }

    #[target_feature(enable = "avx2")]
    fn splat16(t: &[u8; 16]) -> V {
        _mm256_broadcastsi128_si256(load128(t))
    }

    #[target_feature(enable = "avx2")]
    fn splat64(x: u64) -> V {
        _mm256_set1_epi64x(x.cast_signed())
    }

    #[target_feature(enable = "avx2")]
    fn shuffle(v: V, i: V) -> V {
        _mm256_shuffle_epi8(v, i)
    }

    #[target_feature(enable = "avx2")]
    fn lookup([q0, q1]: &[[u8; 16]; 2], i: V) -> V {
        let flipped = xor(i, _mm256_set1_epi8(TAG.cast_signed()));
        _mm256_or_si256(shuffle(splat16(q0), i), shuffle(splat16(q1), flipped))
    }

    #[target_feature(enable = "avx2")]
    fn swap_pairs(v: V) -> V {
        _mm256_shuffle_epi32::<0b10_11_00_01>(v)
    }

    #[target_feature(enable = "avx2")]
    fn blend_odd(even: V, odd: V) -> V {
        _mm256_blend_epi32::<0b1010_1010>(even, odd)
    }

    #[target_feature(enable = "avx2")]
    fn rol1(v: V) -> V {
        _mm256_or_si256(_mm256_slli_epi32::<1>(v), _mm256_srli_epi32::<31>(v))
    }

    #[target_feature(enable = "avx2")]
    fn ror1(v: V) -> V {
        _mm256_or_si256(_mm256_srli_epi32::<1>(v), _mm256_slli_epi32::<31>(v))
    }

    #[target_feature(enable = "avx2")]
    fn split(v: V) -> (V, V) {
        let low = _mm256_set1_epi8(0x0f);
        (and(_mm256_srli_epi16::<4>(v), low), and(v, low))
    }

    #[target_feature(enable = "avx2")]
    fn eight(a: V) -> V {
        and(_mm256_slli_epi16::<3>(a), _mm256_set1_epi8(8))
    }

    #[target_feature(enable = "avx2")]
    fn join(high: V, low: V) -> V {
        _mm256_or_si256(_mm256_slli_epi16::<4>(high), low)
    }

    /// Blocks 0 and 1 in the low 128-bit lane, 2 and 3 in the high one.
    #[target_feature(enable = "avx2")]
    fn load([a, b, c, d]: &[Block; BLOCKS]) -> (V, V) {
        let pair = |low, high| {
            _mm256_inserti128_si256::<1>(_mm256_castsi128_si256(load128(low)), load128(high))
        };
        let (ac, bd) = (pair(a, c), pair(b, d));
        (_mm256_unpacklo_epi64(ac, bd), _mm256_unpackhi_epi64(ac, bd))
    }

    #[target_feature(enable = "avx2")]
    fn store(low: V, high: V) -> [Block; BLOCKS] {
        let [a, c] = store256(_mm256_unpacklo_epi64(low, high));
        let [b, d] = store256(_mm256_unpackhi_epi64(low, high));
        [a, b, c, d]
    }

    #[target_feature(enable = "avx2")]
    fn from_words(w: &[u32; LANES]) -> V {
        load_u32x8(w)
    }

    #[target_feature(enable = "avx2")]
    fn to_words(v: V) -> [u32; LANES] {
        store_u32x8(v)
    }

    crate::twofish::vector::rounds!("avx2");
}
