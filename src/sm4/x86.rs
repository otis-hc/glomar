//! SM4 on four, eight or sixteen blocks per register set in 128-, 256- or
//! 512-bit registers (Intel Intrinsics Guide): a 4x4 transpose of words in
//! each 128-bit lane puts word `k` of four blocks in register `k`, as
//! `ChaCha20` does, and the rounds run on whole registers. Two sets run
//! interleaved, as each round waits on the last.
//!
//! The S-box (see [`super`]) is `GF2P8AFFINEQB` into AES's field, then
//! `GF2P8AFFINEINVQB`, which inverts and maps back; or, without GFNI, the two
//! affine maps as PSHUFB lookups of each nibble around AESENCLAST with a
//! zero key. AESENCLAST's `ShiftRows` is undone by the byte rotations of `L`,
//! each a PSHUFB with `InvShiftRows` folded in. The two-bit rotation is
//! shifts, or VPROLD.

use super::{
    IDENTITY, L_ROTATIONS_ISR, POST_INV, POST_INV_C, POST_TABLES, PRE, PRE_C, PRE_TABLES, expand,
    rotations,
};
use crate::block::Block;
use crate::block::affine::gfni_matrix;
use crate::platform::cpu;
use crate::platform::simd::arch::{
    __m128i, __m256i, __m512i, _mm_aesenclast_si128, _mm_and_si128, _mm_cvtsi32_si128,
    _mm_cvtsi128_si32, _mm_gf2p8affine_epi64_epi8, _mm_gf2p8affineinv_epi64_epi8, _mm_or_si128,
    _mm_set1_epi8, _mm_set1_epi32, _mm_set1_epi64x, _mm_setzero_si128, _mm_shuffle_epi8,
    _mm_slli_epi32, _mm_srli_epi16, _mm_srli_epi32, _mm_unpackhi_epi32, _mm_unpackhi_epi64,
    _mm_unpacklo_epi32, _mm_unpacklo_epi64, _mm_xor_si128, _mm256_aesenclast_epi128,
    _mm256_and_si256, _mm256_broadcastsi128_si256, _mm256_castsi256_si128,
    _mm256_extracti128_si256, _mm256_gf2p8affine_epi64_epi8, _mm256_gf2p8affineinv_epi64_epi8,
    _mm256_or_si256, _mm256_set_m128i, _mm256_set1_epi8, _mm256_set1_epi32, _mm256_set1_epi64x,
    _mm256_setzero_si256, _mm256_shuffle_epi8, _mm256_slli_epi32, _mm256_srli_epi16,
    _mm256_srli_epi32, _mm256_unpackhi_epi32, _mm256_unpackhi_epi64, _mm256_unpacklo_epi32,
    _mm256_unpacklo_epi64, _mm256_xor_si256, _mm512_broadcast_i32x4, _mm512_gf2p8affine_epi64_epi8,
    _mm512_gf2p8affineinv_epi64_epi8, _mm512_rol_epi32, _mm512_set1_epi32, _mm512_set1_epi64,
    _mm512_setzero_si512, _mm512_shuffle_epi8, _mm512_ternarylogic_epi32, _mm512_unpackhi_epi32,
    _mm512_unpackhi_epi64, _mm512_unpacklo_epi32, _mm512_unpacklo_epi64, _mm512_xor_si512,
};
use crate::platform::simd::{load128, load256, load512, store128, store256, store512};
use crate::platform::zeroize::overwrite;

/// PSHUFB mask: each dword byte-swapped.
const BSWAP32: [u8; 16] = [3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12];

const L_ROTATIONS: [[u8; 16]; 4] = rotations(IDENTITY);
const PRE_GFNI: i64 = gfni_matrix(PRE).cast_signed();
const POST_GFNI: i64 = gfni_matrix(POST_INV).cast_signed();
// The GF2P8AFFINE immediates below.
const _: () = assert!(PRE_C == 0x3e && POST_INV_C == 0xd3);

/// Runs `$width` on as many pairs of register sets, then single sets, as
/// `$blocks` fills; evaluates to the blocks left over, fewer than `$n`.
macro_rules! run {
    ($width:ident, $n:literal, $round_keys:expr, $blocks:expr) => {{
        let (sets, rest) = $blocks.as_chunks_mut::<$n>();
        let (pairs, single) = sets.as_chunks_mut::<2>();
        $width::crypt::<2>($round_keys, pairs);
        $width::crypt::<1>($round_keys, single.as_chunks_mut::<1>().0);
        rest
    }};
}

/// The last one to three blocks, through four zero-padded ones.
macro_rules! tail {
    ($round_keys:expr, $rest:expr, $width:ident) => {
        let rest: &mut [Block] = $rest;
        if !rest.is_empty() {
            let mut four = [[[[0; 16]; 4]]];
            let [[padded]] = &mut four;
            padded
                .iter_mut()
                .zip(rest.iter())
                .for_each(|(d, s)| *d = *s);
            $width::crypt::<1>($round_keys, &mut four);
            let [[padded]] = &four;
            rest.iter_mut().zip(padded).for_each(|(d, s)| *d = *s);
            overwrite(&mut four, [[[[0; 16]; 4]]]);
        }
    };
}

cpu::kernel! { Sm4Gfni512 =>
    pub(super) fn crypt_gfni512(round_keys: &[u32; 32], blocks: &mut [Block]) {
        let rest = run!(zmm_gfni, 16, round_keys, blocks);
        gfni256(round_keys, rest);
    }
}

cpu::kernel! { Sm4Gfni256 =>
    pub(super) fn crypt_gfni256(round_keys: &[u32; 32], blocks: &mut [Block]) {
        gfni256(round_keys, blocks);
    }
}

cpu::kernel! { Sm4VaesAvx2 =>
    pub(super) fn crypt_vaes_avx2(round_keys: &[u32; 32], blocks: &mut [Block]) {
        let rest = run!(ymm_vaes, 8, round_keys, blocks);
        let rest = run!(xmm_aesni_vex, 4, round_keys, rest);
        tail!(round_keys, rest, xmm_aesni_vex);
    }
}

cpu::kernel! { Sm4AesNiAvx2 =>
    pub(super) fn crypt_aesni_avx2(round_keys: &[u32; 32], blocks: &mut [Block]) {
        let rest = run!(ymm_aesni, 8, round_keys, blocks);
        let rest = run!(xmm_aesni_vex, 4, round_keys, rest);
        tail!(round_keys, rest, xmm_aesni_vex);
    }
}

cpu::kernel! { Sm4AesNi =>
    pub(super) fn crypt_aesni(round_keys: &[u32; 32], blocks: &mut [Block]) {
        let rest = run!(xmm_aesni, 4, round_keys, blocks);
        tail!(round_keys, rest, xmm_aesni);
    }
}

cpu::kernel! { Sm4Gfni256 =>
    pub(super) fn expand_gfni(key: &[u8; 16]) -> [u32; 32] {
        expand(key, |word| xmm_gfni::tau(word))
    }
}

cpu::kernel! { Sm4AesNi =>
    pub(super) fn expand_aesni(key: &[u8; 16]) -> [u32; 32] {
        expand(key, |word| xmm_aesni::tau(word))
    }
}

#[target_feature(enable = "gfni,avx2")]
fn gfni256(round_keys: &[u32; 32], blocks: &mut [Block]) {
    let rest = run!(ymm_gfni, 8, round_keys, blocks);
    let rest = run!(xmm_gfni, 4, round_keys, rest);
    tail!(round_keys, rest, xmm_gfni);
}

/// A module of one register width's operations, then the 32 rounds (§6.2)
/// on `K` sets of `$n` blocks at a time through them: `$ops` defines `mask`
/// (a 16-byte pattern in each lane), `set1`, `xor`, `xor3`, `shuffle`,
/// `rotl2`, and `load`/`store` of `$n` blocks as transposed big-endian
/// words; `$sbox` defines `sbox_rotations`, `S` on each byte then the
/// rotations of `L`.
macro_rules! width {
    ($(#[$doc:meta])* $name:ident: $feature:literal, $n:literal, $ops:ident, $sbox:ident!($($arg:tt)*);) => {
        $(#[$doc])*
        mod $name {
            use super::*;

            $ops!($feature);
            $sbox!($feature, $($arg)*);

            #[target_feature(enable = $feature)]
            pub(super) fn crypt<const K: usize>(
                round_keys: &[u32; 32],
                chunks: &mut [[[Block; $n]; K]],
            ) {
                for chunk in chunks {
                    let mut x = chunk.each_ref().map(|set| load(set));
                    for four in round_keys.as_chunks::<4>().0 {
                        for &rk in four {
                            let rk = set1(rk);
                            for set in &mut x {
                                let [x0, x1, x2, x3] = *set;
                                *set = [x1, x2, x3, round(x0, x1, x2, x3, rk)];
                            }
                        }
                    }
                    for (set, xi) in chunk.iter_mut().zip(x) {
                        let [x32, x33, x34, x35] = xi;
                        *set = store([x35, x34, x33, x32]);
                    }
                }
            }

            /// `X_{i+4} = X_i ^ L(τ(X_{i+1} ^ X_{i+2} ^ X_{i+3} ^ rk))`,
            /// `L(B) = B ^ (B <<< 24) ^ ((B ^ (B <<< 8) ^ (B <<< 16)) <<< 2)`.
            /// `X_{i+3}`, the newest, joins last.
            #[target_feature(enable = $feature)]
            fn round(x0: V, x1: V, x2: V, x3: V, rk: V) -> V {
                let [s, s8, s16, s24] = sbox_rotations(xor(xor3(x1, x2, rk), x3));
                xor(xor3(x0, s, s24), rotl2(xor3(s, s8, s16)))
            }
        }
    };
}

macro_rules! xmm {
    ($feature:literal) => {
        type V = __m128i;

        #[target_feature(enable = $feature)]
        fn mask(m: &[u8; 16]) -> __m128i {
            load128(m)
        }

        #[target_feature(enable = $feature)]
        fn set1(word: u32) -> __m128i {
            _mm_set1_epi32(word.cast_signed())
        }

        #[target_feature(enable = $feature)]
        fn xor(a: __m128i, b: __m128i) -> __m128i {
            _mm_xor_si128(a, b)
        }

        #[target_feature(enable = $feature)]
        fn xor3(a: __m128i, b: __m128i, c: __m128i) -> __m128i {
            xor(xor(a, b), c)
        }

        #[target_feature(enable = $feature)]
        fn shuffle(a: __m128i, m: __m128i) -> __m128i {
            _mm_shuffle_epi8(a, m)
        }

        #[target_feature(enable = $feature)]
        fn rotl2(a: __m128i) -> __m128i {
            _mm_or_si128(_mm_slli_epi32::<2>(a), _mm_srli_epi32::<30>(a))
        }

        #[target_feature(enable = $feature)]
        fn transpose([a, b, c, d]: [__m128i; 4]) -> [__m128i; 4] {
            let (ab_lo, cd_lo) = (_mm_unpacklo_epi32(a, b), _mm_unpacklo_epi32(c, d));
            let (ab_hi, cd_hi) = (_mm_unpackhi_epi32(a, b), _mm_unpackhi_epi32(c, d));
            [
                _mm_unpacklo_epi64(ab_lo, cd_lo),
                _mm_unpackhi_epi64(ab_lo, cd_lo),
                _mm_unpacklo_epi64(ab_hi, cd_hi),
                _mm_unpackhi_epi64(ab_hi, cd_hi),
            ]
        }

        #[target_feature(enable = $feature)]
        fn load([b0, b1, b2, b3]: &[Block; 4]) -> [__m128i; 4] {
            let swap = mask(&BSWAP32);
            transpose([b0, b1, b2, b3].map(|b| shuffle(load128(b), swap)))
        }

        #[target_feature(enable = $feature)]
        fn store(x: [__m128i; 4]) -> [Block; 4] {
            let swap = mask(&BSWAP32);
            transpose(x).map(|v| store128(shuffle(v, swap)))
        }

        /// `τ` on one word, for the key schedule.
        #[allow(dead_code, reason = "the key schedule runs on two of the widths")]
        #[target_feature(enable = $feature)]
        pub(super) fn tau(word: u32) -> u32 {
            let [s, ..] = sbox_rotations(_mm_cvtsi32_si128(word.cast_signed()));
            _mm_cvtsi128_si32(s).cast_unsigned()
        }
    };
}

macro_rules! ymm {
    ($feature:literal) => {
        type V = __m256i;

        #[target_feature(enable = $feature)]
        fn mask(m: &[u8; 16]) -> __m256i {
            _mm256_broadcastsi128_si256(load128(m))
        }

        #[target_feature(enable = $feature)]
        fn set1(word: u32) -> __m256i {
            _mm256_set1_epi32(word.cast_signed())
        }

        #[target_feature(enable = $feature)]
        fn xor(a: __m256i, b: __m256i) -> __m256i {
            _mm256_xor_si256(a, b)
        }

        #[target_feature(enable = $feature)]
        fn xor3(a: __m256i, b: __m256i, c: __m256i) -> __m256i {
            xor(xor(a, b), c)
        }

        #[target_feature(enable = $feature)]
        fn shuffle(a: __m256i, m: __m256i) -> __m256i {
            _mm256_shuffle_epi8(a, m)
        }

        #[target_feature(enable = $feature)]
        fn rotl2(a: __m256i) -> __m256i {
            _mm256_or_si256(_mm256_slli_epi32::<2>(a), _mm256_srli_epi32::<30>(a))
        }

        #[target_feature(enable = $feature)]
        fn transpose([a, b, c, d]: [__m256i; 4]) -> [__m256i; 4] {
            let (ab_lo, cd_lo) = (_mm256_unpacklo_epi32(a, b), _mm256_unpacklo_epi32(c, d));
            let (ab_hi, cd_hi) = (_mm256_unpackhi_epi32(a, b), _mm256_unpackhi_epi32(c, d));
            [
                _mm256_unpacklo_epi64(ab_lo, cd_lo),
                _mm256_unpackhi_epi64(ab_lo, cd_lo),
                _mm256_unpacklo_epi64(ab_hi, cd_hi),
                _mm256_unpackhi_epi64(ab_hi, cd_hi),
            ]
        }

        /// Register `r` holds blocks `2r` and `2r + 1`, one per lane.
        #[target_feature(enable = $feature)]
        fn load(chunk: &[Block; 8]) -> [__m256i; 4] {
            let swap = mask(&BSWAP32);
            let [b0, b1, b2, b3, b4, b5, b6, b7] = *chunk;
            transpose([[b0, b1], [b2, b3], [b4, b5], [b6, b7]].map(|p| shuffle(load256(&p), swap)))
        }

        #[target_feature(enable = $feature)]
        fn store(x: [__m256i; 4]) -> [Block; 8] {
            let swap = mask(&BSWAP32);
            let [[b0, b1], [b2, b3], [b4, b5], [b6, b7]] =
                transpose(x).map(|v| store256(shuffle(v, swap)));
            [b0, b1, b2, b3, b4, b5, b6, b7]
        }
    };
}

macro_rules! zmm {
    ($feature:literal) => {
        type V = __m512i;

        #[target_feature(enable = $feature)]
        fn mask(m: &[u8; 16]) -> __m512i {
            _mm512_broadcast_i32x4(load128(m))
        }

        #[target_feature(enable = $feature)]
        fn set1(word: u32) -> __m512i {
            _mm512_set1_epi32(word.cast_signed())
        }

        #[target_feature(enable = $feature)]
        fn xor(a: __m512i, b: __m512i) -> __m512i {
            _mm512_xor_si512(a, b)
        }

        #[target_feature(enable = $feature)]
        fn xor3(a: __m512i, b: __m512i, c: __m512i) -> __m512i {
            _mm512_ternarylogic_epi32::<0x96>(a, b, c)
        }

        #[target_feature(enable = $feature)]
        fn shuffle(a: __m512i, m: __m512i) -> __m512i {
            _mm512_shuffle_epi8(a, m)
        }

        #[target_feature(enable = $feature)]
        fn rotl2(a: __m512i) -> __m512i {
            _mm512_rol_epi32::<2>(a)
        }

        #[target_feature(enable = $feature)]
        fn transpose([a, b, c, d]: [__m512i; 4]) -> [__m512i; 4] {
            let (ab_lo, cd_lo) = (_mm512_unpacklo_epi32(a, b), _mm512_unpacklo_epi32(c, d));
            let (ab_hi, cd_hi) = (_mm512_unpackhi_epi32(a, b), _mm512_unpackhi_epi32(c, d));
            [
                _mm512_unpacklo_epi64(ab_lo, cd_lo),
                _mm512_unpackhi_epi64(ab_lo, cd_lo),
                _mm512_unpacklo_epi64(ab_hi, cd_hi),
                _mm512_unpackhi_epi64(ab_hi, cd_hi),
            ]
        }

        /// Register `r` holds blocks `4r` to `4r + 3`, one per lane.
        #[target_feature(enable = $feature)]
        fn load(chunk: &[Block; 16]) -> [__m512i; 4] {
            let swap = mask(&BSWAP32);
            let (quads, _) = chunk.as_chunks::<4>();
            let mut x = [_mm512_setzero_si512(); 4];
            for (v, quad) in x.iter_mut().zip(quads) {
                *v = shuffle(load512(quad), swap);
            }
            transpose(x)
        }

        #[target_feature(enable = $feature)]
        fn store(x: [__m512i; 4]) -> [Block; 16] {
            let swap = mask(&BSWAP32);
            let mut out = [[0; 16]; 16];
            for (quad, v) in out.as_chunks_mut::<4>().0.iter_mut().zip(transpose(x)) {
                *quad = store512(shuffle(v, swap));
            }
            out
        }
    };
}

/// `S` through GF2P8AFFINEQB and GF2P8AFFINEINVQB.
macro_rules! gfni {
    ($feature:literal, $set1_64:ident, $affine:ident, $affine_inv:ident) => {
        #[target_feature(enable = $feature)]
        fn sbox_rotations(x: V) -> [V; 4] {
            let (pre, post) = ($set1_64(PRE_GFNI), $set1_64(POST_GFNI));
            let s = $affine_inv::<0xd3>($affine::<0x3e>(x, pre), post);
            let [_, r8, r16, r24] = &L_ROTATIONS;
            [
                s,
                shuffle(s, mask(r8)),
                shuffle(s, mask(r16)),
                shuffle(s, mask(r24)),
            ]
        }
    };
}

/// `S` through AESENCLAST between nibble lookups, `$aes` on the whole
/// register; the result is in `ShiftRows` order, which the rotations undo.
macro_rules! aes {
    ($feature:literal, $and:ident, $srli_epi16:ident, $set1_epi8:ident, |$y:ident| $aes:expr) => {
        #[target_feature(enable = $feature)]
        fn aes($y: V) -> V {
            $aes
        }

        #[target_feature(enable = $feature)]
        fn affine(x: V, [low, high]: &[[u8; 16]; 2]) -> V {
            let nibble = $set1_epi8(0x0f);
            let lo = $and(x, nibble);
            let hi = $and($srli_epi16::<4>(x), nibble);
            xor(shuffle(mask(low), lo), shuffle(mask(high), hi))
        }

        #[target_feature(enable = $feature)]
        fn sbox_rotations(x: V) -> [V; 4] {
            let shifted = affine(aes(affine(x, &PRE_TABLES)), &POST_TABLES);
            let [r0, r8, r16, r24] = &L_ROTATIONS_ISR;
            [r0, r8, r16, r24].map(|m| shuffle(shifted, mask(m)))
        }
    };
}

width! {
    /// Sixteen blocks per set in 512-bit registers.
    zmm_gfni: "gfni,avx512f,avx512bw", 16, zmm,
        gfni!(_mm512_set1_epi64, _mm512_gf2p8affine_epi64_epi8, _mm512_gf2p8affineinv_epi64_epi8);
}
width! {
    /// Eight blocks per set in 256-bit registers.
    ymm_gfni: "gfni,avx2", 8, ymm,
        gfni!(_mm256_set1_epi64x, _mm256_gf2p8affine_epi64_epi8, _mm256_gf2p8affineinv_epi64_epi8);
}
width! {
    /// Four blocks per set in 128-bit registers, VEX-encoded.
    xmm_gfni: "gfni,avx2", 4, xmm,
        gfni!(_mm_set1_epi64x, _mm_gf2p8affine_epi64_epi8, _mm_gf2p8affineinv_epi64_epi8);
}
width! {
    /// Eight blocks per set in 256-bit registers, VAES's AESENCLAST.
    ymm_vaes: "aes,avx2,vaes", 8, ymm,
        aes!(_mm256_and_si256, _mm256_srli_epi16, _mm256_set1_epi8,
            |y| _mm256_aesenclast_epi128(y, _mm256_setzero_si256()));
}
width! {
    /// Eight blocks per set in 256-bit registers, AESENCLAST on each half.
    ymm_aesni: "aes,avx2", 8, ymm,
        aes!(_mm256_and_si256, _mm256_srli_epi16, _mm256_set1_epi8, |y| {
            let zero = _mm_setzero_si128();
            let low = _mm_aesenclast_si128(_mm256_castsi256_si128(y), zero);
            let high = _mm_aesenclast_si128(_mm256_extracti128_si256::<1>(y), zero);
            _mm256_set_m128i(high, low)
        });
}
width! {
    /// Four blocks per set in 128-bit registers, VEX-encoded.
    xmm_aesni_vex: "aes,avx2", 4, xmm,
        aes!(_mm_and_si128, _mm_srli_epi16, _mm_set1_epi8,
            |y| _mm_aesenclast_si128(y, _mm_setzero_si128()));
}
width! {
    /// Four blocks per set in 128-bit registers.
    xmm_aesni: "aes,ssse3", 4, xmm,
        aes!(_mm_and_si128, _mm_srli_epi16, _mm_set1_epi8,
            |y| _mm_aesenclast_si128(y, _mm_setzero_si128()));
}
