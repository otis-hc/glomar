//! SEED's x86 tiers (Intel Intrinsics Guide) on [`super::vector`]'s rounds:
//! four, eight or sixteen blocks per register set in 128-, 256- or 512-bit
//! registers, the S-boxes through GFNI or AES-NI.

use super::vector::{
    INV_SHIFT_ROWS, ODD_BYTES, POST0_TABLES, POST1_TABLES, PRE_TABLES, ROTL8, ROTL16, ROTL24,
    aes_sboxes, width,
};
use super::{GFNI_S0, GFNI_S1, MIX, PRE};
use crate::block::Block;
use crate::block::affine::{Matrix, gfni_matrix};
use crate::platform::cpu;
use crate::platform::simd::arch::{
    __m128i, __m256i, __m512i, _mm_add_epi32, _mm_aesenclast_si128, _mm_and_si128,
    _mm_gf2p8affine_epi64_epi8, _mm_gf2p8affineinv_epi64_epi8, _mm_set1_epi8, _mm_set1_epi32,
    _mm_set1_epi64x, _mm_setzero_si128, _mm_shuffle_epi8, _mm_srli_epi16, _mm_unpackhi_epi32,
    _mm_unpackhi_epi64, _mm_unpacklo_epi32, _mm_unpacklo_epi64, _mm_xor_si128, _mm256_add_epi32,
    _mm256_aesenclast_epi128, _mm256_and_si256, _mm256_broadcastsi128_si256,
    _mm256_castsi256_si128, _mm256_extracti128_si256, _mm256_gf2p8affine_epi64_epi8,
    _mm256_gf2p8affineinv_epi64_epi8, _mm256_set_m128i, _mm256_set1_epi8, _mm256_set1_epi32,
    _mm256_set1_epi64x, _mm256_setzero_si256, _mm256_shuffle_epi8, _mm256_srli_epi16,
    _mm256_unpackhi_epi32, _mm256_unpackhi_epi64, _mm256_unpacklo_epi32, _mm256_unpacklo_epi64,
    _mm256_xor_si256, _mm512_add_epi32, _mm512_and_si512, _mm512_broadcast_i32x4,
    _mm512_gf2p8affine_epi64_epi8, _mm512_gf2p8affineinv_epi64_epi8, _mm512_set1_epi8,
    _mm512_set1_epi32, _mm512_set1_epi64, _mm512_setzero_si512, _mm512_shuffle_epi8,
    _mm512_srli_epi16, _mm512_ternarylogic_epi32, _mm512_unpackhi_epi32, _mm512_unpackhi_epi64,
    _mm512_unpacklo_epi32, _mm512_unpacklo_epi64, _mm512_xor_si512,
};
use crate::platform::simd::{load128, load256, load512, store128, store256, store512};
use crate::platform::zeroize::overwrite;

/// Byte shuffle: each dword byte-swapped.
const BSWAP32: [u8; 16] = [3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12];

/// An affine map as GF2P8AFFINE takes it: matrix and immediate.
const fn gfni((m, c): (Matrix, u8)) -> (i64, i32) {
    (
        gfni_matrix(m).cast_signed(),
        u32::from_le_bytes([c, 0, 0, 0]).cast_signed(),
    )
}

const PRE_GFNI: i64 = gfni_matrix(PRE).cast_signed();
const S0: (i64, i32) = gfni(GFNI_S0);
const S1: (i64, i32) = gfni(GFNI_S1);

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

cpu::kernel! { SeedGfni512 =>
    pub(super) fn crypt_gfni512(round_keys: &[u32; 32], blocks: &mut [Block]) {
        let rest = gfni512(round_keys, blocks);
        gfni256(round_keys, rest);
    }
}

/// Out of line, so that the 256-bit rest runs beside its frame, not on top.
#[inline(never)]
#[target_feature(enable = "gfni,avx512f,avx512bw")]
fn gfni512<'a>(round_keys: &[u32; 32], blocks: &'a mut [Block]) -> &'a mut [Block] {
    run!(zmm_gfni, 16, round_keys, blocks)
}

cpu::kernel! { SeedGfni256 =>
    pub(super) fn crypt_gfni256(round_keys: &[u32; 32], blocks: &mut [Block]) {
        gfni256(round_keys, blocks);
    }
}

cpu::kernel! { SeedVaesAvx2 =>
    pub(super) fn crypt_vaes_avx2(round_keys: &[u32; 32], blocks: &mut [Block]) {
        let rest = run!(ymm_vaes, 8, round_keys, blocks);
        let rest = run!(xmm_aesni_vex, 4, round_keys, rest);
        tail!(round_keys, rest, xmm_aesni_vex);
    }
}

cpu::kernel! { SeedAesNiAvx2 =>
    pub(super) fn crypt_aesni_avx2(round_keys: &[u32; 32], blocks: &mut [Block]) {
        let rest = run!(ymm_aesni, 8, round_keys, blocks);
        let rest = run!(xmm_aesni_vex, 4, round_keys, rest);
        tail!(round_keys, rest, xmm_aesni_vex);
    }
}

cpu::kernel! { SeedAesNi =>
    pub(super) fn crypt_aesni(round_keys: &[u32; 32], blocks: &mut [Block]) {
        let rest = run!(xmm_aesni, 4, round_keys, blocks);
        tail!(round_keys, rest, xmm_aesni);
    }
}

#[target_feature(enable = "gfni,avx2")]
fn gfni256(round_keys: &[u32; 32], blocks: &mut [Block]) {
    let rest = run!(ymm_gfni, 8, round_keys, blocks);
    let rest = run!(xmm_gfni, 4, round_keys, rest);
    tail!(round_keys, rest, xmm_gfni);
}

/// The operations every width shares, from its intrinsics.
macro_rules! common {
    ($feature:literal, $v:ty, $broadcast:ident, $set1:ident, $set1_8:ident, $xor:ident,
     $and:ident, $add:ident, $srli:ident, $shuffle:ident, $lo32:ident, $hi32:ident,
     $lo64:ident, $hi64:ident) => {
        type V = $v;

        #[target_feature(enable = $feature)]
        fn mask(m: &[u8; 16]) -> V {
            $broadcast(load128(m))
        }

        #[target_feature(enable = $feature)]
        fn set1(word: u32) -> V {
            $set1(word.cast_signed())
        }

        #[target_feature(enable = $feature)]
        fn xor(a: V, b: V) -> V {
            $xor(a, b)
        }

        #[target_feature(enable = $feature)]
        fn and(a: V, b: V) -> V {
            $and(a, b)
        }

        #[target_feature(enable = $feature)]
        fn add(a: V, b: V) -> V {
            $add(a, b)
        }

        /// The low and high nibble of each byte.
        #[allow(dead_code, reason = "the AES widths' affine maps")]
        #[target_feature(enable = $feature)]
        fn nibbles(x: V) -> [V; 2] {
            let nibble = $set1_8(0x0f);
            [$and(x, nibble), $and($srli::<4>(x), nibble)]
        }

        #[target_feature(enable = $feature)]
        fn shuffle(a: V, m: V) -> V {
            $shuffle(a, m)
        }

        #[target_feature(enable = $feature)]
        fn transpose([a, b, c, d]: [V; 4]) -> [V; 4] {
            let (ab_lo, cd_lo) = ($lo32(a, b), $lo32(c, d));
            let (ab_hi, cd_hi) = ($hi32(a, b), $hi32(c, d));
            [
                $lo64(ab_lo, cd_lo),
                $hi64(ab_lo, cd_lo),
                $lo64(ab_hi, cd_hi),
                $hi64(ab_hi, cd_hi),
            ]
        }
    };
}

/// `m ? a : b` bitwise, without a ternary instruction.
macro_rules! select_xor {
    ($feature:literal) => {
        #[target_feature(enable = $feature)]
        fn select(m: V, a: V, b: V) -> V {
            xor(b, and(xor(a, b), m))
        }
    };
}

macro_rules! xmm {
    ($feature:literal $(,)?) => {
        common!(
            $feature,
            __m128i,
            lane,
            _mm_set1_epi32,
            _mm_set1_epi8,
            _mm_xor_si128,
            _mm_and_si128,
            _mm_add_epi32,
            _mm_srli_epi16,
            _mm_shuffle_epi8,
            _mm_unpacklo_epi32,
            _mm_unpackhi_epi32,
            _mm_unpacklo_epi64,
            _mm_unpackhi_epi64
        );
        select_xor!($feature);

        #[target_feature(enable = $feature)]
        fn lane(m: __m128i) -> __m128i {
            m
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
    };
}

macro_rules! ymm {
    ($feature:literal $(,)?) => {
        common!(
            $feature,
            __m256i,
            _mm256_broadcastsi128_si256,
            _mm256_set1_epi32,
            _mm256_set1_epi8,
            _mm256_xor_si256,
            _mm256_and_si256,
            _mm256_add_epi32,
            _mm256_srli_epi16,
            _mm256_shuffle_epi8,
            _mm256_unpacklo_epi32,
            _mm256_unpackhi_epi32,
            _mm256_unpacklo_epi64,
            _mm256_unpackhi_epi64
        );
        select_xor!($feature);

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
    ($feature:literal $(,)?) => {
        common!(
            $feature,
            __m512i,
            _mm512_broadcast_i32x4,
            _mm512_set1_epi32,
            _mm512_set1_epi8,
            _mm512_xor_si512,
            _mm512_and_si512,
            _mm512_add_epi32,
            _mm512_srli_epi16,
            _mm512_shuffle_epi8,
            _mm512_unpacklo_epi32,
            _mm512_unpackhi_epi32,
            _mm512_unpacklo_epi64,
            _mm512_unpackhi_epi64
        );

        #[target_feature(enable = $feature)]
        fn select(m: __m512i, a: __m512i, b: __m512i) -> __m512i {
            _mm512_ternarylogic_epi32::<0xca>(m, a, b)
        }

        /// Register `r` holds blocks `4r` to `4r + 3`, one per lane.
        #[target_feature(enable = $feature)]
        fn load(chunk: &[Block; 16]) -> [__m512i; 4] {
            let swap = mask(&BSWAP32);
            let mut x = [_mm512_setzero_si512(); 4];
            for (v, quad) in x.iter_mut().zip(chunk.as_chunks::<4>().0) {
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

/// The S-boxes as GF2P8AFFINEQB into AES's field, then a GF2P8AFFINEINVQB
/// for each output map.
macro_rules! gfni {
    ($feature:literal, $set1_64:ident, $affine:ident, $affine_inv:ident) => {
        #[target_feature(enable = $feature)]
        fn sboxes(x: V) -> V {
            let p = $affine::<0>(x, $set1_64(PRE_GFNI));
            let y0 = $affine_inv::<{ S0.1 }>(p, $set1_64(S0.0));
            let y1 = $affine_inv::<{ S1.1 }>(p, $set1_64(S1.0));
            select(mask(&ODD_BYTES), y1, y0)
        }
    };
}

/// `$aes` on each half of a 256-bit register, without VAES.
macro_rules! halves {
    ($aes:ident, $y:expr) => {{
        let (y, zero) = ($y, _mm_setzero_si128());
        let low = $aes(_mm256_castsi256_si128(y), zero);
        let high = $aes(_mm256_extracti128_si256::<1>(y), zero);
        _mm256_set_m128i(high, low)
    }};
}

width! {
    /// Sixteen blocks per set in 512-bit registers.
    zmm_gfni: "gfni,avx512f,avx512bw", 16, zmm!(),
        gfni!(_mm512_set1_epi64, _mm512_gf2p8affine_epi64_epi8, _mm512_gf2p8affineinv_epi64_epi8);
}
width! {
    /// Eight blocks per set in 256-bit registers.
    ymm_gfni: "gfni,avx2", 8, ymm!(),
        gfni!(_mm256_set1_epi64x, _mm256_gf2p8affine_epi64_epi8, _mm256_gf2p8affineinv_epi64_epi8);
}
width! {
    /// Four blocks per set in 128-bit registers, VEX-encoded.
    xmm_gfni: "gfni,avx2", 4, xmm!(),
        gfni!(_mm_set1_epi64x, _mm_gf2p8affine_epi64_epi8, _mm_gf2p8affineinv_epi64_epi8);
}
width! {
    /// Eight blocks per set in 256-bit registers, VAES.
    ymm_vaes: "aes,avx2,vaes", 8, ymm!(),
        aes_sboxes!(|y| _mm256_aesenclast_epi128(y, _mm256_setzero_si256()));
}
width! {
    /// Eight blocks per set in 256-bit registers, AES-NI on each half.
    ymm_aesni: "aes,avx2", 8, ymm!(), aes_sboxes!(|y| halves!(_mm_aesenclast_si128, y));
}
width! {
    /// Four blocks per set in 128-bit registers, VEX-encoded.
    xmm_aesni_vex: "aes,avx2", 4, xmm!(),
        aes_sboxes!(|y| _mm_aesenclast_si128(y, _mm_setzero_si128()));
}
width! {
    /// Four blocks per set in 128-bit registers.
    xmm_aesni: "aes,ssse3", 4, xmm!(),
        aes_sboxes!(|y| _mm_aesenclast_si128(y, _mm_setzero_si128()));
}
