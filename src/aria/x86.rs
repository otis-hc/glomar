//! ARIA's x86 tiers (Intel Intrinsics Guide) on [`super::vector`]'s
//! byte-sliced rounds: sixteen blocks per 128-bit lane in 128-, 256- or
//! 512-bit registers, the S-boxes through GFNI or AES-NI.

use super::vector::{
    POST2_TABLES, PRE4_TABLES, SHIFT_ROWS2, aes_sboxes, bit_reverse, diffusion, flatten,
    interleave, tail, width, words,
};
use super::{GFNI_SB1, GFNI_SB2, GFNI_SB3, GFNI_SB4};
use crate::block::Block;
use crate::block::affine::{IDENTITY, Matrix, gfni_matrix};
use crate::platform::cpu;
use crate::platform::simd::arch::{
    __m128i, __m256i, __m512i, _mm_aesdeclast_si128, _mm_aesenclast_si128, _mm_and_si128,
    _mm_gf2p8affine_epi64_epi8, _mm_gf2p8affineinv_epi64_epi8, _mm_set1_epi8, _mm_set1_epi64x,
    _mm_setzero_si128, _mm_shuffle_epi8, _mm_srli_epi16, _mm_unpackhi_epi8, _mm_unpackhi_epi16,
    _mm_unpackhi_epi32, _mm_unpackhi_epi64, _mm_unpacklo_epi8, _mm_unpacklo_epi16,
    _mm_unpacklo_epi32, _mm_unpacklo_epi64, _mm_xor_si128, _mm256_aesdeclast_epi128,
    _mm256_aesenclast_epi128, _mm256_and_si256, _mm256_broadcastsi128_si256,
    _mm256_castsi256_si128, _mm256_extracti128_si256, _mm256_gf2p8affine_epi64_epi8,
    _mm256_gf2p8affineinv_epi64_epi8, _mm256_set_m128i, _mm256_set1_epi8, _mm256_set1_epi64x,
    _mm256_setzero_si256, _mm256_shuffle_epi8, _mm256_srli_epi16, _mm256_unpackhi_epi8,
    _mm256_unpackhi_epi16, _mm256_unpackhi_epi32, _mm256_unpackhi_epi64, _mm256_unpacklo_epi8,
    _mm256_unpacklo_epi16, _mm256_unpacklo_epi32, _mm256_unpacklo_epi64, _mm256_xor_si256,
    _mm512_and_si512, _mm512_broadcast_i32x4, _mm512_gf2p8affine_epi64_epi8,
    _mm512_gf2p8affineinv_epi64_epi8, _mm512_set1_epi8, _mm512_set1_epi64, _mm512_shuffle_epi8,
    _mm512_srli_epi16, _mm512_unpackhi_epi8, _mm512_unpackhi_epi16, _mm512_unpackhi_epi32,
    _mm512_unpackhi_epi64, _mm512_unpacklo_epi8, _mm512_unpacklo_epi16, _mm512_unpacklo_epi32,
    _mm512_unpacklo_epi64, _mm512_xor_si512,
};
use crate::platform::simd::{load128, load256, load512, store128, store256, store512};

/// An affine map as GF2P8AFFINE takes it: matrix and immediate.
const fn gfni((m, c): (Matrix, u8)) -> (i64, i32) {
    (
        gfni_matrix(m).cast_signed(),
        u32::from_le_bytes([c, 0, 0, 0]).cast_signed(),
    )
}

const INVERSE: i64 = gfni_matrix(IDENTITY).cast_signed();
const SB1: (i64, i32) = gfni(GFNI_SB1);
const SB2: (i64, i32) = gfni(GFNI_SB2);
const SB3: (i64, i32) = gfni(GFNI_SB3);
const SB4: (i64, i32) = gfni(GFNI_SB4);

cpu::kernel! { AriaGfni512 =>
    pub(super) fn crypt_gfni512(keys: &[Block], blocks: &mut [Block]) {
        let (sets, rest) = blocks.as_chunks_mut::<64>();
        zmm_gfni::crypt(keys, sets);
        gfni256(keys, rest);
    }
}

cpu::kernel! { AriaGfni256 =>
    pub(super) fn crypt_gfni256(keys: &[Block], blocks: &mut [Block]) {
        gfni256(keys, blocks);
    }
}

cpu::kernel! { AriaVaesAvx2 =>
    pub(super) fn crypt_vaes_avx2(keys: &[Block], blocks: &mut [Block]) {
        let (sets, rest) = blocks.as_chunks_mut::<32>();
        ymm_vaes::crypt(keys, sets);
        let (sets, rest) = rest.as_chunks_mut::<16>();
        xmm_aesni_vex::crypt(keys, sets);
        tail(keys, rest, |keys, set| xmm_aesni_vex::crypt(keys, set));
    }
}

cpu::kernel! { AriaAesNiAvx2 =>
    pub(super) fn crypt_aesni_avx2(keys: &[Block], blocks: &mut [Block]) {
        let (sets, rest) = blocks.as_chunks_mut::<32>();
        ymm_aesni::crypt(keys, sets);
        let (sets, rest) = rest.as_chunks_mut::<16>();
        xmm_aesni_vex::crypt(keys, sets);
        tail(keys, rest, |keys, set| xmm_aesni_vex::crypt(keys, set));
    }
}

cpu::kernel! { AriaAesNi =>
    pub(super) fn crypt_aesni(keys: &[Block], blocks: &mut [Block]) {
        let (sets, rest) = blocks.as_chunks_mut::<16>();
        xmm_aesni::crypt(keys, sets);
        tail(keys, rest, |keys, set| xmm_aesni::crypt(keys, set));
    }
}

#[target_feature(enable = "gfni,avx2")]
fn gfni256(keys: &[Block], blocks: &mut [Block]) {
    let (sets, rest) = blocks.as_chunks_mut::<32>();
    ymm_gfni::crypt(keys, sets);
    let (sets, rest) = rest.as_chunks_mut::<16>();
    xmm_gfni::crypt(keys, sets);
    tail(keys, rest, |keys, set| xmm_gfni::crypt(keys, set));
}

/// `unpack8` to `unpack64`: the low and high unpacks of each element size.
macro_rules! unpacks {
    ($feature:literal, $($lo:ident, $hi:ident),+) => {
        unpacks!(@fns $feature, [unpack8, unpack16, unpack32, unpack64], $($lo, $hi),+);
    };
    (@fns $feature:literal, [$($name:ident),+], $($lo:ident, $hi:ident),+) => {
        $(
            #[target_feature(enable = $feature)]
            fn $name(a: V, b: V) -> [V; 2] {
                [$lo(a, b), $hi(a, b)]
            }
        )+
    };
}

/// The operations of one register width, from its intrinsics.
macro_rules! ops {
    ($feature:literal, $v:ty, $lanes:literal, $broadcast:ident, $set1:ident, $xor:ident,
     $and:ident, $srli:ident, $shuffle:ident, $load:ident, $store:ident,
     [$($unpack:ident),+]) => {
        type V = $v;
        const LANES: usize = $lanes;

        #[target_feature(enable = $feature)]
        fn mask(m: &[u8; 16]) -> V {
            $broadcast(load128(m))
        }

        #[target_feature(enable = $feature)]
        fn set1(byte: i8) -> V {
            $set1(byte)
        }

        #[target_feature(enable = $feature)]
        fn xor(a: V, b: V) -> V {
            $xor(a, b)
        }

        /// The low and high nibble of each byte.
        #[allow(dead_code, reason = "the AES widths' affine maps")]
        #[target_feature(enable = $feature)]
        fn nibbles(x: V) -> [V; 2] {
            let nibble = $set1(0x0f);
            [$and(x, nibble), $and($srli::<4>(x), nibble)]
        }

        #[target_feature(enable = $feature)]
        fn shuffle(a: V, m: V) -> V {
            $shuffle(a, m)
        }

        #[target_feature(enable = $feature)]
        fn load_lanes(lanes: &[Block; LANES]) -> V {
            $load(lanes)
        }

        #[target_feature(enable = $feature)]
        fn store_lanes(v: V) -> [Block; LANES] {
            $store(v)
        }

        unpacks!($feature, $($unpack),+);
    };
}

macro_rules! xmm {
    ($feature:literal $(,)?) => {
        ops!(
            $feature,
            __m128i,
            1,
            lane,
            _mm_set1_epi8,
            _mm_xor_si128,
            _mm_and_si128,
            _mm_srli_epi16,
            _mm_shuffle_epi8,
            load1,
            store1,
            [
                _mm_unpacklo_epi8,
                _mm_unpackhi_epi8,
                _mm_unpacklo_epi16,
                _mm_unpackhi_epi16,
                _mm_unpacklo_epi32,
                _mm_unpackhi_epi32,
                _mm_unpacklo_epi64,
                _mm_unpackhi_epi64
            ]
        );

        #[target_feature(enable = $feature)]
        fn lane(m: __m128i) -> __m128i {
            m
        }

        #[target_feature(enable = $feature)]
        fn load1([block]: &[Block; 1]) -> __m128i {
            load128(block)
        }

        #[target_feature(enable = $feature)]
        fn store1(v: __m128i) -> [Block; 1] {
            [store128(v)]
        }
    };
}

macro_rules! ymm {
    ($feature:literal $(,)?) => {
        ops!(
            $feature,
            __m256i,
            2,
            _mm256_broadcastsi128_si256,
            _mm256_set1_epi8,
            _mm256_xor_si256,
            _mm256_and_si256,
            _mm256_srli_epi16,
            _mm256_shuffle_epi8,
            load256,
            store256,
            [
                _mm256_unpacklo_epi8,
                _mm256_unpackhi_epi8,
                _mm256_unpacklo_epi16,
                _mm256_unpackhi_epi16,
                _mm256_unpacklo_epi32,
                _mm256_unpackhi_epi32,
                _mm256_unpacklo_epi64,
                _mm256_unpackhi_epi64
            ]
        );
    };
}

macro_rules! zmm {
    ($feature:literal $(,)?) => {
        ops!(
            $feature,
            __m512i,
            4,
            _mm512_broadcast_i32x4,
            _mm512_set1_epi8,
            _mm512_xor_si512,
            _mm512_and_si512,
            _mm512_srli_epi16,
            _mm512_shuffle_epi8,
            load512,
            store512,
            [
                _mm512_unpacklo_epi8,
                _mm512_unpackhi_epi8,
                _mm512_unpacklo_epi16,
                _mm512_unpackhi_epi16,
                _mm512_unpacklo_epi32,
                _mm512_unpackhi_epi32,
                _mm512_unpacklo_epi64,
                _mm512_unpackhi_epi64
            ]
        );
    };
}

/// The S-boxes in place: `SB1` and `SB2` one GF2P8AFFINEINVQB, `SB3` and
/// `SB4` a GF2P8AFFINEQB then the inversion.
macro_rules! gfni {
    ($feature:literal, $set1_64:ident, $affine:ident, $affine_inv:ident) => {
        const SHIFTED: bool = false;

        #[target_feature(enable = $feature)]
        fn sb1(x: V) -> V {
            $affine_inv::<{ SB1.1 }>(x, $set1_64(SB1.0))
        }

        #[target_feature(enable = $feature)]
        fn sb2(x: V) -> V {
            $affine_inv::<{ SB2.1 }>(x, $set1_64(SB2.0))
        }

        #[target_feature(enable = $feature)]
        fn sb3(x: V) -> V {
            let y = $affine::<{ SB3.1 }>(x, $set1_64(SB3.0));
            $affine_inv::<0>(y, $set1_64(INVERSE))
        }

        #[target_feature(enable = $feature)]
        fn sb4(x: V) -> V {
            let y = $affine::<{ SB4.1 }>(x, $set1_64(SB4.0));
            $affine_inv::<0>(y, $set1_64(INVERSE))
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
    /// Sixty-four blocks per set in 512-bit registers.
    zmm_gfni: "gfni,avx512f,avx512bw", 64, zmm!(),
        gfni!(_mm512_set1_epi64, _mm512_gf2p8affine_epi64_epi8, _mm512_gf2p8affineinv_epi64_epi8);
}
width! {
    /// Thirty-two blocks per set in 256-bit registers.
    ymm_gfni: "gfni,avx2", 32, ymm!(),
        gfni!(_mm256_set1_epi64x, _mm256_gf2p8affine_epi64_epi8, _mm256_gf2p8affineinv_epi64_epi8);
}
width! {
    /// Sixteen blocks per set in 128-bit registers, VEX-encoded.
    xmm_gfni: "gfni,avx2", 16, xmm!(),
        gfni!(_mm_set1_epi64x, _mm_gf2p8affine_epi64_epi8, _mm_gf2p8affineinv_epi64_epi8);
}
width! {
    /// Thirty-two blocks per set in 256-bit registers, VAES.
    ymm_vaes: "aes,avx2,vaes", 32, ymm!(), aes_sboxes!(
        |y| _mm256_aesenclast_epi128(y, _mm256_setzero_si256()),
        |z| _mm256_aesdeclast_epi128(z, _mm256_setzero_si256())
    );
}
width! {
    /// Thirty-two blocks per set in 256-bit registers, AES-NI on each half.
    ymm_aesni: "aes,avx2", 32, ymm!(), aes_sboxes!(
        |y| halves!(_mm_aesenclast_si128, y),
        |z| halves!(_mm_aesdeclast_si128, z)
    );
}
width! {
    /// Sixteen blocks per set in 128-bit registers, VEX-encoded.
    xmm_aesni_vex: "aes,avx2", 16, xmm!(), aes_sboxes!(
        |y| _mm_aesenclast_si128(y, _mm_setzero_si128()),
        |z| _mm_aesdeclast_si128(z, _mm_setzero_si128())
    );
}
width! {
    /// Sixteen blocks per set in 128-bit registers.
    xmm_aesni: "aes,ssse3", 16, xmm!(), aes_sboxes!(
        |y| _mm_aesenclast_si128(y, _mm_setzero_si128()),
        |z| _mm_aesdeclast_si128(z, _mm_setzero_si128())
    );
}
