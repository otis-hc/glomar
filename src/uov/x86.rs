//! UOV's vector products on x86 (Intel Intrinsics Guide): PSHUFB tables,
//! 16 bytes per register with SSSE3, 32 with AVX2 (see [`super::vector`]).

use super::gf::Field;
use crate::platform::cpu;

cpu::kernel! { UovAvx2 =>
    pub(super) fn axpy_avx2(field: Field, y: &mut [u8], x: &[u8], c: u8) {
        avx2::axpy(field, y, x, c);
    }
}

cpu::kernel! { UovAvx2 =>
    pub(super) fn outer_avx2(field: Field, ys: &mut [u8], x: &[u8], cs: &[u8]) {
        avx2::outer(field, ys, x, cs);
    }
}

cpu::kernel! { UovAvx2 =>
    pub(super) fn combine_avx2(field: Field, y: &mut [u8], xs: &[u8], cs: &[u8]) {
        avx2::combine(field, y, xs, cs);
    }
}

cpu::kernel! { UovSsse3 =>
    pub(super) fn axpy_ssse3(field: Field, y: &mut [u8], x: &[u8], c: u8) {
        ssse3::axpy(field, y, x, c);
    }
}

cpu::kernel! { UovSsse3 =>
    pub(super) fn outer_ssse3(field: Field, ys: &mut [u8], x: &[u8], cs: &[u8]) {
        ssse3::outer(field, ys, x, cs);
    }
}

cpu::kernel! { UovSsse3 =>
    pub(super) fn combine_ssse3(field: Field, y: &mut [u8], xs: &[u8], cs: &[u8]) {
        ssse3::combine(field, y, xs, cs);
    }
}

mod avx2 {
    use super::super::vector::{bit_masks, kernels};
    use crate::platform::simd::arch::{
        __m256i, _mm256_and_si256, _mm256_set1_epi8, _mm256_setzero_si256, _mm256_shuffle_epi8,
        _mm256_srli_epi16, _mm256_xor_si256,
    };
    use crate::platform::simd::{load_u8x32, store_u8x32};

    type V = __m256i;
    const W: usize = 32;

    #[target_feature(enable = "avx2")]
    fn load(bytes: &[u8; W]) -> V {
        load_u8x32(bytes)
    }

    #[target_feature(enable = "avx2")]
    fn store(v: V) -> [u8; W] {
        store_u8x32(v)
    }

    #[target_feature(enable = "avx2")]
    fn zero() -> V {
        _mm256_setzero_si256()
    }

    #[target_feature(enable = "avx2")]
    fn xor(a: V, b: V) -> V {
        _mm256_xor_si256(a, b)
    }

    #[target_feature(enable = "avx2")]
    fn and(a: V, b: V) -> V {
        _mm256_and_si256(a, b)
    }

    #[target_feature(enable = "avx2")]
    fn splat(x: u8) -> V {
        _mm256_set1_epi8(x.cast_signed())
    }

    #[target_feature(enable = "avx2")]
    fn lookup(table: V, index: V) -> V {
        _mm256_shuffle_epi8(table, index)
    }

    #[target_feature(enable = "avx2")]
    fn low(x: V) -> V {
        and(x, splat(0x0f))
    }

    #[target_feature(enable = "avx2")]
    fn high(x: V) -> V {
        and(_mm256_srli_epi16::<4>(x), splat(0x0f))
    }

    #[target_feature(enable = "avx2")]
    fn masks() -> [V; 4] {
        const MASKS: [[u8; W]; 4] = bit_masks();
        let [m0, m1, m2, m3] = &MASKS;
        [load(m0), load(m1), load(m2), load(m3)]
    }

    kernels!("avx2");
}

mod ssse3 {
    use super::super::vector::{bit_masks, kernels};
    use crate::platform::simd::arch::{
        __m128i, _mm_and_si128, _mm_set1_epi8, _mm_setzero_si128, _mm_shuffle_epi8, _mm_srli_epi16,
        _mm_xor_si128,
    };
    use crate::platform::simd::{load128, store128};

    type V = __m128i;
    const W: usize = 16;

    #[target_feature(enable = "ssse3")]
    fn load(bytes: &[u8; W]) -> V {
        load128(bytes)
    }

    #[target_feature(enable = "ssse3")]
    fn store(v: V) -> [u8; W] {
        store128(v)
    }

    #[target_feature(enable = "ssse3")]
    fn zero() -> V {
        _mm_setzero_si128()
    }

    #[target_feature(enable = "ssse3")]
    fn xor(a: V, b: V) -> V {
        _mm_xor_si128(a, b)
    }

    #[target_feature(enable = "ssse3")]
    fn and(a: V, b: V) -> V {
        _mm_and_si128(a, b)
    }

    #[target_feature(enable = "ssse3")]
    fn splat(x: u8) -> V {
        _mm_set1_epi8(x.cast_signed())
    }

    #[target_feature(enable = "ssse3")]
    fn lookup(table: V, index: V) -> V {
        _mm_shuffle_epi8(table, index)
    }

    #[target_feature(enable = "ssse3")]
    fn low(x: V) -> V {
        and(x, splat(0x0f))
    }

    #[target_feature(enable = "ssse3")]
    fn high(x: V) -> V {
        and(_mm_srli_epi16::<4>(x), splat(0x0f))
    }

    #[target_feature(enable = "ssse3")]
    fn masks() -> [V; 4] {
        const MASKS: [[u8; W]; 4] = bit_masks();
        let [m0, m1, m2, m3] = &MASKS;
        [load(m0), load(m1), load(m2), load(m3)]
    }

    kernels!("ssse3");
}
