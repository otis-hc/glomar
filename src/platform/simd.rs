//! Unaligned loads and stores between arrays and x86 / x86-64 vector
//! registers: the only raw-pointer accesses of the SIMD code. Both
//! architectures have the same intrinsics; `arch` is whichever is compiled.

#[cfg(target_arch = "x86")]
pub(crate) use core::arch::x86 as arch;
#[cfg(target_arch = "x86_64")]
pub(crate) use core::arch::x86_64 as arch;

use arch::{
    __m128i, __m256i, __m512i, _mm_loadu_si128, _mm_storeu_si128, _mm256_loadu_si256,
    _mm256_storeu_si256, _mm512_loadu_si512, _mm512_storeu_si512,
};

type Block = [u8; 16];

#[target_feature(enable = "sse2")]
pub(crate) fn load128(block: &Block) -> __m128i {
    #[allow(unsafe_code, reason = "unaligned SSE2 load")]
    // SAFETY: reads the 16 bytes of `block`.
    unsafe {
        _mm_loadu_si128(block.as_ptr().cast())
    }
}

#[target_feature(enable = "sse2")]
pub(crate) fn store128(v: __m128i) -> Block {
    let mut out = [0; 16];
    #[allow(unsafe_code, reason = "unaligned SSE2 store")]
    // SAFETY: writes the 16 bytes of `out`.
    unsafe {
        _mm_storeu_si128(out.as_mut_ptr().cast(), v);
    }
    out
}

#[target_feature(enable = "sse2")]
pub(crate) fn store_u32x4(v: __m128i) -> [u32; 4] {
    let mut out = [0; 4];
    #[allow(unsafe_code, reason = "unaligned SSE2 store")]
    // SAFETY: writes the 16 bytes of `out`.
    unsafe {
        _mm_storeu_si128(out.as_mut_ptr().cast(), v);
    }
    out
}

#[target_feature(enable = "sse2")]
pub(crate) fn store_u64x2(v: __m128i) -> [u64; 2] {
    let mut out = [0; 2];
    #[allow(unsafe_code, reason = "unaligned SSE2 store")]
    // SAFETY: writes the 16 bytes of `out`.
    unsafe {
        _mm_storeu_si128(out.as_mut_ptr().cast(), v);
    }
    out
}

#[target_feature(enable = "avx")]
pub(crate) fn load256(blocks: &[Block; 2]) -> __m256i {
    #[allow(unsafe_code, reason = "unaligned AVX load")]
    // SAFETY: reads the 32 bytes of `blocks`.
    unsafe {
        _mm256_loadu_si256(blocks.as_ptr().cast())
    }
}

#[target_feature(enable = "avx")]
pub(crate) fn store256(v: __m256i) -> [Block; 2] {
    let mut out = [[0; 16]; 2];
    #[allow(unsafe_code, reason = "unaligned AVX store")]
    // SAFETY: writes the 32 bytes of `out`.
    unsafe {
        _mm256_storeu_si256(out.as_mut_ptr().cast(), v);
    }
    out
}

#[target_feature(enable = "avx512f")]
pub(crate) fn load512(blocks: &[Block; 4]) -> __m512i {
    #[allow(unsafe_code, reason = "unaligned AVX-512 load")]
    // SAFETY: reads the 64 bytes of `blocks`.
    unsafe {
        _mm512_loadu_si512(blocks.as_ptr().cast())
    }
}

#[target_feature(enable = "avx512f")]
pub(crate) fn store512(v: __m512i) -> [Block; 4] {
    let mut out = [[0; 16]; 4];
    #[allow(unsafe_code, reason = "unaligned AVX-512 store")]
    // SAFETY: writes the 64 bytes of `out`.
    unsafe {
        _mm512_storeu_si512(out.as_mut_ptr().cast(), v);
    }
    out
}

#[target_feature(enable = "avx")]
pub(crate) fn load_u64x4(lanes: &[u64; 4]) -> __m256i {
    #[allow(unsafe_code, reason = "unaligned AVX load")]
    // SAFETY: reads the 32 bytes of `lanes`.
    unsafe {
        _mm256_loadu_si256(lanes.as_ptr().cast())
    }
}

#[target_feature(enable = "avx")]
pub(crate) fn store_u64x4(v: __m256i) -> [u64; 4] {
    let mut out = [0; 4];
    #[allow(unsafe_code, reason = "unaligned AVX store")]
    // SAFETY: writes the 32 bytes of `out`.
    unsafe {
        _mm256_storeu_si256(out.as_mut_ptr().cast(), v);
    }
    out
}

#[target_feature(enable = "avx512f")]
pub(crate) fn load_u64x8(lanes: &[u64; 8]) -> __m512i {
    #[allow(unsafe_code, reason = "unaligned AVX-512 load")]
    // SAFETY: reads the 64 bytes of `lanes`.
    unsafe {
        _mm512_loadu_si512(lanes.as_ptr().cast())
    }
}

#[target_feature(enable = "avx512f")]
pub(crate) fn store_u64x8(v: __m512i) -> [u64; 8] {
    let mut out = [0; 8];
    #[allow(unsafe_code, reason = "unaligned AVX-512 store")]
    // SAFETY: writes the 64 bytes of `out`.
    unsafe {
        _mm512_storeu_si512(out.as_mut_ptr().cast(), v);
    }
    out
}

#[target_feature(enable = "avx")]
pub(crate) fn load_i16x16(lanes: &[i16; 16]) -> __m256i {
    #[allow(unsafe_code, reason = "unaligned AVX load")]
    // SAFETY: reads the 32 bytes of `lanes`.
    unsafe {
        _mm256_loadu_si256(lanes.as_ptr().cast())
    }
}

#[target_feature(enable = "avx")]
pub(crate) fn store_i16x16(v: __m256i) -> [i16; 16] {
    let mut out = [0; 16];
    #[allow(unsafe_code, reason = "unaligned AVX store")]
    // SAFETY: writes the 32 bytes of `out`.
    unsafe {
        _mm256_storeu_si256(out.as_mut_ptr().cast(), v);
    }
    out
}
