//! Unaligned loads and stores between arrays and x86 / x86-64 vector
//! registers, through cpu-dispatch's `cast`. Both architectures have the same
//! intrinsics; `arch` is whichever is compiled.

#[cfg(target_arch = "x86")]
pub(crate) use core::arch::x86 as arch;
#[cfg(target_arch = "x86_64")]
pub(crate) use core::arch::x86_64 as arch;

pub(crate) use super::asm::{opaque128, opaque256, opaque512};
use arch::{__m128i, __m256i, __m512i};
use cpu_dispatch::cast;

/// Defines loads (`load fn: array => vector`) and stores (`store fn:
/// vector => array`) for arrays the size of the vector; any other size fails
/// to compile.
macro_rules! moves {
    ($(
        $feature:literal:
        $(load $load:ident: $from:ty => $vector:ty;)*
        $(store $store:ident: $v:ty => $to:ty;)*
    )+) => {
    $(
        $(
            #[target_feature(enable = $feature)]
            pub(crate) const fn $load(array: &$from) -> $vector {
                cast(*array)
            }
        )*
        $(
            #[target_feature(enable = $feature)]
            pub(crate) const fn $store(v: $v) -> $to {
                cast(v)
            }
        )*
    )+
    };
}

moves! {
    "sse2":
        load load128: [u8; 16] => __m128i;
        load load_lane: [[u8; 16]; 1] => __m128i;
        load load_u32x4: [u32; 4] => __m128i;
        load load_i32x4: [i32; 4] => __m128i;
        load load_u64x2: [u64; 2] => __m128i;
    "sse2":
        store store128: __m128i => [u8; 16];
        store store_lane: __m128i => [[u8; 16]; 1];
        store store_u32x4: __m128i => [u32; 4];
        store store_i32x4: __m128i => [i32; 4];
        store store_u64x2: __m128i => [u64; 2];
    "avx":
        load load256: [[u8; 16]; 2] => __m256i;
        load load_u128x2: [u128; 2] => __m256i;
        load load_u64x4: [u64; 4] => __m256i;
        load load_i16x16: [i16; 16] => __m256i;
        load load_i32x8: [i32; 8] => __m256i;
        load load_u32x8: [u32; 8] => __m256i;
        load load_u8x32: [u8; 32] => __m256i;
    "avx":
        store store256: __m256i => [[u8; 16]; 2];
        store store_u64x4: __m256i => [u64; 4];
        store store_i16x16: __m256i => [i16; 16];
        store store_i32x8: __m256i => [i32; 8];
        store store_u32x8: __m256i => [u32; 8];
        store store_u8x32: __m256i => [u8; 32];
    "avx512f":
        load load512: [[u8; 16]; 4] => __m512i;
        load load_u128x4: [u128; 4] => __m512i;
        load load_u64x8: [u64; 8] => __m512i;
        load load_u32x16: [u32; 16] => __m512i;
        load load_u8x64: [u8; 64] => __m512i;
        load load_blocks64: [[u8; 8]; 8] => __m512i;
    "avx512f":
        store store512: __m512i => [[u8; 16]; 4];
        store store_u64x8: __m512i => [u64; 8];
        store store_blocks64: __m512i => [[u8; 8]; 8];
}

/// `table[i]` for each byte `i` of `index`: a VPERMI2B per half of the table, blended
/// by the top bits.
#[target_feature(enable = "avx512f,avx512bw,avx512vbmi")]
pub(crate) fn lookup256(table: &[u8; 256], index: __m512i) -> __m512i {
    let mut registers = [arch::_mm512_setzero_si512(); 4];
    for (register, quarter) in registers
        .iter_mut()
        .zip(table.as_chunks::<16>().0.as_chunks::<4>().0)
    {
        *register = load512(quarter);
    }
    let [a, b, c, d] = registers;
    arch::_mm512_mask_blend_epi8(
        arch::_mm512_movepi8_mask(index),
        arch::_mm512_permutex2var_epi8(a, index, b),
        arch::_mm512_permutex2var_epi8(c, index, d),
    )
}

/// Transposes eight rows of eight 32-bit lanes: rows interleaved by 32 and
/// 64 bits within the 128-bit halves, which VPERM2I128 then swaps into
/// place.
#[target_feature(enable = "avx2")]
pub(crate) fn transpose_u32x8(r: &mut [__m256i; 8]) {
    use arch::{
        _mm256_permute2x128_si256, _mm256_unpackhi_epi32, _mm256_unpackhi_epi64,
        _mm256_unpacklo_epi32, _mm256_unpacklo_epi64,
    };
    let (lo32, hi32) = (_mm256_unpacklo_epi32, _mm256_unpackhi_epi32);
    let (lo64, hi64) = (_mm256_unpacklo_epi64, _mm256_unpackhi_epi64);
    let [r0, r1, r2, r3, r4, r5, r6, r7] = *r;
    let (a0, a1, a2, a3) = (lo32(r0, r1), hi32(r0, r1), lo32(r2, r3), hi32(r2, r3));
    let (a4, a5, a6, a7) = (lo32(r4, r5), hi32(r4, r5), lo32(r6, r7), hi32(r6, r7));
    let (b0, b1, b2, b3) = (lo64(a0, a2), hi64(a0, a2), lo64(a1, a3), hi64(a1, a3));
    let (b4, b5, b6, b7) = (lo64(a4, a6), hi64(a4, a6), lo64(a5, a7), hi64(a5, a7));
    *r = [
        _mm256_permute2x128_si256::<0x20>(b0, b4),
        _mm256_permute2x128_si256::<0x20>(b1, b5),
        _mm256_permute2x128_si256::<0x20>(b2, b6),
        _mm256_permute2x128_si256::<0x20>(b3, b7),
        _mm256_permute2x128_si256::<0x31>(b0, b4),
        _mm256_permute2x128_si256::<0x31>(b1, b5),
        _mm256_permute2x128_si256::<0x31>(b2, b6),
        _mm256_permute2x128_si256::<0x31>(b3, b7),
    ];
}
