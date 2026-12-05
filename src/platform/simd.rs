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
        load load_u32x4: [u32; 4] => __m128i;
        load load_u64x2: [u64; 2] => __m128i;
    "sse2":
        store store128: __m128i => [u8; 16];
        store store_u32x4: __m128i => [u32; 4];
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
    "avx512f":
        store store512: __m512i => [[u8; 16]; 4];
        store store_u64x8: __m512i => [u64; 8];
}
