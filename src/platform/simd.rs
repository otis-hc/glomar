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

/// Defines loads (`load fn: array => vector`) and stores (`store fn:
/// vector => array`) through one unaligned load or store intrinsic, for
/// arrays the size of the vector; any other size fails to compile.
macro_rules! moves {
    ($(
        $feature:literal $intrinsic:ident:
        $(load $load:ident: $from:ty => $vector:ty;)*
        $(store $store:ident: $v:ty => $to:ty;)*
    )+) => {$(
        $(
            #[target_feature(enable = $feature)]
            pub(crate) fn $load(array: &$from) -> $vector {
                const { assert!(size_of::<$from>() == size_of::<$vector>()) };
                #[allow(unsafe_code, reason = "unaligned vector load")]
                // SAFETY: reads `size_of::<$vector>()` bytes, all of `array`.
                unsafe {
                    $intrinsic(core::ptr::from_ref(array).cast())
                }
            }
        )*
        $(
            #[target_feature(enable = $feature)]
            pub(crate) fn $store(v: $v) -> $to {
                const { assert!(size_of::<$to>() == size_of::<$v>()) };
                let mut out = <$to>::default();
                #[allow(unsafe_code, reason = "unaligned vector store")]
                // SAFETY: writes `size_of::<$v>()` bytes, all of `out`.
                unsafe {
                    $intrinsic(core::ptr::from_mut(&mut out).cast(), v);
                }
                out
            }
        )*
    )+};
}

moves! {
    "sse2" _mm_loadu_si128:
        load load128: [u8; 16] => __m128i;
        load load_u32x4: [u32; 4] => __m128i;
    "sse2" _mm_storeu_si128:
        store store128: __m128i => [u8; 16];
        store store_u32x4: __m128i => [u32; 4];
        store store_u64x2: __m128i => [u64; 2];
    "avx" _mm256_loadu_si256:
        load load256: [[u8; 16]; 2] => __m256i;
        load load_u128x2: [u128; 2] => __m256i;
        load load_u64x4: [u64; 4] => __m256i;
        load load_i16x16: [i16; 16] => __m256i;
        load load_i32x8: [i32; 8] => __m256i;
        load load_u32x8: [u32; 8] => __m256i;
        load load_u8x32: [u8; 32] => __m256i;
    "avx" _mm256_storeu_si256:
        store store256: __m256i => [[u8; 16]; 2];
        store store_u64x4: __m256i => [u64; 4];
        store store_i16x16: __m256i => [i16; 16];
        store store_i32x8: __m256i => [i32; 8];
        store store_u32x8: __m256i => [u32; 8];
        store store_u8x32: __m256i => [u8; 32];
    "avx512f" _mm512_loadu_si512:
        load load512: [[u8; 16]; 4] => __m512i;
        load load_u128x4: [u128; 4] => __m512i;
        load load_u64x8: [u64; 8] => __m512i;
    "avx512f" _mm512_storeu_si512:
        store store512: __m512i => [[u8; 16]; 4];
        store store_u64x8: __m512i => [u64; 8];
}

/// [`opaque256`] on a 128-bit register.
#[target_feature(enable = "avx")]
pub(crate) fn opaque128(v: __m128i) -> __m128i {
    #[cfg_attr(miri, expect(unused_mut))]
    let mut v = v;
    #[cfg(not(miri))]
    #[allow(
        unsafe_code,
        reason = "the optimisation barrier is an empty inline asm block"
    )]
    // SAFETY: an empty asm block that only claims to read and write one
    // register; it touches no memory, stack or flags.
    unsafe {
        core::arch::asm!("/* {0} */", inout(xmm_reg) v, options(pure, nomem, nostack, preserves_flags));
    }
    v
}

/// `v`, opaque to the optimiser, so LLVM cannot fuse the operations on
/// either side into one outside Intel's DOIT list (VNNI's VPDPWSSD from
/// VPMADDWD and VPADDD, or VBLENDVPS from mask arithmetic), nor split one
/// shuffle into two (PSHUFB by a constant into PSHUFLW and PSHUFHW).
#[target_feature(enable = "avx")]
pub(crate) fn opaque256(v: __m256i) -> __m256i {
    #[cfg_attr(miri, expect(unused_mut))]
    let mut v = v;
    #[cfg(not(miri))]
    #[allow(
        unsafe_code,
        reason = "the optimisation barrier is an empty inline asm block"
    )]
    // SAFETY: an empty asm block that only claims to read and write one
    // register; it touches no memory, stack or flags.
    unsafe {
        core::arch::asm!("/* {0} */", inout(ymm_reg) v, options(pure, nomem, nostack, preserves_flags));
    }
    v
}
