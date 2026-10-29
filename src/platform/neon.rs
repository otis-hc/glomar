//! Loads and stores between arrays and `AArch64` Advanced SIMD registers:
//! the only raw-pointer accesses of the Arm SIMD code.

use core::arch::aarch64::{
    uint8x16_t, uint32x4_t, uint64x2_t, vld1q_u8, vld1q_u32, vld1q_u64, vst1q_u8, vst1q_u32,
    vst1q_u64,
};

/// Defines a load and a store between `$array` and `$vector` by LD1 and
/// ST1, which need no alignment; any other array size fails to compile.
macro_rules! moves {
    ($($load:ident, $store:ident: $array:ty, $vector:ty, $ld1:ident, $st1:ident;)+) => {$(
        #[target_feature(enable = "neon")]
        pub(crate) fn $load(array: &$array) -> $vector {
            const { assert!(size_of::<$array>() == size_of::<$vector>()) };
            #[allow(unsafe_code, reason = "Advanced SIMD load")]
            // SAFETY: reads `size_of::<$vector>()` bytes, all of `array`.
            unsafe {
                $ld1(array.as_ptr())
            }
        }

        #[target_feature(enable = "neon")]
        pub(crate) fn $store(v: $vector) -> $array {
            const { assert!(size_of::<$array>() == size_of::<$vector>()) };
            let mut out = <$array>::default();
            #[allow(unsafe_code, reason = "Advanced SIMD store")]
            // SAFETY: writes `size_of::<$vector>()` bytes, all of `out`.
            unsafe {
                $st1(out.as_mut_ptr(), v);
            }
            out
        }
    )+};
}

moves! {
    load_u8, store_u8: [u8; 16], uint8x16_t, vld1q_u8, vst1q_u8;
    load_u32, store_u32: [u32; 4], uint32x4_t, vld1q_u32, vst1q_u32;
    load_u64, store_u64: [u64; 2], uint64x2_t, vld1q_u64, vst1q_u64;
}
