//! Loads and stores between arrays and `AArch64` Advanced SIMD registers,
//! through cpu-dispatch's `cast`.

use core::arch::aarch64::{uint8x16_t, uint32x4_t, uint64x2_t};
use cpu_dispatch::cast;

/// Defines a load and a store between `$array` and `$vector`; any other
/// array size fails to compile.
macro_rules! moves {
    ($($load:ident, $store:ident: $array:ty, $vector:ty;)+) => {
    $(
        #[target_feature(enable = "neon")]
        pub(crate) const fn $load(array: &$array) -> $vector {
            cast(*array)
        }

        #[target_feature(enable = "neon")]
        pub(crate) const fn $store(v: $vector) -> $array {
            cast(v)
        }
    )+
    };
}

moves! {
    load_u8, store_u8: [u8; 16], uint8x16_t;
    load_u32, store_u32: [u32; 4], uint32x4_t;
    load_u64, store_u64: [u64; 2], uint64x2_t;
}
