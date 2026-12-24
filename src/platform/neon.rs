//! Loads and stores between arrays and `AArch64` Advanced SIMD registers,
//! through cpu-dispatch's `cast`, and a 4x4 word transpose.

use core::arch::aarch64::{
    int32x4_t, uint8x16_t, uint32x4_t, uint64x2_t, vreinterpretq_u32_u64, vreinterpretq_u64_u32,
    vtrn1q_u32, vtrn1q_u64, vtrn2q_u32, vtrn2q_u64,
};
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
    load_i32, store_i32: [i32; 4], int32x4_t;
    load_u64, store_u64: [u64; 2], uint64x2_t;
}

/// Word `k` of each of four registers into register `k`: an involution.
#[target_feature(enable = "neon")]
pub(crate) fn transpose_u32([a, b, c, d]: [uint32x4_t; 4]) -> [uint32x4_t; 4] {
    let (ab0, ab1) = (vtrn1q_u32(a, b), vtrn2q_u32(a, b));
    let (cd0, cd1) = (vtrn1q_u32(c, d), vtrn2q_u32(c, d));
    let join = |lo: uint32x4_t, hi: uint32x4_t, second: bool| {
        let (lo, hi) = (vreinterpretq_u64_u32(lo), vreinterpretq_u64_u32(hi));
        vreinterpretq_u32_u64(if second {
            vtrn2q_u64(lo, hi)
        } else {
            vtrn1q_u64(lo, hi)
        })
    };
    [
        join(ab0, cd0, false),
        join(ab1, cd1, false),
        join(ab0, cd0, true),
        join(ab1, cd1, true),
    ]
}
