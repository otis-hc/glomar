//! `ChaCha20` on four blocks at once in WebAssembly SIMD128, a block per
//! 32-bit lane: the portable rounds on vectors. Rotations by 16 and 8 are
//! byte shuffles, the others two shifts; the transposition back to block
//! order is two rounds of lane shuffles. A last single block goes through the
//! scalar code, which is faster than four lanes for one.

use super::{
    BLOCK_LEN, advance, apply_scalar, chacha_rounds, quarter_round, xor_chunks, xor_keystream,
    xor_lanes,
};
use crate::platform::cpu::ChaChaSimd128;
use crate::platform::simd128;
use crate::platform::zeroize::overwrite;
use core::arch::wasm32::{
    i32x4_add, i32x4_shuffle, i64x2_shuffle, u32x4, u32x4_splat, v128, v128_xor,
};

type Block = [u8; 16];

#[target_feature(enable = "simd128")]
pub(super) fn apply_simd128(_: ChaChaSimd128, state: &mut [u32; 16], in_out: &mut [u8]) {
    let rest = xor_lanes!(
        state,
        in_out,
        BLOCK_LEN,
        1,
        splat,
        u32x4(0, 1, 2, 3),
        add,
        xor,
        rotl,
        transpose,
        load1,
        store1
    );
    apply_scalar(state, rest);
}

#[target_feature(enable = "simd128")]
pub(crate) fn splat(w: i32) -> v128 {
    u32x4_splat(w.cast_unsigned())
}

#[target_feature(enable = "simd128")]
pub(crate) fn add(a: v128, b: v128) -> v128 {
    i32x4_add(a, b)
}

#[target_feature(enable = "simd128")]
pub(crate) fn xor(a: v128, b: v128) -> v128 {
    v128_xor(a, b)
}

macro_rules! rotl {
    ($x:expr, 16) => {
        core::arch::wasm32::i8x16_shuffle::<2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13>(
            $x, $x,
        )
    };
    ($x:expr, 8) => {
        core::arch::wasm32::i8x16_shuffle::<3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14>(
            $x, $x,
        )
    };
    ($x:expr, $n:literal) => {{
        use core::arch::wasm32::{u32x4_shl, u32x4_shr, v128_or};
        let x = $x;
        v128_or(u32x4_shl(x, $n), u32x4_shr(x, 32 - $n))
    }};
}
pub(crate) use rotl;

/// Rows `r` of four words of each block `r`.
#[target_feature(enable = "simd128")]
pub(crate) fn transpose([a, b, c, d]: [v128; 4]) -> [v128; 4] {
    let (ab_lo, cd_lo) = (
        i32x4_shuffle::<0, 4, 1, 5>(a, b),
        i32x4_shuffle::<0, 4, 1, 5>(c, d),
    );
    let (ab_hi, cd_hi) = (
        i32x4_shuffle::<2, 6, 3, 7>(a, b),
        i32x4_shuffle::<2, 6, 3, 7>(c, d),
    );
    [
        i64x2_shuffle::<0, 2>(ab_lo, cd_lo),
        i64x2_shuffle::<1, 3>(ab_lo, cd_lo),
        i64x2_shuffle::<0, 2>(ab_hi, cd_hi),
        i64x2_shuffle::<1, 3>(ab_hi, cd_hi),
    ]
}

#[target_feature(enable = "simd128")]
pub(crate) const fn load1([piece]: &[Block; 1]) -> v128 {
    simd128::load(piece)
}

#[target_feature(enable = "simd128")]
pub(crate) fn store1(v: v128) -> [Block; 1] {
    [simd128::store(v)]
}
