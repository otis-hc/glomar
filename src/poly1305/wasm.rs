//! Poly1305 on two blocks at once in WebAssembly SIMD128, in five 26-bit
//! limbs per 64-bit lane that `u64x2.extmul_low_u32x4` multiplies 32 x 32
//! bits (see [`super::vector`]).

use super::Block;
use super::vector::{lanes, square, to_limbs_wiped};
use crate::fiat::poly1305::{
    fiat_poly1305_carry, fiat_poly1305_loose_field_element as Loose,
    fiat_poly1305_tight_field_element as Tight,
};
use crate::platform::cpu::Poly1305Simd128;
use crate::platform::ct;
use core::arch::wasm32::{
    i32x4_shuffle, i64x2_add, i64x2_shl, u64x2, u64x2_extmul_low_u32x4, u64x2_extract_lane,
    u64x2_shr, u64x2_splat, v128, v128_and, v128_or,
};

/// Absorbs `pairs` of blocks into `h`, with `r` the clamped key and `r2` its
/// square.
#[inline(never)]
#[target_feature(enable = "simd128")]
pub(super) fn absorb_simd128(
    _: Poly1305Simd128,
    h: &mut Tight,
    r: &Loose,
    r2: &Loose,
    pairs: &[[Block; 2]],
) {
    let [mut t1, mut t2] = [const { Tight([0; 3]) }; 2];
    fiat_poly1305_carry(&mut t1, r);
    fiat_poly1305_carry(&mut t2, r2);
    let t4 = square(&t2);
    absorb(h, &mut to_limbs_wiped([t1, t2, t4]), pairs);
}

lanes!(
    "simd128", v128, 2, i64x2_add, v128_and, v128_or, mul, slli, srli, set1
);

/// `powers` are `r`, `r^2` and `r^4`; wiped after.
#[target_feature(enable = "simd128")]
fn absorb(h: &mut Tight, powers: &mut [Limbs; 3], pairs: &[[Block; 2]]) {
    let [r1, r2, r4] = &*powers;
    let mut start = to_limbs(h);
    horner(
        h,
        pairs,
        per_lane([&start, &[0; 5]]),
        [
            &multiplier(per_lane([r2; 2])),
            &multiplier(per_lane([r4; 2])),
        ],
        [r2, r1],
    );
    wipe(powers);
    overwrite(&mut start, [0; 5]);
}

/// The low 32 bits of each lane of `a` times those of `b`.
#[inline]
#[target_feature(enable = "simd128")]
fn mul(a: v128, b: v128) -> v128 {
    u64x2_extmul_low_u32x4(
        i32x4_shuffle::<0, 2, 0, 2>(a, a),
        i32x4_shuffle::<0, 2, 0, 2>(b, b),
    )
}

#[inline]
#[target_feature(enable = "simd128")]
fn slli<const N: u32>(x: v128) -> v128 {
    i64x2_shl(x, N)
}

#[inline]
#[target_feature(enable = "simd128")]
fn srli<const N: u32>(x: v128) -> v128 {
    u64x2_shr(x, N)
}

#[inline]
#[target_feature(enable = "simd128")]
fn set1(x: i64) -> v128 {
    u64x2_splat(x.cast_unsigned())
}

/// `mul` takes 32-bit operands by shuffle, so there is no 64-bit product for
/// LLVM to emulate, as on x86.
#[inline]
#[target_feature(enable = "simd128")]
const fn opaque(x: v128) -> v128 {
    x
}

/// Value `i` of `values` in lane `i`.
#[inline]
#[target_feature(enable = "simd128")]
fn per_lane(values: [&Limbs; 2]) -> Lanes {
    // Through `ct::opaque`: knowing these limbs fit 32 bits, LLVM may move
    // the products to scalar multiplies of extracted lanes.
    let [[a0, a1, a2, a3, a4], [b0, b1, b2, b3, b4]] = values.map(|v| v.map(ct::opaque));
    [
        u64x2(a0, b0),
        u64x2(a1, b1),
        u64x2(a2, b2),
        u64x2(a3, b3),
        u64x2(a4, b4),
    ]
}

/// Blocks 0 and 1 of `pair`, one per lane.
#[inline]
#[target_feature(enable = "simd128")]
fn message(pair: &[Block; 2]) -> Lanes {
    let word = |b: Option<&[u8; 8]>| u64::from_le_bytes(*b.unwrap_or(&[0; 8]));
    let [b0, b1] = pair;
    split(
        u64x2(word(b0.first_chunk()), word(b1.first_chunk())),
        u64x2(word(b0.last_chunk()), word(b1.last_chunk())),
    )
}

/// The two lanes of each limb, added.
#[inline]
#[target_feature(enable = "simd128")]
fn sum_lanes(h: &Lanes) -> Limbs {
    h.map(|limb| u64x2_extract_lane::<0>(limb).wrapping_add(u64x2_extract_lane::<1>(limb)))
}
