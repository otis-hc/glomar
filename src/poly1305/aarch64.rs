//! Poly1305 on two blocks at once in 128-bit Advanced SIMD registers, in
//! five 26-bit limbs per 64-bit lane that UMULL multiplies 32 x 32 bits
//! (see [`super::vector`]).

use super::Block;
use super::vector::{lanes, square, to_limbs_wiped};
use crate::fiat::poly1305::{
    fiat_poly1305_carry, fiat_poly1305_loose_field_element as Loose,
    fiat_poly1305_tight_field_element as Tight,
};
use crate::platform::neon::load_u64;
use crate::platform::{cpu, ct};
use core::arch::aarch64::{
    uint64x2_t, vaddq_u64, vaddvq_u64, vandq_u64, vdupq_n_u64, vmovn_u64, vmull_u32, vorrq_u64,
    vshlq_n_u64, vshrq_n_u64,
};

cpu::kernel! { Poly1305Neon =>
    /// Absorbs `pairs` of blocks into `h`, with `r` the clamped key and `r2`
    /// its square.
    // Advanced SIMD is baseline, so this would inline into every caller.
    #[inline(never)]
    pub(super) fn absorb_neon(h: &mut Tight, r: &Loose, r2: &Loose, pairs: &[[Block; 2]]) {
        let [mut t1, mut t2] = [const { Tight([0; 3]) }; 2];
        fiat_poly1305_carry(&mut t1, r);
        fiat_poly1305_carry(&mut t2, r2);
        let t4 = square(&t2);
        absorb(h, &mut to_limbs_wiped([t1, t2, t4]), pairs);
    }
}

lanes!(
    "neon",
    uint64x2_t,
    2,
    vaddq_u64,
    vandq_u64,
    vorrq_u64,
    mul,
    vshlq_n_u64,
    vshrq_n_u64,
    set1
);

/// `powers` are `r`, `r^2` and `r^4`; wiped after.
#[target_feature(enable = "neon")]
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
#[target_feature(enable = "neon")]
fn mul(a: uint64x2_t, b: uint64x2_t) -> uint64x2_t {
    vmull_u32(vmovn_u64(a), vmovn_u64(b))
}

#[inline]
#[target_feature(enable = "neon")]
fn set1(x: i64) -> uint64x2_t {
    vdupq_n_u64(x.cast_unsigned())
}

/// UMULL takes 32-bit operands by type, so there is no 64-bit product for
/// LLVM to emulate, as on x86.
#[inline]
#[target_feature(enable = "neon")]
fn opaque(x: uint64x2_t) -> uint64x2_t {
    x
}

/// Value `i` of `values` in lane `i`.
#[inline]
#[target_feature(enable = "neon")]
fn per_lane(values: [&Limbs; 2]) -> Lanes {
    // Through `ct::opaque`: knowing these limbs fit 32 bits, LLVM turns
    // UMULL into general-register multiplies of extracted lanes.
    let [[a0, a1, a2, a3, a4], [b0, b1, b2, b3, b4]] = values.map(|v| v.map(ct::opaque));
    [
        load_u64(&[a0, b0]),
        load_u64(&[a1, b1]),
        load_u64(&[a2, b2]),
        load_u64(&[a3, b3]),
        load_u64(&[a4, b4]),
    ]
}

/// Blocks 0 and 1 of `pair`, one per lane.
#[inline]
#[target_feature(enable = "neon")]
fn message(pair: &[Block; 2]) -> Lanes {
    let word = |b: Option<&[u8; 8]>| u64::from_le_bytes(*b.unwrap_or(&[0; 8]));
    let [b0, b1] = pair;
    split(
        load_u64(&[word(b0.first_chunk()), word(b1.first_chunk())]),
        load_u64(&[word(b0.last_chunk()), word(b1.last_chunk())]),
    )
}

/// The two lanes of each limb, added.
#[inline]
#[target_feature(enable = "neon")]
fn sum_lanes(h: &Lanes) -> Limbs {
    h.map(|limb| vaddvq_u64(limb))
}
