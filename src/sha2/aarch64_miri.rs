//! `vsha512hq_u64`, `vsha512h2q_u64`, `vsha512su0q_u64` and
//! `vsha512su1q_u64` for Miri, which cannot execute them: line by line
//! transcriptions of the Execute sections of SHA512H, SHA512H2, SHA512SU0
//! and SHA512SU1 and of `SHAmajority`, from Arm's machine-readable A64 ISA
//! (`ISA_A64_xml_A_profile-2026-09`). There, `+` is modulo `2^64`, and
//! `V{}(d)`, `V{}(n)`, `V{}(m)` are the intrinsic's operands in order.
//! Compiled only under Miri, never into a binary.

#![allow(
    non_snake_case,
    non_upper_case_globals,
    reason = "the pseudocode's names"
)]

use crate::platform::asl::{bits, cat, field, set_field};
use crate::platform::neon::{load_u64, store_u64};
use core::arch::aarch64::uint64x2_t;

#[target_feature(enable = "neon")]
fn from_v(v: uint64x2_t) -> u128 {
    let [lo, hi] = store_u64(v);
    u128::from(hi) << 64 | u128::from(lo)
}

#[target_feature(enable = "neon")]
fn to_v(x: u128) -> uint64x2_t {
    load_u64(&[half(x, 63, 0), half(x, 127, 64)])
}

fn half(x: u128, hi: u32, lo: u32) -> u64 {
    u64::try_from(bits(x, hi, lo).0).unwrap()
}

fn set_half(x: u128, lo: u32, value: u64) -> u128 {
    set_field(x, lo, 64, u128::from(value))
}

#[target_feature(enable = "neon")]
pub(super) fn vsha512hq_u64(a: uint64x2_t, b: uint64x2_t, c: uint64x2_t) -> uint64x2_t {
    let mut Vtmp: u128 = 0;
    let mut MSigma1: u64;
    let tmp: u64;
    let x = from_v(b);
    let y = from_v(c);
    let w = from_v(a);

    MSigma1 = ROR(half(y, 127, 64), 14) ^ ROR(half(y, 127, 64), 18) ^ ROR(half(y, 127, 64), 41);
    Vtmp = set_half(
        Vtmp,
        64,
        (half(y, 127, 64) & half(x, 63, 0)) ^ (!half(y, 127, 64) & half(x, 127, 64)),
    );
    Vtmp = set_half(
        Vtmp,
        64,
        half(Vtmp, 127, 64)
            .wrapping_add(MSigma1)
            .wrapping_add(half(w, 127, 64)),
    );
    tmp = half(Vtmp, 127, 64).wrapping_add(half(y, 63, 0));
    MSigma1 = ROR(tmp, 14) ^ ROR(tmp, 18) ^ ROR(tmp, 41);
    Vtmp = set_half(Vtmp, 0, (tmp & half(y, 127, 64)) ^ (!tmp & half(x, 63, 0)));
    Vtmp = set_half(
        Vtmp,
        0,
        half(Vtmp, 63, 0)
            .wrapping_add(MSigma1)
            .wrapping_add(half(w, 63, 0)),
    );
    to_v(Vtmp)
}

#[target_feature(enable = "neon")]
pub(super) fn vsha512h2q_u64(a: uint64x2_t, b: uint64x2_t, c: uint64x2_t) -> uint64x2_t {
    let mut Vtmp: u128 = 0;
    let mut NSigma0: u64;
    let x = from_v(b);
    let y = from_v(c);
    let w = from_v(a);

    NSigma0 = ROR(half(y, 63, 0), 28) ^ ROR(half(y, 63, 0), 34) ^ ROR(half(y, 63, 0), 39);
    Vtmp = set_half(
        Vtmp,
        64,
        SHAmajority(half(x, 63, 0), half(y, 127, 64), half(y, 63, 0)),
    );
    Vtmp = set_half(
        Vtmp,
        64,
        half(Vtmp, 127, 64)
            .wrapping_add(NSigma0)
            .wrapping_add(half(w, 127, 64)),
    );
    NSigma0 =
        ROR(half(Vtmp, 127, 64), 28) ^ ROR(half(Vtmp, 127, 64), 34) ^ ROR(half(Vtmp, 127, 64), 39);
    Vtmp = set_half(
        Vtmp,
        0,
        SHAmajority(half(Vtmp, 127, 64), half(y, 63, 0), half(y, 127, 64)),
    );
    Vtmp = set_half(
        Vtmp,
        0,
        half(Vtmp, 63, 0)
            .wrapping_add(NSigma0)
            .wrapping_add(half(w, 63, 0)),
    );

    to_v(Vtmp)
}

#[target_feature(enable = "neon")]
pub(super) fn vsha512su0q_u64(a: uint64x2_t, b: uint64x2_t) -> uint64x2_t {
    let mut sig0: u64;
    let mut Vtmp: u128 = 0;
    let x = from_v(b);
    let w = from_v(a);
    sig0 = ROR(half(w, 127, 64), 1)
        ^ ROR(half(w, 127, 64), 8)
        ^ zero_ext(cat(&[(0, 7), bits(w, 127, 71)]));
    Vtmp = set_half(Vtmp, 0, half(w, 63, 0).wrapping_add(sig0));
    sig0 =
        ROR(half(x, 63, 0), 1) ^ ROR(half(x, 63, 0), 8) ^ zero_ext(cat(&[(0, 7), bits(x, 63, 7)]));
    Vtmp = set_half(Vtmp, 64, half(w, 127, 64).wrapping_add(sig0));
    to_v(Vtmp)
}

#[target_feature(enable = "neon")]
pub(super) fn vsha512su1q_u64(a: uint64x2_t, b: uint64x2_t, c: uint64x2_t) -> uint64x2_t {
    let mut sig1: u64;
    let mut Vtmp: u128 = 0;
    let x = from_v(b);
    let y = from_v(c);
    let w = from_v(a);

    sig1 = ROR(half(x, 127, 64), 19)
        ^ ROR(half(x, 127, 64), 61)
        ^ zero_ext(cat(&[(0, 6), bits(x, 127, 70)]));
    Vtmp = set_half(
        Vtmp,
        64,
        half(w, 127, 64)
            .wrapping_add(sig1)
            .wrapping_add(half(y, 127, 64)),
    );
    sig1 = ROR(half(x, 63, 0), 19)
        ^ ROR(half(x, 63, 0), 61)
        ^ zero_ext(cat(&[(0, 6), bits(x, 63, 6)]));
    Vtmp = set_half(
        Vtmp,
        0,
        half(w, 63, 0)
            .wrapping_add(sig1)
            .wrapping_add(half(y, 63, 0)),
    );
    to_v(Vtmp)
}

fn SHAmajority(x: u64, y: u64, z: u64) -> u64 {
    (x & y) | ((x | y) & z)
}

fn ROR(x: u64, shift: u32) -> u64 {
    x.rotate_right(shift)
}

/// A 64-bit concatenation as a `u64`.
fn zero_ext(x: u128) -> u64 {
    u64::try_from(field(x, 0, 64)).unwrap()
}
