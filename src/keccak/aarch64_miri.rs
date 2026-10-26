//! `veor3q_u64`, `vrax1q_u64`, `vxarq_u64` and `vbcaxq_u64` for Miri, which
//! cannot execute them: line by line transcriptions of the Execute
//! sections of EOR3, RAX1, XAR and BCAX, from Arm's machine-readable A64
//! ISA (`ISA_A64_xml_A_profile-2026-09`). The intrinsics' operands are, in
//! order, `V{}(n)`, `V{}(m)` and `V{}(a)`. Compiled only under Miri, never
//! into a binary.

#![allow(
    non_snake_case,
    non_upper_case_globals,
    reason = "the pseudocode's names"
)]

use crate::platform::asl::{bits, cat};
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

#[target_feature(enable = "neon")]
pub(super) fn veor3q_u64(a: uint64x2_t, b: uint64x2_t, c: uint64x2_t) -> uint64x2_t {
    let operand1 = from_v(b);
    let operand2 = from_v(a);
    let operand3 = from_v(c);
    to_v(operand2 ^ operand1 ^ operand3)
}

#[target_feature(enable = "neon")]
pub(super) fn vrax1q_u64(a: uint64x2_t, b: uint64x2_t) -> uint64x2_t {
    let Vm = from_v(b);
    let Vn = from_v(a);
    to_v(
        Vn ^ cat(&[
            (u128::from(ROL(half(Vm, 127, 64), 1)), 64),
            (u128::from(ROL(half(Vm, 63, 0), 1)), 64),
        ]),
    )
}

#[target_feature(enable = "neon")]
pub(super) fn vxarq_u64<const IMM6: i32>(a: uint64x2_t, b: uint64x2_t) -> uint64x2_t {
    let imm6 = u32::try_from(IMM6).unwrap();
    let Vm = from_v(b);
    let Vn = from_v(a);
    let tmp = Vn ^ Vm;
    to_v(cat(&[
        (u128::from(ROR(half(tmp, 127, 64), imm6)), 64),
        (u128::from(ROR(half(tmp, 63, 0), imm6)), 64),
    ]))
}

#[target_feature(enable = "neon")]
pub(super) fn vbcaxq_u64(a: uint64x2_t, b: uint64x2_t, c: uint64x2_t) -> uint64x2_t {
    let operand1 = from_v(b);
    let operand2 = from_v(a);
    let operand3 = from_v(c);

    to_v(operand2 ^ (operand1 & !operand3))
}

fn ROL(x: u64, shift: u32) -> u64 {
    x.rotate_left(shift)
}

fn ROR(x: u64, shift: u32) -> u64 {
    x.rotate_right(shift)
}
