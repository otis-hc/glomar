//! `vsha1cq_u32`, `vsha1pq_u32`, `vsha1mq_u32`, `vsha1h_u32`,
//! `vsha1su0q_u32` and `vsha1su1q_u32` for Miri, which cannot execute them:
//! line by line transcriptions of the Execute sections of SHA1C, SHA1P,
//! SHA1M, SHA1H, SHA1SU0 and SHA1SU1 and the shared functions they call,
//! from Arm's machine-readable A64 ISA (`ISA_A64_xml_A_profile-2026-09`).
//! There, `+` on bitvectors is modulo `2^N` (`wrapping_add`), and
//! `V{}(d)`, `V{}(n)`, `V{}(m)` are the intrinsic's operands in order.
//! Compiled only under Miri, never into a binary.

#![allow(
    non_snake_case,
    non_upper_case_globals,
    reason = "the pseudocode's names"
)]

use crate::platform::asl::{bits, cat, field, set_field};
use crate::platform::neon::{load_u32, store_u32};
use core::arch::aarch64::uint32x4_t;

#[target_feature(enable = "neon")]
fn from_v(v: uint32x4_t) -> u128 {
    store_u32(v)
        .iter()
        .rev()
        .fold(0, |acc, &w| acc << 32 | u128::from(w))
}

#[target_feature(enable = "neon")]
fn to_v(x: u128) -> uint32x4_t {
    load_u32(&[0, 1, 2, 3].map(|i| u32::try_from(field(x, i * 32, 32)).unwrap()))
}

fn word(x: u128, hi: u32, lo: u32) -> u32 {
    u32::try_from(bits(x, hi, lo).0).unwrap()
}

/// SHA1C, SHA1P and SHA1M differ only in their function `f`.
#[target_feature(enable = "neon")]
fn sha1_rounds(
    hash_abcd: uint32x4_t,
    hash_e: u32,
    wk: uint32x4_t,
    f: fn(u32, u32, u32) -> u32,
) -> uint32x4_t {
    let mut x = from_v(hash_abcd);
    let mut y = hash_e; // Note: 32 not 128 bits wide
    let w = from_v(wk);

    for e in 0..=3 {
        let t = f(word(x, 63, 32), word(x, 95, 64), word(x, 127, 96));
        y = y
            .wrapping_add(ROL(word(x, 31, 0), 5))
            .wrapping_add(t)
            .wrapping_add(u32::try_from(field(w, e * 32, 32)).unwrap());
        x = set_field(x, 32, 32, u128::from(ROL(word(x, 63, 32), 30)));
        let yx = ROL160(y, x, 32);
        (y, x) = yx;
    }
    to_v(x)
}

#[target_feature(enable = "neon")]
pub(super) fn vsha1cq_u32(hash_abcd: uint32x4_t, hash_e: u32, wk: uint32x4_t) -> uint32x4_t {
    sha1_rounds(hash_abcd, hash_e, wk, SHAchoose)
}

#[target_feature(enable = "neon")]
pub(super) fn vsha1pq_u32(hash_abcd: uint32x4_t, hash_e: u32, wk: uint32x4_t) -> uint32x4_t {
    sha1_rounds(hash_abcd, hash_e, wk, SHAparity)
}

#[target_feature(enable = "neon")]
pub(super) fn vsha1mq_u32(hash_abcd: uint32x4_t, hash_e: u32, wk: uint32x4_t) -> uint32x4_t {
    sha1_rounds(hash_abcd, hash_e, wk, SHAmajority)
}

#[target_feature(enable = "neon")]
pub(super) fn vsha1h_u32(hash_e: u32) -> u32 {
    let operand = hash_e;
    ROL(operand, 30)
}

#[target_feature(enable = "neon")]
pub(super) fn vsha1su0q_u32(w0_3: uint32x4_t, w4_7: uint32x4_t, w8_11: uint32x4_t) -> uint32x4_t {
    let operand1 = from_v(w0_3);
    let operand2 = from_v(w4_7);
    let operand3 = from_v(w8_11);
    let mut result = cat(&[bits(operand2, 63, 0), bits(operand1, 127, 64)]);
    result = result ^ operand1 ^ operand3;
    to_v(result)
}

#[target_feature(enable = "neon")]
pub(super) fn vsha1su1q_u32(tw0_3: uint32x4_t, w12_15: uint32x4_t) -> uint32x4_t {
    let operand1 = from_v(tw0_3);
    let operand2 = from_v(w12_15);
    let T = operand1 ^ (operand2 >> 32);

    let mut result = 0;
    result = set_field(result, 0, 32, u128::from(ROL(word(T, 31, 0), 1)));
    result = set_field(result, 32, 32, u128::from(ROL(word(T, 63, 32), 1)));
    result = set_field(result, 64, 32, u128::from(ROL(word(T, 95, 64), 1)));
    result = set_field(
        result,
        96,
        32,
        u128::from(ROL(word(T, 127, 96), 1) ^ ROL(word(T, 31, 0), 2)),
    );
    to_v(result)
}

fn SHAchoose(x: u32, y: u32, z: u32) -> u32 {
    ((y ^ z) & x) ^ z
}

fn SHAparity(x: u32, y: u32, z: u32) -> u32 {
    x ^ y ^ z
}

fn SHAmajority(x: u32, y: u32, z: u32) -> u32 {
    (x & y) | ((x | y) & z)
}

fn ROL(x: u32, shift: u32) -> u32 {
    x.rotate_left(shift)
}

/// `ROL(y::x, shift)` on the 160-bit `y::x`, split back into `(y, x)`.
fn ROL160(mut y: u32, mut x: u128, shift: u32) -> (u32, u128) {
    for _ in 0..shift {
        let top = y >> 31;
        y = y << 1 | u32::try_from(x >> 127).unwrap();
        x = x << 1 | u128::from(top);
    }
    (y, x)
}
