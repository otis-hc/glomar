//! `ChaCha20` on four blocks at once in 128-bit Advanced SIMD registers, a
//! block per 32-bit lane: the portable rounds on vectors. Rotations are a
//! shift and SRI (shift right and insert), and the transposition back to
//! block order uses ZIP1 and ZIP2.

use super::{BLOCK_LEN, blocks, chacha_rounds, quarter_round, xor_blocks};
use crate::platform::cpu;
use crate::platform::neon::{load_u32, store_u8};
use crate::platform::zeroize::overwrite;
use core::arch::aarch64::{
    uint32x4_t, vaddq_u32, vdupq_n_u32, veorq_u32, vreinterpretq_u8_u32, vreinterpretq_u32_u64,
    vreinterpretq_u64_u32, vshlq_n_u32, vsriq_n_u32, vzip1q_u32, vzip1q_u64, vzip2q_u32,
    vzip2q_u64,
};

type Block = [u8; 16];

pub(super) fn apply_neon(_: cpu::ChaChaNeon, state: &mut [u32; 16], in_out: &mut [u8]) {
    #[allow(unsafe_code, reason = "calls an Advanced SIMD function")]
    // SAFETY: the token proves Advanced SIMD is available.
    unsafe {
        apply4(state, in_out);
    }
}

#[target_feature(enable = "neon")]
fn apply4(state: &mut [u32; 16], in_out: &mut [u8]) {
    xor_blocks(state, in_out, 0, |s| blocks4(s));
}

#[target_feature(enable = "neon")]
fn blocks4(state: &[u32; 16]) -> [[u8; BLOCK_LEN]; 4] {
    let offsets = load_u32(&[0, 1, 2, 3]);
    blocks!(state, 1, splat, offsets, add, xor, rotl, transpose, store1)
}

#[target_feature(enable = "neon")]
fn splat(w: i32) -> uint32x4_t {
    vdupq_n_u32(w.cast_unsigned())
}

#[target_feature(enable = "neon")]
fn add(a: uint32x4_t, b: uint32x4_t) -> uint32x4_t {
    vaddq_u32(a, b)
}

#[target_feature(enable = "neon")]
fn xor(a: uint32x4_t, b: uint32x4_t) -> uint32x4_t {
    veorq_u32(a, b)
}

macro_rules! rotl {
    ($x:expr, $n:literal) => {{
        let x = $x;
        vsriq_n_u32::<{ 32 - $n }>(vshlq_n_u32::<$n>(x), x)
    }};
}
use rotl;

/// Rows `r` of four words of each block `r`.
#[target_feature(enable = "neon")]
fn transpose([a, b, c, d]: [uint32x4_t; 4]) -> [uint32x4_t; 4] {
    let (ab_lo, cd_lo) = (vzip1q_u32(a, b), vzip1q_u32(c, d));
    let (ab_hi, cd_hi) = (vzip2q_u32(a, b), vzip2q_u32(c, d));
    let zip = |f: fn(_, _) -> _, x: uint32x4_t, y: uint32x4_t| {
        vreinterpretq_u32_u64(f(vreinterpretq_u64_u32(x), vreinterpretq_u64_u32(y)))
    };
    [
        zip(vzip1q_u64, ab_lo, cd_lo),
        zip(vzip2q_u64, ab_lo, cd_lo),
        zip(vzip1q_u64, ab_hi, cd_hi),
        zip(vzip2q_u64, ab_hi, cd_hi),
    ]
}

#[target_feature(enable = "neon")]
fn store1(v: uint32x4_t) -> [Block; 1] {
    [store_u8(vreinterpretq_u8_u32(v))]
}
