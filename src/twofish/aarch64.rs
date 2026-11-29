//! Twofish on `AArch64` Advanced SIMD (Arm ARM, A64): two blocks per
//! register, a two-register TBL for each tagged 4-bit S-box lookup and a
//! one-register TBL for the MDS products and byte moves (see
//! [`super::vector`]).

use super::vector::ODD;
use crate::platform::cpu;
use crate::platform::neon::{load_u8, load_u32, store_u8, store_u32};
use core::arch::aarch64::{
    uint8x16_t, uint8x16x2_t, vaddq_u32, vandq_u8, vbslq_u8, vdupq_n_u8, vdupq_n_u64, veorq_u8,
    vqtbl1q_u8, vqtbl2q_u8, vreinterpretq_u8_u32, vreinterpretq_u8_u64, vreinterpretq_u32_u8,
    vreinterpretq_u64_u8, vrev64q_u32, vshlq_n_u8, vshlq_n_u32, vshrq_n_u8, vshrq_n_u32,
    vsliq_n_u8, vsliq_n_u32, vsriq_n_u32, vzip1q_u64, vzip2q_u64,
};

cpu::kernel! { TwofishNeon =>
    pub(super) fn crypt_neon(key: &Twofish, blocks: &mut [Block], decrypt: bool) {
        run(key, blocks, decrypt);
    }
}

cpu::kernel! { TwofishNeon =>
    pub(super) fn expand_neon(me_mo: &Nibbles, words: usize) -> [u32; 40] {
        expand(me_mo, words)
    }
}

type V = uint8x16_t;
const BLOCKS: usize = 2;
const LANES: usize = 4;
const PAIRS: usize = 2;

#[target_feature(enable = "neon")]
fn xor(a: V, b: V) -> V {
    veorq_u8(a, b)
}

#[target_feature(enable = "neon")]
fn and(a: V, b: V) -> V {
    vandq_u8(a, b)
}

#[target_feature(enable = "neon")]
fn add32(a: V, b: V) -> V {
    vreinterpretq_u8_u32(vaddq_u32(vreinterpretq_u32_u8(a), vreinterpretq_u32_u8(b)))
}

#[target_feature(enable = "neon")]
fn splat16(t: &[u8; 16]) -> V {
    load_u8(t)
}

#[target_feature(enable = "neon")]
fn splat64(x: u64) -> V {
    vreinterpretq_u8_u64(vdupq_n_u64(x))
}

#[target_feature(enable = "neon")]
fn shuffle(v: V, i: V) -> V {
    vqtbl1q_u8(v, i)
}

#[target_feature(enable = "neon")]
fn lookup([q0, q1]: &[[u8; 16]; 2], i: V) -> V {
    vqtbl2q_u8(uint8x16x2_t(load_u8(q0), load_u8(q1)), i)
}

#[target_feature(enable = "neon")]
fn swap_pairs(v: V) -> V {
    vreinterpretq_u8_u32(vrev64q_u32(vreinterpretq_u32_u8(v)))
}

#[target_feature(enable = "neon")]
fn blend_odd(even: V, odd: V) -> V {
    vbslq_u8(load_u8(&ODD), odd, even)
}

#[target_feature(enable = "neon")]
fn rol1(v: V) -> V {
    let w = vreinterpretq_u32_u8(v);
    vreinterpretq_u8_u32(vsliq_n_u32::<1>(vshrq_n_u32::<31>(w), w))
}

#[target_feature(enable = "neon")]
fn ror1(v: V) -> V {
    let w = vreinterpretq_u32_u8(v);
    vreinterpretq_u8_u32(vsriq_n_u32::<1>(vshlq_n_u32::<31>(w), w))
}

#[target_feature(enable = "neon")]
fn split(v: V) -> (V, V) {
    (vshrq_n_u8::<4>(v), and(v, vdupq_n_u8(0x0f)))
}

#[target_feature(enable = "neon")]
fn eight(a: V) -> V {
    and(vshlq_n_u8::<3>(a), vdupq_n_u8(8))
}

#[target_feature(enable = "neon")]
fn join(high: V, low: V) -> V {
    vsliq_n_u8::<4>(low, high)
}

#[target_feature(enable = "neon")]
fn load([a, b]: &[Block; BLOCKS]) -> (V, V) {
    let (a, b) = (
        vreinterpretq_u64_u8(load_u8(a)),
        vreinterpretq_u64_u8(load_u8(b)),
    );
    (
        vreinterpretq_u8_u64(vzip1q_u64(a, b)),
        vreinterpretq_u8_u64(vzip2q_u64(a, b)),
    )
}

#[target_feature(enable = "neon")]
fn store(low: V, high: V) -> [Block; BLOCKS] {
    let (low, high) = (vreinterpretq_u64_u8(low), vreinterpretq_u64_u8(high));
    [
        store_u8(vreinterpretq_u8_u64(vzip1q_u64(low, high))),
        store_u8(vreinterpretq_u8_u64(vzip2q_u64(low, high))),
    ]
}

#[target_feature(enable = "neon")]
fn from_words(w: &[u32; LANES]) -> V {
    vreinterpretq_u8_u32(load_u32(w))
}

#[target_feature(enable = "neon")]
fn to_words(v: V) -> [u32; LANES] {
    store_u32(vreinterpretq_u32_u8(v))
}

super::vector::rounds!("neon");
