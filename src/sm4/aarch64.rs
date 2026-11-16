//! SM4 on `AArch64` (Arm ARM, A64).
//!
//! With the Armv8.2 SM4 instructions, SM4EKEY makes four round keys and
//! SM4E runs four rounds, on a block of big-endian words with `X_i` in
//! lane `i`. Eight blocks interleave, as each SM4E waits for the last.
//!
//! Without them, as the x86 AES-NI tier (see [`super`]): words of four
//! blocks transposed into four registers, the S-box AESE with a zero key
//! between TBL lookups of each nibble, and two sets of four blocks
//! interleaved.

use super::{CK, FK, L_ROTATIONS_ISR, POST_TABLES, PRE_TABLES, expand};
use crate::block::Block;
use crate::platform::asm::sm::{sm4e, sm4ekey};
use crate::platform::cpu;
use crate::platform::neon::{load_u8, load_u32, store_u8, store_u32};
use core::arch::aarch64::{
    uint8x16_t, uint32x4_t, vaeseq_u8, vandq_u8, vdupq_n_u8, vdupq_n_u32, veorq_u8, veorq_u32,
    vextq_u32, vgetq_lane_u32, vqtbl1q_u8, vreinterpretq_u8_u32, vreinterpretq_u32_u8,
    vreinterpretq_u32_u64, vreinterpretq_u64_u32, vrev32q_u8, vrev64q_u32, vshrq_n_u8, vshrq_n_u32,
    vsliq_n_u32, vtrn1q_u32, vtrn1q_u64, vtrn2q_u32, vtrn2q_u64,
};

cpu::kernel! { ArmSm4 =>
    pub(super) fn expand_sm4(key: &[u8; 16]) -> [u32; 32] {
        expand_arm(key)
    }
}

cpu::kernel! { ArmSm4 =>
    pub(super) fn crypt_sm4(round_keys: &[u32; 32], blocks: &mut [Block]) {
        crypt_arm(round_keys, blocks);
    }
}

cpu::kernel! { ArmAesSm4 =>
    pub(super) fn expand_aes(key: &[u8; 16]) -> [u32; 32] {
        expand(key, |word| tau(word))
    }
}

cpu::kernel! { ArmAesSm4 =>
    pub(super) fn crypt_aes(round_keys: &[u32; 32], blocks: &mut [Block]) {
        crypt_neon(round_keys, blocks);
    }
}

#[target_feature(enable = "sm4")]
fn expand_arm(key: &[u8; 16]) -> [u32; 32] {
    let mut k = veorq_u32(words(key), load_u32(&FK));
    let mut round_keys = [0; 32];
    for (rk, ck) in round_keys
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip(CK.as_chunks::<4>().0)
    {
        k = sm4ekey(k, load_u32(ck));
        *rk = store_u32(k);
    }
    round_keys
}

#[target_feature(enable = "sm4")]
fn crypt_arm(round_keys: &[u32; 32], blocks: &mut [Block]) {
    let mut keys = [vdupq_n_u32(0); 8];
    for (k, rk) in keys.iter_mut().zip(round_keys.as_chunks::<4>().0) {
        *k = load_u32(rk);
    }
    let (eights, rest) = blocks.as_chunks_mut::<8>();
    for eight in eights {
        sm4e_blocks(&keys, eight);
    }
    let (fours, rest) = rest.as_chunks_mut::<4>();
    for four in fours {
        sm4e_blocks(&keys, four);
    }
    for block in rest.as_chunks_mut::<1>().0 {
        sm4e_blocks(&keys, block);
    }
}

#[target_feature(enable = "sm4")]
fn sm4e_blocks<const N: usize>(keys: &[uint32x4_t; 8], blocks: &mut [Block; N]) {
    let mut x = blocks.each_ref().map(|b| words(b));
    for &k in keys {
        for xi in &mut x {
            *xi = sm4e(*xi, k);
        }
    }
    for (block, xi) in blocks.iter_mut().zip(x) {
        *block = bytes(xi);
    }
}

#[target_feature(enable = "neon")]
fn words(block: &Block) -> uint32x4_t {
    vreinterpretq_u32_u8(vrev32q_u8(load_u8(block)))
}

/// `R(X_32, X_33, X_34, X_35)`: the lanes reversed, as big-endian bytes.
#[target_feature(enable = "neon")]
fn bytes(x: uint32x4_t) -> Block {
    let reversed = vrev64q_u32(vextq_u32::<2>(x, x));
    store_u8(vrev32q_u8(vreinterpretq_u8_u32(reversed)))
}

#[target_feature(enable = "aes")]
fn crypt_neon(round_keys: &[u32; 32], blocks: &mut [Block]) {
    let (fours, rest) = blocks.as_chunks_mut::<4>();
    let (pairs, single) = fours.as_chunks_mut::<2>();
    neon_blocks::<2>(round_keys, pairs);
    neon_blocks::<1>(round_keys, single.as_chunks_mut::<1>().0);
    if !rest.is_empty() {
        let mut padded = [[[[0; 16]; 4]]];
        let [[four]] = &mut padded;
        four.iter_mut().zip(rest.iter()).for_each(|(d, s)| *d = *s);
        neon_blocks::<1>(round_keys, &mut padded);
        let [[four]] = &padded;
        rest.iter_mut().zip(four).for_each(|(d, s)| *d = *s);
        crate::platform::zeroize::overwrite(&mut padded, [[[[0; 16]; 4]]]);
    }
}

/// The 32 rounds (§6.2) on `K` sets of four blocks.
#[target_feature(enable = "aes")]
fn neon_blocks<const K: usize>(round_keys: &[u32; 32], chunks: &mut [[[Block; 4]; K]]) {
    for chunk in chunks {
        let mut x = chunk
            .each_ref()
            .map(|[b0, b1, b2, b3]| transpose([b0, b1, b2, b3].map(|b| words(b))));
        for four in round_keys.as_chunks::<4>().0 {
            for &rk in four {
                let rk = vdupq_n_u32(rk);
                for set in &mut x {
                    let [x0, x1, x2, x3] = *set;
                    *set = [x1, x2, x3, round(x0, x1, x2, x3, rk)];
                }
            }
        }
        for (blocks, xi) in chunk.iter_mut().zip(x) {
            let [x32, x33, x34, x35] = xi;
            *blocks = transpose([x35, x34, x33, x32]).map(|v| store_u8(vrev32q_u8(u8s(v))));
        }
    }
}

/// As the x86 tiers' `round`.
#[target_feature(enable = "aes")]
fn round(
    x0: uint32x4_t,
    x1: uint32x4_t,
    x2: uint32x4_t,
    x3: uint32x4_t,
    rk: uint32x4_t,
) -> uint32x4_t {
    let [s, s8, s16, s24] = sbox_rotations(veorq_u32(veorq_u32(veorq_u32(x1, x2), rk), x3));
    let a = veorq_u32(veorq_u32(s, s8), s16);
    let rotl2 = vsliq_n_u32::<2>(vshrq_n_u32::<30>(a), a);
    veorq_u32(veorq_u32(veorq_u32(x0, s), s24), rotl2)
}

/// `S` on each byte, then the rotations of `L` by 0, 8, 16 and 24 bits.
#[target_feature(enable = "aes")]
fn sbox_rotations(x: uint32x4_t) -> [uint32x4_t; 4] {
    let y = vaeseq_u8(affine(u8s(x), &PRE_TABLES), vdupq_n_u8(0));
    let shifted = affine(y, &POST_TABLES);
    let [r0, r8, r16, r24] = &L_ROTATIONS_ISR;
    [r0, r8, r16, r24].map(|m| vreinterpretq_u32_u8(vqtbl1q_u8(shifted, load_u8(m))))
}

#[target_feature(enable = "neon")]
fn affine(x: uint8x16_t, [low, high]: &[[u8; 16]; 2]) -> uint8x16_t {
    let lo = vqtbl1q_u8(load_u8(low), vandq_u8(x, vdupq_n_u8(0x0f)));
    let hi = vqtbl1q_u8(load_u8(high), vshrq_n_u8::<4>(x));
    veorq_u8(lo, hi)
}

/// `τ` on one word, for the key schedule.
#[target_feature(enable = "aes")]
fn tau(word: u32) -> u32 {
    let [s, ..] = sbox_rotations(vdupq_n_u32(word));
    vgetq_lane_u32::<0>(s)
}

#[target_feature(enable = "neon")]
fn u8s(v: uint32x4_t) -> uint8x16_t {
    vreinterpretq_u8_u32(v)
}

/// Word `k` of each of four blocks into register `k`, and back.
#[target_feature(enable = "neon")]
fn transpose([a, b, c, d]: [uint32x4_t; 4]) -> [uint32x4_t; 4] {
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
