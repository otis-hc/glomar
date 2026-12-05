//! `Salsa20` on four, eight or sixteen blocks at once in SSSE3, AVX2 or
//! AVX-512 registers, a block per 32-bit lane, with `ChaCha20`'s lane
//! operations. No rotation is by whole bytes, so each is two shifts and an
//! OR, or VPROLD on AVX-512.
//!
//! A last single block goes through the scalar code: on AVX2 (i7-8750H) a
//! pass over any group size costs about two scalar blocks. For the same
//! reason the AVX2 tier takes two to eight blocks in one 256-bit pass, not
//! a 128-bit one.

use super::{
    BLOCK_LEN, advance, apply_scalar, counter, counter_words, quarter_round, salsa_rounds,
    xor_lanes,
};
use crate::hazmat::chacha::x86::{
    add128, add256, add512, load1, rotl128, rotl256, rotl512, store1, transpose128, transpose256,
    transpose512, xor128, xor256, xor512,
};
use crate::hazmat::chacha::{xor_chunks, xor_keystream};
use crate::platform::cpu;
use crate::platform::simd::arch::{_mm_set1_epi32, _mm256_set1_epi32, _mm512_set1_epi32};
use crate::platform::simd::{
    load_u32x4, load_u32x8, load_u32x16, load256, load512, store256, store512,
};
use crate::platform::zeroize::overwrite;

cpu::kernel! { ChaChaAvx512 =>
    pub(super) fn apply_avx512(state: &mut [u32; 16], in_out: &mut [u8]) {
        apply16(state, in_out);
    }
}

cpu::kernel! { ChaChaAvx2 =>
    pub(super) fn apply_avx2(state: &mut [u32; 16], in_out: &mut [u8]) {
        apply8(state, in_out);
    }
}

cpu::kernel! { ChaChaSsse3 =>
    pub(super) fn apply_ssse3(state: &mut [u32; 16], in_out: &mut [u8]) {
        apply4(state, in_out);
    }
}

/// Sixteen blocks at a time while more than eight remain, then eight.
#[target_feature(enable = "avx512f")]
fn apply16(state: &mut [u32; 16], in_out: &mut [u8]) {
    let rest = xor_lanes!(
        state,
        in_out,
        size_of::<[[u8; BLOCK_LEN]; 8]>(),
        4,
        _mm512_set1_epi32,
        load_u32x16,
        add512,
        xor512,
        rotl512,
        transpose512,
        load512,
        store512
    );
    apply8(state, rest);
}

/// Eight blocks at a time while more than one remains.
#[target_feature(enable = "avx2")]
fn apply8(state: &mut [u32; 16], in_out: &mut [u8]) {
    let rest = xor_lanes!(
        state,
        in_out,
        BLOCK_LEN,
        2,
        _mm256_set1_epi32,
        load_u32x8,
        add256,
        xor256,
        rotl256,
        transpose256,
        load256,
        store256
    );
    apply_scalar(state, rest);
}

/// Four blocks at a time while more than one remains.
#[target_feature(enable = "ssse3")]
fn apply4(state: &mut [u32; 16], in_out: &mut [u8]) {
    let rest = xor_lanes!(
        state,
        in_out,
        BLOCK_LEN,
        1,
        _mm_set1_epi32,
        load_u32x4,
        add128,
        xor128,
        rotl128,
        transpose128,
        load1,
        store1
    );
    apply_scalar(state, rest);
}
