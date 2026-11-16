//! Bitsliced SM4, sixteen blocks at a time, through the bitsliced AES S-box
//! circuit: no table lookups, no secret-dependent branches.
//!
//! Each of the four state words is eight bit planes of 64 bits: bit `i` of
//! byte `m` (big-endian, `m = 0` most significant) of the word of block `b`
//! is bit `4b + m` of plane `i`, which is `crate::aes::soft::pack`'s layout
//! for the words' big-endian bytes in block order. A rotation of the words
//! by whole bytes moves bits within each nibble of every plane; by two bits,
//! it renames planes, the two that cross a byte boundary rotated by a byte.

use super::{POST_AES, POST_AES_C, PRE, PRE_C};
use crate::aes::soft::{Planes, pack, sub_bytes, unpack};
use crate::block::Block;
use crate::platform::zeroize::overwrite;

/// Blocks per bitsliced batch.
const BATCH: usize = 16;

pub(super) fn crypt(round_keys: &[u32; 32], blocks: &mut [Block]) {
    let (batches, rest) = blocks.as_chunks_mut::<BATCH>();
    for batch in batches {
        crypt16(round_keys, batch);
    }
    if !rest.is_empty() {
        let mut batch = [[0; 16]; BATCH];
        batch.iter_mut().zip(rest.iter()).for_each(|(d, s)| *d = *s);
        crypt16(round_keys, &mut batch);
        rest.iter_mut().zip(batch.iter()).for_each(|(d, s)| *d = *s);
        overwrite(&mut batch, [[0; 16]; BATCH]);
    }
}

/// The S-box on each byte of `word` (`τ`), for the key schedule.
pub(super) fn tau(word: u32) -> u32 {
    let mut bytes = [[0; 16]; 4];
    if let Some(first) = bytes.first_mut().and_then(|b| b.first_chunk_mut::<4>()) {
        *first = word.to_be_bytes();
    }
    let mut planes = pack(&bytes);
    let mut s = sbox(&planes);
    let mut out = unpack(s);
    let [[b0, b1, b2, b3, ..], ..] = out;
    overwrite(&mut planes, [0; 8]);
    overwrite(&mut s, [0; 8]);
    overwrite(&mut out, [[0; 16]; 4]);
    overwrite(&mut bytes, [[0; 16]; 4]);
    u32::from_be_bytes([b0, b1, b2, b3])
}

/// The 32 rounds (§6.2) on sixteen blocks; the output is the last four
/// words in reverse order (`R`).
fn crypt16(round_keys: &[u32; 32], blocks: &mut [Block; BATCH]) {
    let mut words = [[[0u8; 16]; 4]; 4];
    for (b, block) in (0..).zip(blocks.iter()) {
        for (word, bytes) in words.iter_mut().zip(block.as_chunks::<4>().0) {
            if let Some(slot) = word.as_flattened_mut().as_chunks_mut::<4>().0.get_mut(b) {
                *slot = *bytes;
            }
        }
    }
    let mut x = words.map(|w| pack(&w));
    for &rk in round_keys {
        let [x0, x1, x2, x3] = x;
        let mut t = xor(&xor(&x1, &x2), &xor(&x3, &broadcast(rk)));
        let mut s = sbox(&t);
        let l = linear(&s);
        x = [x1, x2, x3, xor(&x0, &l)];
        overwrite(&mut t, [0; 8]);
        overwrite(&mut s, [0; 8]);
    }
    let [x32, x33, x34, x35] = x;
    words = [x35, x34, x33, x32].map(unpack);
    for (b, block) in (0..).zip(blocks.iter_mut()) {
        for (bytes, word) in block.as_chunks_mut::<4>().0.iter_mut().zip(&words) {
            if let Some(slot) = word.as_flattened().as_chunks::<4>().0.get(b) {
                *bytes = *slot;
            }
        }
    }
    overwrite(&mut x, [[0; 8]; 4]);
    overwrite(&mut words, [[[0; 16]; 4]; 4]);
}

fn xor(a: &Planes, b: &Planes) -> Planes {
    let mut out = *a;
    out.iter_mut().zip(b).for_each(|(o, b)| *o ^= b);
    out
}

/// A round key in every block.
fn broadcast(rk: u32) -> Planes {
    let mut planes = [0; 8];
    for (plane, i) in planes.iter_mut().zip(0u32..8) {
        // Bit `i` of each byte, the most significant byte lowest.
        let nibble = ((rk >> i.wrapping_add(24)) & 1)
            | ((rk >> i.wrapping_add(16)) & 1) << 1
            | ((rk >> i.wrapping_add(8)) & 1) << 2
            | ((rk >> i) & 1) << 3;
        *plane = u64::from(nibble).wrapping_mul(0x1111_1111_1111_1111);
    }
    planes
}

/// `S` on every byte, as [`super`] decomposes it.
fn sbox(x: &Planes) -> Planes {
    let mut y = affine(PRE, PRE_C, x);
    sub_bytes(&mut y);
    let s = affine(POST_AES, POST_AES_C, &y);
    overwrite(&mut y, [0; 8]);
    s
}

/// `m · x ^ c` on every byte. `m` and `c` are public, but a branch on their
/// bits lets AVX2 LLVM turn it into masked stores (`VPMASKMOVQ`, not in
/// Intel's DOIT table), so they mask instead.
fn affine(m: super::Matrix, c: u8, x: &Planes) -> Planes {
    let mut out = [0; 8];
    for ((plane, row), i) in out.iter_mut().zip(m).zip(0u32..8) {
        for (input, j) in x.iter().zip(0u32..8) {
            *plane ^= input & u64::from(row.wrapping_shr(j) & 1).wrapping_neg();
        }
        *plane ^= u64::from(c.wrapping_shr(i) & 1).wrapping_neg();
    }
    out
}

/// `L` (§6.2): `B ^ (B <<< 2) ^ (B <<< 10) ^ (B <<< 18) ^ (B <<< 24)`,
/// as `B ^ (B <<< 24) ^ ((B ^ (B <<< 8) ^ (B <<< 16)) <<< 2)`.
fn linear(b: &Planes) -> Planes {
    let a = b.map(|p| p ^ rotl8(p) ^ rotl16(p));
    let [a0, a1, a2, a3, a4, a5, a6, a7] = a;
    let a_rotl2 = [rotl8(a6), rotl8(a7), a0, a1, a2, a3, a4, a5];
    let mut out = b.map(|p| p ^ rotl24(p));
    out.iter_mut().zip(a_rotl2).for_each(|(o, r)| *o ^= r);
    out
}

/// The words rotated left by a byte: byte `m` takes byte `m + 1`'s bits.
const fn rotl8(p: u64) -> u64 {
    ((p >> 1) & 0x7777_7777_7777_7777) | ((p << 3) & 0x8888_8888_8888_8888)
}

const fn rotl16(p: u64) -> u64 {
    ((p >> 2) & 0x3333_3333_3333_3333) | ((p << 2) & 0xcccc_cccc_cccc_cccc)
}

const fn rotl24(p: u64) -> u64 {
    ((p >> 3) & 0x1111_1111_1111_1111) | ((p << 1) & 0xeeee_eeee_eeee_eeee)
}
