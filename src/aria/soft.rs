//! Bitsliced ARIA, four blocks at a time, in [`crate::aes::soft`]'s layout:
//! byte `j` of block `b` is bit `16 b + j` of each plane, so a block is a
//! 16-bit lane and ARIA's words are its nibbles. The substitution layers are
//! AES's S-box circuit between affine maps chosen per position (`j mod 4`);
//! `A` moves bits within each lane. No table lookups, no secret-dependent
//! branches.

use super::{G, G_C, POST2, POST2_C, SOFT_PRE4, SOFT_PRE4_C};
use crate::aes::soft::{Planes, pack, sub_bytes, unpack};
use crate::block::affine::{IDENTITY, Matrix, PositionAffine};
use crate::block::{BLOCK_LEN, Block};
use crate::platform::zeroize::overwrite;

const BATCH: usize = 4;

const I: (Matrix, u8) = (IDENTITY, 0);
const AFFINE_G: (Matrix, u8) = (G, G_C);
/// `SB1`, `SB2`, `SB3`, `SB4` on positions 0, 1, 2, 3 mod 4, before and
/// after AES's S-box.
const SL1: [PositionAffine; 2] = [
    PositionAffine::new([I, I, AFFINE_G, (SOFT_PRE4, SOFT_PRE4_C)]),
    PositionAffine::new([I, (POST2, POST2_C), AFFINE_G, AFFINE_G]),
];
/// `SB3`, `SB4`, `SB1`, `SB2`.
const SL2: [PositionAffine; 2] = [
    PositionAffine::new([AFFINE_G, (SOFT_PRE4, SOFT_PRE4_C), I, I]),
    PositionAffine::new([AFFINE_G, AFFINE_G, I, (POST2, POST2_C)]),
];

/// Each 16-bit lane of a plane.
const LANES: u64 = 0x0001_0001_0001_0001;
/// The low nibble of each lane: word 0.
const WORD0: u64 = 0x000f * LANES;

pub(super) fn crypt(keys: &[Block], blocks: &mut [Block]) {
    let (batches, rest) = blocks.as_chunks_mut::<BATCH>();
    for batch in batches {
        crypt4(keys, batch);
    }
    if !rest.is_empty() {
        let mut batch = [[0; BLOCK_LEN]; BATCH];
        batch.iter_mut().zip(rest.iter()).for_each(|(d, s)| *d = *s);
        crypt4(keys, &mut batch);
        rest.iter_mut().zip(batch.iter()).for_each(|(d, s)| *d = *s);
        overwrite(&mut batch, [[0; BLOCK_LEN]; BATCH]);
    }
}

/// A round key as this tier keeps it: plane `i`'s lane, bit `j` of it bit
/// `i` of byte `j`, as eight little-endian `u16`s.
pub(super) fn lanes(round_key: Block) -> Block {
    let mut blocks = [[0; BLOCK_LEN]; BATCH];
    if let Some(first) = blocks.first_mut() {
        *first = round_key;
    }
    let mut planes = pack(&blocks);
    let mut out = [0; BLOCK_LEN];
    for (pair, plane) in out.as_chunks_mut::<2>().0.iter_mut().zip(planes) {
        let [b0, b1, ..] = plane.to_le_bytes();
        *pair = [b0, b1];
    }
    overwrite(&mut planes, [0; 8]);
    overwrite(&mut blocks, [[0; BLOCK_LEN]; BATCH]);
    out
}

/// `SL1` (`odd`) or `SL2` on one block, for the key schedule.
pub(super) fn substitute(block: &mut Block, odd: bool) {
    let mut blocks = [[0; BLOCK_LEN]; BATCH];
    if let Some(first) = blocks.first_mut() {
        *first = *block;
    }
    let mut planes = pack(&blocks);
    planes = substitution(&planes, if odd { &SL1 } else { &SL2 });
    blocks = unpack(planes);
    if let Some(first) = blocks.first() {
        *block = *first;
    }
    overwrite(&mut planes, [0; 8]);
    overwrite(&mut blocks, [[0; BLOCK_LEN]; BATCH]);
}

/// §2.3.1 on four blocks: `keys` holds the `n + 1` round keys of `n`
/// rounds, `n` even, as [`lanes`].
fn crypt4(keys: &[Block], blocks: &mut [Block; BATCH]) {
    let Some((last, rounds)) = keys.split_last() else {
        return;
    };
    let Some(([final_odd, final_even], pairs)) = rounds.as_chunks::<2>().0.split_last() else {
        return;
    };
    let mut x = pack(blocks);
    for [odd, even] in pairs {
        x = diffuse(&substitution(&add_key(&x, odd), &SL1));
        x = diffuse(&substitution(&add_key(&x, even), &SL2));
    }
    x = diffuse(&substitution(&add_key(&x, final_odd), &SL1));
    x = add_key(&substitution(&add_key(&x, final_even), &SL2), last);
    *blocks = unpack(x);
    overwrite(&mut x, [0; 8]);
}

fn add_key(x: &Planes, key: &Block) -> Planes {
    let mut out = *x;
    for (plane, pair) in out.iter_mut().zip(key.as_chunks::<2>().0) {
        *plane ^= u64::from(u16::from_le_bytes(*pair)).wrapping_mul(LANES);
    }
    out
}

fn substitution(x: &Planes, [pre, post]: &[PositionAffine; 2]) -> Planes {
    let mut y = pre.apply(x);
    sub_bytes(&mut y);
    let out = post.apply(&y);
    overwrite(&mut y, [0; 8]);
    out
}

/// `A` (see [`super::diffuse`]) on every plane: word `w` is nibble `w` of
/// each lane, byte `k` of it bit `k` of the nibble.
fn diffuse(x: &Planes) -> Planes {
    x.map(|mut p| {
        // M1: each bit of a nibble becomes the XOR of the other three.
        let t = p ^ rotate1(p);
        p ^= t ^ rotate2(t);
        p = diffuse_words(p);
        // DB: word 1 swaps bytes 0-1 and 2-3, word 2 swaps its halves,
        // word 3 is reversed.
        p = delta_swap(p, 0x2050 * LANES, 1);
        p = delta_swap(p, 0x0300 * LANES, 2);
        p = delta_swap(p, 0x1000 * LANES, 3);
        diffuse_words(p)
    })
}

/// `DW` on the nibbles of each lane.
const fn diffuse_words(mut p: u64) -> u64 {
    p ^= (p >> 4) & (WORD0 << 4); // T1 ^= T2
    p ^= (p >> 4) & (WORD0 << 8); // T2 ^= T3
    p ^= (p >> 4) & WORD0; // T0 ^= T1
    p ^= (p << 8) & (WORD0 << 12); // T3 ^= T1
    p ^= (p << 8) & (WORD0 << 8); // T2 ^= T0
    p ^= (p >> 4) & (WORD0 << 4); // T1 ^= T2
    p
}

/// Each nibble rotated so that bit `k` takes bit `k + 1`.
const fn rotate1(p: u64) -> u64 {
    ((p >> 1) & 0x7777_7777_7777_7777) | ((p << 3) & 0x8888_8888_8888_8888)
}

const fn rotate2(p: u64) -> u64 {
    ((p >> 2) & 0x3333_3333_3333_3333) | ((p << 2) & 0xcccc_cccc_cccc_cccc)
}

/// Swaps the bits under `mask` with those `d` above them.
const fn delta_swap(p: u64, mask: u64, d: u32) -> u64 {
    let t = ((p >> d) ^ p) & mask;
    p ^ t ^ (t << d)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The plane form of `A` is the block form.
    #[test]
    fn diffuse_matches_blocks() {
        let blocks: [Block; BATCH] = rand::random();
        let got = unpack(diffuse(&pack(&blocks)));
        assert_eq!(got, blocks.map(super::super::diffuse_block));
    }
}
