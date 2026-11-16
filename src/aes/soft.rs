//! Bitsliced AES, four blocks at a time.
//!
//! The 64 bytes of four blocks live in eight bit planes: bit `p` of plane `i`
//! is bit `i` of byte `p`, so byte `j` of block `b` is bit `16 b + j`, at row
//! `j & 3`, column `j >> 2` of the state (FIPS 197 §3.4). `SubBytes` is a
//! Boolean circuit, the other steps are fixed shifts: no table lookups, no
//! secret-dependent branches.

use super::{Block, MAX_ROUNDS};
use crate::platform::zeroize::overwrite;

/// One bit plane per bit of a byte.
pub(crate) type Planes = [u64; 8];

/// One block's lane of a plane.
type Lane = u16;

/// Bitsliced round keys. A round key is the same in all four blocks, so
/// each plane keeps one lane and [`add_round_key`] repeats it.
#[derive(Clone)]
pub(super) struct RoundKeys([[Lane; 8]; MAX_ROUNDS + 1]);

impl RoundKeys {
    pub(super) const ZERO: Self = Self([[0; 8]; MAX_ROUNDS + 1]);

    pub(super) fn new(round_keys: &[Block; MAX_ROUNDS + 1]) -> Self {
        let mut lanes = [[0; 8]; MAX_ROUNDS + 1];
        for (lane, key) in lanes.iter_mut().zip(round_keys) {
            let mut planes = pack(&[*key, [0; 16], [0; 16], [0; 16]]);
            for (l, plane) in lane.iter_mut().zip(planes) {
                let [a, b, ..] = plane.to_le_bytes();
                *l = Lane::from_le_bytes([a, b]);
            }
            overwrite(&mut planes, [0; 8]);
        }
        Self(lanes)
    }
}

impl Drop for RoundKeys {
    fn drop(&mut self) {
        overwrite(&mut self.0, [[0; 8]; MAX_ROUNDS + 1]);
    }
}

/// `SubWord` for the key schedule (FIPS 197 §5.2).
pub(super) fn sub_word(word: u32) -> u32 {
    let mut blocks = [[0; 16]; 4];
    let [a, b, c, d] = word.to_le_bytes();
    blocks[0][..4].copy_from_slice(&[a, b, c, d]);
    let mut planes = pack(&blocks);
    sub_bytes(&mut planes);
    let [[a, b, c, d, ..], ..] = unpack(planes);
    overwrite(&mut planes, [0; 8]);
    overwrite(&mut blocks, [[0; 16]; 4]);
    u32::from_le_bytes([a, b, c, d])
}

pub(super) fn encrypt_blocks(keys: &RoundKeys, rounds: usize, blocks: &mut [Block]) {
    each_four(blocks, |four| encrypt4(keys, rounds, four));
}

pub(super) fn decrypt_blocks(keys: &RoundKeys, rounds: usize, blocks: &mut [Block]) {
    each_four(blocks, |four| decrypt4(keys, rounds, four));
}

/// Runs `f` on groups of four blocks, padding the last group.
fn each_four(blocks: &mut [Block], mut f: impl FnMut(&mut [Block; 4])) {
    let (fours, rest) = blocks.as_chunks_mut::<4>();
    for four in fours {
        f(four);
    }
    if !rest.is_empty() {
        let mut four = [[0; 16]; 4];
        four.iter_mut().zip(rest.iter()).for_each(|(d, s)| *d = *s);
        f(&mut four);
        rest.iter_mut().zip(four).for_each(|(d, s)| *d = s);
        overwrite(&mut four, [[0; 16]; 4]);
    }
}

/// The first, middle and last round keys.
fn split(keys: &RoundKeys, rounds: usize) -> (&[Lane; 8], &[[Lane; 8]], &[Lane; 8]) {
    let [first, ..] = &keys.0;
    let middle = keys.0.get(1..rounds).unwrap_or_default();
    let last = keys.0.get(rounds).unwrap_or(first);
    (first, middle, last)
}

/// FIPS 197 §5.1, `Cipher()`.
fn encrypt4(keys: &RoundKeys, rounds: usize, blocks: &mut [Block; 4]) {
    let (first, middle, last) = split(keys, rounds);
    let mut state = pack(blocks);
    add_round_key(&mut state, first);
    for key in middle {
        sub_bytes(&mut state);
        state = state.map(shift_rows);
        mix_columns(&mut state);
        add_round_key(&mut state, key);
    }
    sub_bytes(&mut state);
    state = state.map(shift_rows);
    add_round_key(&mut state, last);
    *blocks = unpack(state);
}

/// FIPS 197 §5.3, `InvCipher()`.
fn decrypt4(keys: &RoundKeys, rounds: usize, blocks: &mut [Block; 4]) {
    let (first, middle, last) = split(keys, rounds);
    let mut state = pack(blocks);
    add_round_key(&mut state, last);
    for key in middle.iter().rev() {
        state = state.map(inv_shift_rows);
        inv_sub_bytes(&mut state);
        add_round_key(&mut state, key);
        inv_mix_columns(&mut state);
    }
    state = state.map(inv_shift_rows);
    inv_sub_bytes(&mut state);
    add_round_key(&mut state, first);
    *blocks = unpack(state);
}

/// `AESRound(blocks[i], keys[i])` for each `i` (`SubBytes`, `ShiftRows`,
/// `MixColumns`, `AddRoundKey`), as AEGIS uses it.
pub(super) fn round4(blocks: &mut [Block; 4], keys: &[Block; 4]) {
    let mut state = pack(blocks);
    sub_bytes(&mut state);
    state = state.map(shift_rows);
    mix_columns(&mut state);
    for (s, k) in state.iter_mut().zip(pack(keys)) {
        *s ^= k;
    }
    *blocks = unpack(state);
    overwrite(&mut state, [0; 8]);
}

fn add_round_key(state: &mut Planes, key: &[Lane; 8]) {
    for (s, &k) in state.iter_mut().zip(key) {
        *s ^= u64::from(k).wrapping_mul(0x0001_0001_0001_0001);
    }
}

/// A 16-bit pattern repeated in each block's lane.
const fn lanes(pattern: u64) -> u64 {
    pattern | pattern << 16 | pattern << 32 | pattern << 48
}

/// Row `r` (bits `r + 4c` of each lane) rotates left by `r` columns.
const fn shift_rows(x: u64) -> u64 {
    (x & lanes(0x1111))
        | ((x >> 4) & lanes(0x0222))
        | ((x << 12) & lanes(0x2000))
        | ((x >> 8) & lanes(0x0044))
        | ((x << 8) & lanes(0x4400))
        | ((x >> 12) & lanes(0x0008))
        | ((x << 4) & lanes(0x8880))
}

const fn inv_shift_rows(x: u64) -> u64 {
    (x & lanes(0x1111))
        | ((x << 4) & lanes(0x2220))
        | ((x >> 12) & lanes(0x0002))
        | ((x >> 8) & lanes(0x0044))
        | ((x << 8) & lanes(0x4400))
        | ((x >> 4) & lanes(0x0888))
        | ((x << 12) & lanes(0x8000))
}

/// Byte `r` of each column receives byte `r + 1` (mod 4).
const fn rot1(x: u64) -> u64 {
    ((x >> 1) & lanes(0x7777)) | ((x << 3) & lanes(0x8888))
}

/// Byte `r` of each column receives byte `r + 2` (mod 4).
const fn rot2(x: u64) -> u64 {
    ((x >> 2) & lanes(0x3333)) | ((x << 2) & lanes(0xcccc))
}

/// Multiplication by `x` in GF(2^8) mod `x^8 + x^4 + x^3 + x + 1`.
const fn xtime(t: Planes) -> Planes {
    let [t0, t1, t2, t3, t4, t5, t6, t7] = t;
    [t7, t0 ^ t7, t1, t2 ^ t7, t3 ^ t7, t4, t5, t6]
}

/// `2 a_r + 3 a_{r+1} + a_{r+2} + a_{r+3}`
/// `= 2 (a_r + a_{r+1}) + a_{r+1} + a_{r+2} + a_{r+3}` (FIPS 197 §5.1.3).
fn mix_columns(state: &mut Planes) {
    let r1 = state.map(rot1);
    let mut doubled = [0; 8];
    for ((d, a), r) in doubled.iter_mut().zip(*state).zip(r1) {
        *d = a ^ r;
    }
    for ((s, d), r) in state.iter_mut().zip(xtime(doubled)).zip(r1) {
        let r2 = rot2(*s);
        *s = d ^ r ^ r2 ^ rot1(r2);
    }
}

/// `InvMixColumns` is `MixColumns` after `a_r += 4 (a_r + a_{r+2})`, since the
/// circulant `[14 11 13 9]` is `[2 3 1 1]` times `[5 0 4 0]`.
fn inv_mix_columns(state: &mut Planes) {
    let mut sum = [0; 8];
    for (t, a) in sum.iter_mut().zip(*state) {
        *t = a ^ rot2(a);
    }
    for (s, t) in state.iter_mut().zip(xtime(xtime(sum))) {
        *s ^= t;
    }
    mix_columns(state);
}

/// The inverse affine map of the S-box, with its constant: `G(v) =
/// L^-1(v + 0x63)`, i.e. `b_i = v_{i+2} + v_{i+5} + v_{i+7} + 0x05_i`.
const fn inv_affine(v: Planes) -> Planes {
    let [v0, v1, v2, v3, v4, v5, v6, v7] = v;
    [
        !(v2 ^ v5 ^ v7),
        v3 ^ v6 ^ v0,
        !(v4 ^ v7 ^ v1),
        v5 ^ v0 ^ v2,
        v6 ^ v1 ^ v3,
        v7 ^ v2 ^ v4,
        v0 ^ v3 ^ v5,
        v1 ^ v4 ^ v6,
    ]
}

/// `S^-1 = G ∘ S ∘ G`: S is an affine map after inversion and inversion is
/// an involution, so `inv(z) = G(S(z))` and `S^-1(y) = inv(G(y))`.
const fn inv_sub_bytes(state: &mut Planes) {
    *state = inv_affine(*state);
    sub_bytes(state);
    *state = inv_affine(*state);
}

/// The AES S-box as Boyar and Peralta's 113-gate circuit ("A depth-16
/// circuit for the AES S-box", 2011), in its three layers. `x0` is the most
/// significant bit; names follow the paper.
pub(crate) const fn sub_bytes(state: &mut Planes) {
    *state = bottom_layer(middle_layer(top_layer(*state)));
}

/// `y1..=y21` and `x7`.
#[allow(clippy::many_single_char_names, reason = "the paper's gate names")]
const fn top_layer(x: Planes) -> [u64; 22] {
    let [x7, x6, x5, x4, x3, x2, x1, x0] = x;
    // Top linear transformation.
    let y14 = x3 ^ x5;
    let y13 = x0 ^ x6;
    let y9 = x0 ^ x3;
    let y8 = x0 ^ x5;
    let t0 = x1 ^ x2;
    let y1 = t0 ^ x7;
    let y4 = y1 ^ x3;
    let y12 = y13 ^ y14;
    let y2 = y1 ^ x0;
    let y5 = y1 ^ x6;
    let y3 = y5 ^ y8;
    let t1 = x4 ^ y12;
    let y15 = t1 ^ x5;
    let y20 = t1 ^ x1;
    let y6 = y15 ^ x7;
    let y10 = y15 ^ t0;
    let y11 = y20 ^ y9;
    let y7 = x7 ^ y11;
    let y17 = y10 ^ y11;
    let y19 = y10 ^ y8;
    let y16 = t0 ^ y11;
    let y21 = y13 ^ y16;
    let y18 = x0 ^ y16;

    [
        y1, y2, y3, y4, y5, y6, y7, y8, y9, y10, y11, y12, y13, y14, y15, y16, y17, y18, y19, y20,
        y21, x7,
    ]
}

/// `z0..=z17`.
const fn middle_layer(y: [u64; 22]) -> [u64; 18] {
    let [
        y1,
        y2,
        y3,
        y4,
        y5,
        y6,
        y7,
        y8,
        y9,
        y10,
        y11,
        y12,
        y13,
        y14,
        y15,
        y16,
        y17,
        y18,
        y19,
        y20,
        y21,
        x7,
    ] = y;
    // Shared non-linear middle: inversion in GF(2^4)^2.
    let t2 = y12 & y15;
    let t3 = y3 & y6;
    let t4 = t3 ^ t2;
    let t5 = y4 & x7;
    let t6 = t5 ^ t2;
    let t7 = y13 & y16;
    let t8 = y5 & y1;
    let t9 = t8 ^ t7;
    let t10 = y2 & y7;
    let t11 = t10 ^ t7;
    let t12 = y9 & y11;
    let t13 = y14 & y17;
    let t14 = t13 ^ t12;
    let t15 = y8 & y10;
    let t16 = t15 ^ t12;
    let t17 = t4 ^ t14;
    let t18 = t6 ^ t16;
    let t19 = t9 ^ t14;
    let t20 = t11 ^ t16;
    let t21 = t17 ^ y20;
    let t22 = t18 ^ y19;
    let t23 = t19 ^ y21;
    let t24 = t20 ^ y18;

    let t25 = t21 ^ t22;
    let t26 = t21 & t23;
    let t27 = t24 ^ t26;
    let t28 = t25 & t27;
    let t29 = t28 ^ t22;
    let t30 = t23 ^ t24;
    let t31 = t22 ^ t26;
    let t32 = t31 & t30;
    let t33 = t32 ^ t24;
    let t34 = t23 ^ t33;
    let t35 = t27 ^ t33;
    let t36 = t24 & t35;
    let t37 = t36 ^ t34;
    let t38 = t27 ^ t36;
    let t39 = t29 & t38;
    let t40 = t25 ^ t39;

    let t41 = t40 ^ t37;
    let t42 = t29 ^ t33;
    let t43 = t29 ^ t40;
    let t44 = t33 ^ t37;
    let t45 = t42 ^ t41;
    let z0 = t44 & y15;
    let z1 = t37 & y6;
    let z2 = t33 & x7;
    let z3 = t43 & y16;
    let z4 = t40 & y1;
    let z5 = t29 & y7;
    let z6 = t42 & y11;
    let z7 = t45 & y17;
    let z8 = t41 & y10;
    let z9 = t44 & y12;
    let z10 = t37 & y3;
    let z11 = t33 & y4;
    let z12 = t43 & y13;
    let z13 = t40 & y5;
    let z14 = t29 & y2;
    let z15 = t42 & y9;
    let z16 = t45 & y14;
    let z17 = t41 & y8;

    [
        z0, z1, z2, z3, z4, z5, z6, z7, z8, z9, z10, z11, z12, z13, z14, z15, z16, z17,
    ]
}

/// The output bits, least significant first.
const fn bottom_layer(z: [u64; 18]) -> Planes {
    let [
        z0,
        z1,
        z2,
        z3,
        z4,
        z5,
        z6,
        z7,
        z8,
        z9,
        z10,
        z11,
        z12,
        z13,
        z14,
        z15,
        z16,
        z17,
    ] = z;
    // Bottom linear transformation.
    let t46 = z15 ^ z16;
    let t47 = z10 ^ z11;
    let t48 = z5 ^ z13;
    let t49 = z9 ^ z10;
    let t50 = z2 ^ z12;
    let t51 = z2 ^ z5;
    let t52 = z7 ^ z8;
    let t53 = z0 ^ z3;
    let t54 = z6 ^ z7;
    let t55 = z16 ^ z17;
    let t56 = z12 ^ t48;
    let t57 = t50 ^ t53;
    let t58 = z4 ^ t46;
    let t59 = z3 ^ t54;
    let t60 = t46 ^ t57;
    let t61 = z14 ^ t57;
    let t62 = t52 ^ t58;
    let t63 = t49 ^ t58;
    let t64 = z4 ^ t59;
    let t65 = t61 ^ t62;
    let t66 = z1 ^ t63;
    let s0 = t59 ^ t63;
    let s6 = t56 ^ !t62;
    let s7 = t48 ^ !t60;
    let t67 = t64 ^ t65;
    let s3 = t53 ^ t66;
    let s4 = t51 ^ t66;
    let s5 = t47 ^ t65;
    let s1 = t64 ^ !s3;
    let s2 = t55 ^ !t67;

    [s7, s6, s5, s4, s3, s2, s1, s0]
}

/// Swaps bits `d`-apart: the bits of `a` under `mask << d` with those of `b`
/// under `mask`.
const fn swap_move(a: &mut u64, b: &mut u64, d: u32, mask: u64) {
    let t = ((*a >> d) ^ *b) & mask;
    *b ^= t;
    *a ^= t << d;
}

/// Exchanges each bit of the word index with the same bit of the
/// bit-within-byte index.
const fn swap_word_bits(w: &mut [u64; 8]) {
    let [w0, w1, w2, w3, w4, w5, w6, w7] = w;
    swap_move(w0, w1, 1, 0x5555_5555_5555_5555);
    swap_move(w2, w3, 1, 0x5555_5555_5555_5555);
    swap_move(w4, w5, 1, 0x5555_5555_5555_5555);
    swap_move(w6, w7, 1, 0x5555_5555_5555_5555);
    swap_move(w0, w2, 2, 0x3333_3333_3333_3333);
    swap_move(w1, w3, 2, 0x3333_3333_3333_3333);
    swap_move(w4, w6, 2, 0x3333_3333_3333_3333);
    swap_move(w5, w7, 2, 0x3333_3333_3333_3333);
    swap_move(w0, w4, 4, 0x0f0f_0f0f_0f0f_0f0f);
    swap_move(w1, w5, 4, 0x0f0f_0f0f_0f0f_0f0f);
    swap_move(w2, w6, 4, 0x0f0f_0f0f_0f0f_0f0f);
    swap_move(w3, w7, 4, 0x0f0f_0f0f_0f0f_0f0f);
}

/// Transposes the 8x8 bit matrix of a word: bit `8r + c` moves to `8c + r`.
const fn transpose8(mut x: u64) -> u64 {
    let t = (x ^ (x >> 7)) & 0x00aa_00aa_00aa_00aa;
    x ^= t ^ (t << 7);
    let t = (x ^ (x >> 14)) & 0x0000_cccc_0000_cccc;
    x ^= t ^ (t << 14);
    let t = (x ^ (x >> 28)) & 0x0000_0000_f0f0_f0f0;
    x ^ t ^ (t << 28)
}

/// Word `j` holds bytes `8j..8j + 8`, so bit `8k + i` of word `j` is bit `i`
/// of byte `8j + k`. Swapping `j` with `i` puts it at bit `8k + j` of plane
/// `i`; transposing each plane moves it to bit `8j + k`.
pub(crate) fn pack(blocks: &[Block; 4]) -> Planes {
    let mut planes = [0; 8];
    for (plane, bytes) in planes
        .iter_mut()
        .zip(blocks.as_flattened().as_chunks::<8>().0)
    {
        *plane = u64::from_le_bytes(*bytes);
    }
    swap_word_bits(&mut planes);
    planes.map(transpose8)
}

/// The inverse of [`pack`]: both steps are involutions.
pub(crate) fn unpack(planes: Planes) -> [Block; 4] {
    let mut words = planes.map(transpose8);
    swap_word_bits(&mut words);
    let mut blocks = [[0; 16]; 4];
    for (bytes, word) in blocks
        .as_flattened_mut()
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .zip(words)
    {
        *bytes = word.to_le_bytes();
    }
    blocks
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The FIPS 197 §5.1.1 S-box from its definition: inversion in
    /// GF(2^8), then the affine map.
    fn reference_sbox(x: u8) -> u8 {
        let mul = |mut a: u8, mut b: u8| {
            let mut p = 0;
            while b != 0 {
                if b & 1 == 1 {
                    p ^= a;
                }
                a = (a << 1) ^ if a & 0x80 != 0 { 0x1b } else { 0 };
                b >>= 1;
            }
            p
        };
        let inv = (0..=255u8).find(|&y| mul(x, y) == 1).unwrap_or(0);
        inv ^ inv.rotate_left(1)
            ^ inv.rotate_left(2)
            ^ inv.rotate_left(3)
            ^ inv.rotate_left(4)
            ^ 0x63
    }

    #[test]
    fn layout_and_sbox_match_fips197() {
        let bytes: [u8; 64] = core::array::from_fn(|_| rand::random());
        let blocks: [Block; 4] =
            core::array::from_fn(|b| bytes[16 * b..][..16].try_into().unwrap());
        let planes = pack(&blocks);
        for (p, byte) in bytes.iter().enumerate() {
            for (i, plane) in planes.iter().enumerate() {
                assert_eq!((plane >> p) & 1, u64::from(byte >> i) & 1);
            }
        }
        assert_eq!(unpack(planes), blocks);

        // Every input byte, through both S-box circuits.
        for quarter in 0..4u8 {
            let mut input = [[0; 16]; 4];
            for (x, byte) in input
                .as_flattened_mut()
                .iter_mut()
                .zip(64 * quarter..=64 * quarter + 63)
            {
                *x = byte;
            }
            let mut planes = pack(&input);
            sub_bytes(&mut planes);
            let output = unpack(planes);
            for (block_in, block_out) in input.iter().zip(&output) {
                for (&x, &y) in block_in.iter().zip(block_out) {
                    assert_eq!(y, reference_sbox(x), "S({x:#04x})");
                }
            }
            inv_sub_bytes(&mut planes);
            assert_eq!(unpack(planes), input);
        }
    }
}
