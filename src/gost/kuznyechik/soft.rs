//! Kuznyechik in software, eight blocks at a time: byte `j` of each block
//! in the `u64` `j`. The S-box runs on bit planes, the shift register on the
//! bytes, summing the multiples of each power of `x` before doubling.

use super::{RoundKeys, shift_register};
use crate::aes::soft::bit_planes;
use crate::block::{Block, Direction};
use crate::gost::pi::{pi, pi_inv};
use crate::platform::zeroize::overwrite;

const BLOCKS: usize = 8;
const LANES: u64 = 0x0101_0101_0101_0101;

type State = [u64; 16];

pub(super) fn expand(key: &[u8; 32]) -> RoundKeys {
    super::expand(key, |block| {
        let mut state = block.map(u64::from);
        substitute(&mut state, pi);
        linear(&mut state);
        let out = state.map(|lane| {
            let [byte, ..] = lane.to_le_bytes();
            byte
        });
        overwrite(&mut state, [0; 16]);
        out
    })
}

pub(super) fn crypt(keys: &RoundKeys, direction: Direction, blocks: &mut [Block]) {
    let mut state = [0; 16];
    for chunk in blocks.chunks_mut(BLOCKS) {
        for (block, shift) in chunk.iter().zip((0..64).step_by(8)) {
            for (lane, &byte) in in_order(&mut state, direction).zip(block) {
                *lane |= u64::from(byte).wrapping_shl(shift);
            }
        }
        match direction {
            Direction::Encrypt => encrypt(keys, &mut state),
            Direction::Decrypt => decrypt(keys, &mut state),
        }
        for block in chunk {
            for (lane, byte) in in_order(&mut state, direction).zip(block) {
                [*byte, ..] = lane.to_le_bytes();
                *lane >>= 8;
            }
        }
        overwrite(&mut state, [0; 16]);
    }
}

/// The lanes of a block's bytes: reversed to decrypt.
fn in_order(state: &mut State, direction: Direction) -> impl Iterator<Item = &mut u64> {
    let (forward, backward) = match direction {
        Direction::Encrypt => (Some(state.iter_mut()), None),
        Direction::Decrypt => (None, Some(state.iter_mut().rev())),
    };
    forward
        .into_iter()
        .flatten()
        .chain(backward.into_iter().flatten())
}

fn encrypt([rounds @ .., last]: &RoundKeys, state: &mut State) {
    for key in rounds {
        add_key(state, key);
        substitute(state, pi);
        linear(state);
    }
    add_key(state, last);
}

fn decrypt([first, rounds @ ..]: &RoundKeys, state: &mut State) {
    add_key(state, first);
    for key in rounds {
        linear(state);
        substitute(state, pi_inv);
        add_key(state, key);
    }
}

fn add_key(state: &mut State, key: &Block) {
    for (lane, &byte) in state.iter_mut().zip(key) {
        *lane ^= u64::from(byte).wrapping_mul(LANES);
    }
}

fn substitute(state: &mut State, sbox: impl Fn(&[u64; 8]) -> [u64; 8]) {
    for half in state.as_chunks_mut::<8>().0 {
        bit_planes(half);
        *half = sbox(half);
        bit_planes(half);
    }
}

/// `L` (RFC 7801 §4.3). Places run from `a_0` to `a_15`.
const fn linear(state: &mut State) {
    let [
        a15,
        a14,
        a13,
        a12,
        a11,
        a10,
        a9,
        a8,
        a7,
        a6,
        a5,
        a4,
        a3,
        a2,
        a1,
        a0,
    ] = state;
    macro_rules! step {
        ($a0:ident, $a1:ident, $a2:ident, $a3:ident, $a4:ident, $a5:ident, $a6:ident, $a7:ident,
         $a8:ident, $a9:ident, $a10:ident, $a11:ident, $a12:ident, $a13:ident, $a14:ident,
         $a15:ident) => {{
            // The coefficients as powers of x: 148 = 742, 32 = 5, 133 = 720,
            // 16 = 4, 194 = 761, 192 = 76, 251 = 7654310.
            let (c148, c32, c133) = (*$a1 ^ *$a15, *$a2 ^ *$a14, *$a3 ^ *$a13);
            let (c16, c194, c192) = (*$a4 ^ *$a12, *$a5 ^ *$a11, *$a6 ^ *$a10);
            let (c1, c251) = (*$a0 ^ *$a7 ^ *$a9, *$a8);
            let (x72, x76) = (c148 ^ c133, c194 ^ c192 ^ c251);
            let mut sum = double(x72 ^ x76) ^ x76;
            sum = double(sum) ^ c32 ^ c251;
            sum = double(sum) ^ c148 ^ c16 ^ c251;
            sum = double(sum) ^ c251;
            sum = double(sum) ^ x72;
            sum = double(sum) ^ c194 ^ c251;
            *$a0 = double(sum) ^ c133 ^ c1 ^ c251;
        }};
    }
    shift_register!(step: a0 a1 a2 a3 a4 a5 a6 a7 a8 a9 a10 a11 a12 a13 a14 a15);
}

/// Each byte times `x`.
const fn double(x: u64) -> u64 {
    (x & !(LANES << 7)) << 1 ^ (x >> 7 & LANES).wrapping_mul(0xc3)
}
