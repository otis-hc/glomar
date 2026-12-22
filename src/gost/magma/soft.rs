//! Magma in software, eight blocks at a time, two words to a `u64`. Four
//! `u64`s transpose into the four bit planes of their 64 nibbles, where the
//! S-boxes run together by their algebraic normal forms.

use super::{BLOCK_LEN, Block, RoundKeys, SBOXES, pass, passes};
use crate::block::{Direction, halves64, join64};
use crate::platform::zeroize::overwrite;

const BLOCKS: usize = 8;

/// By monomial `m` of an S-box's input bits and bit `b` of its output:
/// whether `m` is in `b`'s normal form, at each nibble's S-box.
static NORMAL_FORMS: [[u64; 4]; 16] = {
    let mut masks = [[0; 4]; 16];
    let (mut boxes, mut nibble): (&[[u8; 16]], u64) = (&SBOXES, 0x0000_000f_0000_000f);
    while let [sbox, boxes_rest @ ..] = boxes {
        let mut form = crate::gost::pi::normal_form(packed(sbox));
        let mut rest: &mut [u64] = masks.as_flattened_mut();
        while let [mask, tail @ ..] = rest {
            if form & 1 == 1 {
                *mask |= nibble;
            }
            (rest, form) = (tail, form >> 1);
        }
        (boxes, nibble) = (boxes_rest, nibble << 4);
    }
    masks
};

/// `table[i]` in nibble `i`.
const fn packed(table: &[u8; 16]) -> u64 {
    let (mut out, mut rest): (u64, &[u8]) = (0, table);
    while let [head @ .., last] = rest {
        out = out << 4 | u64::from_be_bytes([0, 0, 0, 0, 0, 0, 0, *last]);
        rest = head;
    }
    out
}

pub(super) fn crypt(keys: &RoundKeys, direction: Direction, blocks: &mut [Block]) {
    for chunk in blocks.chunks_mut(BLOCKS) {
        let mut state = [[0u64; 4]; 2];
        let mut eight = [[0; BLOCK_LEN]; BLOCKS];
        eight
            .iter_mut()
            .zip(chunk.iter())
            .for_each(|(d, s)| *d = *s);
        let [high, low] = &mut state;
        let words = high.iter_mut().zip(low.iter_mut());
        for ((high, low), [a, b]) in words.zip(eight.as_chunks::<2>().0) {
            let ((a1, a0), (b1, b0)) = (halves64(*a), halves64(*b));
            *high = u64::from(b1) << 32 | u64::from(a1);
            *low = u64::from(b0) << 32 | u64::from(a0);
        }
        for backwards in passes(direction) {
            for &key in pass(keys, backwards) {
                let [high, low] = &mut state;
                for (h, g) in high.iter_mut().zip(g(low, key)) {
                    *h ^= g;
                }
                core::mem::swap(high, low);
            }
        }
        // The last round does not swap.
        let [low, high] = &mut state;
        let words = high.iter().zip(low.iter());
        for ((&high, &low), pair) in words.zip(eight.as_chunks_mut::<2>().0) {
            let ([b1, a1], [b0, a0]) = (split(high), split(low));
            *pair = [join64(a1, a0), join64(b1, b0)];
        }
        chunk.iter_mut().zip(&eight).for_each(|(d, s)| *d = *s);
        overwrite(&mut eight, [[0; BLOCK_LEN]; BLOCKS]);
        overwrite(&mut state, [[0; 4]; 2]);
    }
}

/// The high and low word.
const fn split(x: u64) -> [u32; 2] {
    let [b0, b1, b2, b3, b4, b5, b6, b7] = x.to_be_bytes();
    [
        u32::from_be_bytes([b0, b1, b2, b3]),
        u32::from_be_bytes([b4, b5, b6, b7]),
    ]
}

/// `g[k]` (§4.2) on each word.
fn g(x: &[u64; 4], key: u32) -> [u64; 4] {
    const TOP: u64 = 0x8000_0000_8000_0000;
    let key = u64::from(key) << 32 | u64::from(key);
    let mut planes = x.map(|x| (x & !TOP).wrapping_add(key & !TOP) ^ (x ^ key) & TOP);
    bit_planes(&mut planes);
    let mut out = substitute(planes);
    bit_planes(&mut out);
    out.map(|x| (x & 0x001f_ffff_001f_ffff) << 11 | x >> 21 & 0x0000_07ff_0000_07ff)
}

fn substitute([x0, x1, x2, x3]: [u64; 4]) -> [u64; 4] {
    let monomials = crate::gost::pi::monomials([x0, x1, x2, x3]);
    let mut out = [0; 4];
    for (monomial, masks) in monomials.iter().zip(&NORMAL_FORMS) {
        for (bit, mask) in out.iter_mut().zip(masks) {
            *bit ^= monomial & mask;
        }
    }
    out
}

/// Exchanges bit `i` of each nibble of word `j` with bit `j` of the same
/// nibble of word `i`.
const fn bit_planes([w0, w1, w2, w3]: &mut [u64; 4]) {
    const fn swap(a: &mut u64, b: &mut u64, shift: u32, mask: u64) {
        let t = (*a >> shift ^ *b) & mask;
        *b ^= t;
        *a ^= t << shift;
    }
    swap(w0, w1, 1, 0x5555_5555_5555_5555);
    swap(w2, w3, 1, 0x5555_5555_5555_5555);
    swap(w0, w2, 2, 0x3333_3333_3333_3333);
    swap(w1, w3, 2, 0x3333_3333_3333_3333);
}
