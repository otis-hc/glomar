//! CAST-128, or CAST5 (RFC 2144), with a 128-bit key, for legacy protocols
//! (OpenPGP, SSH) only.
//!
//! Constant time without table lookups: each round's four S-box reads, and
//! the key schedule's, go through [`sbox::lookup4`]. The rotations by key
//! bits are `ROL` by a register, which takes the same time for any amount.

mod sboxes;

use crate::block::sbox::{self, Table, lookup4};
use crate::block::{BlockCipher64, halves64, join64};
use crate::platform::zeroize::overwrite;
use sboxes::{S1, S2, S3, S4, S5, S6, S7, S8};

const ROUND_BOXES: Table = sbox::interleave([&S1, &S2, &S3, &S4]);
const KEY_BOXES: Table = sbox::interleave([&S5, &S6, &S7, &S8]);

/// §2.2's round function type of each round.
const TYPES: [Type; 16] = {
    use Type::{One, Three, Two};
    [
        One, Two, Three, One, Two, Three, One, Two, Three, One, Two, Three, One, Two, Three, One,
    ]
};

#[derive(Clone, Copy)]
enum Type {
    One,
    Two,
    Three,
}

/// A CAST5 key: §2.4.1's masking and rotate subkeys. Wiped on drop (best
/// effort).
#[derive(Clone)]
pub(crate) struct Cast5 {
    km: [u32; 16],
    kr: [u32; 16],
}

impl BlockCipher64 for Cast5 {
    fn new(key: &[u8]) -> Option<Self> {
        let key: &[u8; 16] = key.try_into().ok()?;
        let mut k = schedule(key);
        let (km, kr) = k.split_at(16);
        let out = Self {
            km: km.try_into().ok()?,
            kr: kr.try_into().ok()?,
        };
        overwrite(&mut k, [0; 32]);
        Some(out)
    }

    /// §2.1: `L_i = R_{i-1}`, `R_i = L_{i-1} ^ f_i(R_{i-1})`, out
    /// `R16 || L16`.
    fn encrypt_block(&self, block: [u8; 8]) -> [u8; 8] {
        self.feistel(block, false)
    }

    /// The rounds in reverse order.
    fn decrypt_block(&self, block: [u8; 8]) -> [u8; 8] {
        self.feistel(block, true)
    }
}

impl Cast5 {
    fn feistel(&self, block: [u8; 8], reverse: bool) -> [u8; 8] {
        let (mut l, mut r) = halves64(block);
        for step in 0..16 {
            let round = if reverse { step ^ 15 } else { step };
            (l, r) = (r, l ^ self.f(round, r));
        }
        join64(r, l)
    }

    /// §2.2's `f` of type 1, 2 or 3.
    fn f(&self, round: usize, data: u32) -> u32 {
        let km = self.km.get(round).copied().unwrap_or(0);
        let kr = self.kr.get(round).copied().unwrap_or(0) & 31;
        let kind = TYPES.get(round).copied().unwrap_or(Type::One);
        let input = match kind {
            Type::One => km.wrapping_add(data),
            Type::Two => km ^ data,
            Type::Three => km.wrapping_sub(data),
        }
        .rotate_left(kr);
        let [s1, s2, s3, s4] = lookup4(&ROUND_BOXES, input.to_be_bytes());
        match kind {
            Type::One => (s1 ^ s2).wrapping_sub(s3).wrapping_add(s4),
            Type::Two => s1.wrapping_sub(s2).wrapping_add(s3) ^ s4,
            Type::Three => (s1.wrapping_add(s2) ^ s3).wrapping_sub(s4),
        }
    }
}

impl Drop for Cast5 {
    fn drop(&mut self) {
        overwrite(&mut self.km, [0; 16]);
        overwrite(&mut self.kr, [0; 16]);
    }
}

/// One line of §2.4: a word of `z` from `x`, or of `x` from `z`. Indices
/// are into `x0..xF || z0..zF`.
struct Word {
    dst: usize,
    src: usize,
    /// `S5[a] ^ S6[b] ^ S7[c] ^ S8[d]` ...
    abcd: [usize; 4],
    /// ... `^ S{5 + extra_box}[extra]`.
    extra: usize,
    extra_box: usize,
}

const fn word(dst: usize, src: usize, abcd: [usize; 4], extra: usize, extra_box: usize) -> Word {
    Word {
        dst,
        src,
        abcd,
        extra,
        extra_box,
    }
}

const X: usize = 0;
const Z: usize = 16;

/// `z0z1z2z3 = x0x1x2x3 ^ S5[xD] ^ S6[xF] ^ S7[xC] ^ S8[xE] ^ S7[x8]`, ...
const Z_FROM_X: [Word; 4] = [
    word(Z, X, [X + 13, X + 15, X + 12, X + 14], X + 8, 2),
    word(Z + 4, X + 8, [Z, Z + 2, Z + 1, Z + 3], X + 10, 3),
    word(Z + 8, X + 12, [Z + 7, Z + 6, Z + 5, Z + 4], X + 9, 0),
    word(Z + 12, X + 4, [Z + 10, Z + 9, Z + 11, Z + 8], X + 11, 1),
];

/// `x0x1x2x3 = z8z9zAzB ^ S5[z5] ^ S6[z7] ^ S7[z4] ^ S8[z6] ^ S7[z0]`, ...
const X_FROM_Z: [Word; 4] = [
    word(X, Z + 8, [Z + 5, Z + 7, Z + 4, Z + 6], Z, 2),
    word(X + 4, Z, [X, X + 2, X + 1, X + 3], Z + 2, 3),
    word(X + 8, Z + 4, [X + 7, X + 6, X + 5, X + 4], Z + 1, 0),
    word(X + 12, Z + 12, [X + 10, X + 9, X + 11, X + 8], Z + 3, 1),
];

/// The four subkeys after each step, `S5[a] ^ S6[b] ^ S7[c] ^ S8[d] ^
/// S{5 + j}[e]` for the `j`-th: `K1` to `K4` (after `z` from `x`), `K5` to
/// `K8` (after `x` from `z`), `K9` to `K12`, `K13` to `K16`.
const SUBKEYS: [[[usize; 5]; 4]; 4] = [
    [
        [Z + 8, Z + 9, Z + 7, Z + 6, Z + 2],
        [Z + 10, Z + 11, Z + 5, Z + 4, Z + 6],
        [Z + 12, Z + 13, Z + 3, Z + 2, Z + 9],
        [Z + 14, Z + 15, Z + 1, Z, Z + 12],
    ],
    [
        [X + 3, X + 2, X + 12, X + 13, X + 8],
        [X + 1, X, X + 14, X + 15, X + 13],
        [X + 7, X + 6, X + 8, X + 9, X + 3],
        [X + 5, X + 4, X + 10, X + 11, X + 7],
    ],
    [
        [Z + 3, Z + 2, Z + 12, Z + 13, Z + 9],
        [Z + 1, Z, Z + 14, Z + 15, Z + 12],
        [Z + 7, Z + 6, Z + 8, Z + 9, Z + 2],
        [Z + 5, Z + 4, Z + 10, Z + 11, Z + 6],
    ],
    [
        [X + 8, X + 9, X + 7, X + 6, X + 3],
        [X + 10, X + 11, X + 5, X + 4, X + 7],
        [X + 12, X + 13, X + 3, X + 2, X + 8],
        [X + 14, X + 15, X + 1, X, X + 13],
    ],
];

/// §2.4: `K1` to `K32`, the second sixteen carrying on from the first.
fn schedule(key: &[u8; 16]) -> [u32; 32] {
    let mut xz = [0u8; 32];
    if let Some(x) = xz.first_chunk_mut::<16>() {
        *x = *key;
    }
    let mut keys = [0u32; 32];
    for (step, out) in (0..8).zip(keys.as_chunks_mut::<4>().0) {
        let step_words = if step & 1 == 0 { &Z_FROM_X } else { &X_FROM_Z };
        for w in step_words {
            let [s5, s6, s7, s8] = lookup4(&KEY_BOXES, bytes(&xz, w.abcd));
            let extra = lane(w.extra_box, &xz, w.extra);
            let src = xz.get(w.src..).and_then(<[u8]>::first_chunk::<4>);
            let value = u32::from_be_bytes(src.copied().unwrap_or_default()) ^ s5 ^ s6 ^ s7 ^ s8;
            let dst = xz.get_mut(w.dst..).and_then(<[u8]>::first_chunk_mut::<4>);
            if let Some(dst) = dst {
                *dst = (value ^ extra).to_be_bytes();
            }
        }
        let Some(subkeys) = SUBKEYS.get(step & 3) else {
            continue;
        };
        for (j, (key, [i5, i6, i7, i8, extra])) in (0..4).zip(out.iter_mut().zip(*subkeys)) {
            let [s5, s6, s7, s8] = lookup4(&KEY_BOXES, bytes(&xz, [i5, i6, i7, i8]));
            *key = s5 ^ s6 ^ s7 ^ s8 ^ lane(j, &xz, extra);
        }
    }
    overwrite(&mut xz, [0; 32]);
    keys
}

/// `xz[i]` for each index.
fn bytes(xz: &[u8; 32], indices: [usize; 4]) -> [u8; 4] {
    indices.map(|i| xz.get(i).copied().unwrap_or(0))
}

/// `S{5 + j}[xz[i]]`.
fn lane(j: usize, xz: &[u8; 32], i: usize) -> u32 {
    let lanes = lookup4(&KEY_BOXES, bytes(xz, [i; 4]));
    lanes.get(j).copied().unwrap_or(0)
}

#[cfg(test)]
mod tests;
