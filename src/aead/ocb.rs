//! OCB (RFC 7253) with a nonce of 1 to 15 bytes and a tag of 8, 12 or 16.
//!
//! Blocks are `u128`s read big-endian, so `double` is a shift.

use super::tag_matches;
use crate::aes::{Aes, BLOCK_LEN, Block};
use crate::ct::{self, Choice};
use crate::zeroize::overwrite;

/// `L_0..L_{L_COUNT - 1}` cover block indices below `2^L_COUNT`.
pub(super) const L_COUNT: usize = 32;

/// Blocks per batch, as many as VAES-512 runs at once.
const BATCH: usize = 32;

pub(super) struct Key {
    aes: Aes,
    tag_len: usize,
    l_star: u128,
    l_dollar: u128,
    l: [u128; L_COUNT],
}

impl Key {
    /// §4.1: `L_* = ENCIPHER(K, zeros(128))`, `L_$ = double(L_*)`,
    /// `L_0 = double(L_$)`, `L_i = double(L_{i-1})`.
    pub(super) fn new(key: &[u8], tag_len: usize) -> Option<Self> {
        let aes = Aes::new(key)?;
        let l_star = u128::from_be_bytes(aes.encrypt_block([0; BLOCK_LEN]));
        let l_dollar = double(l_star);
        let mut l = [0; L_COUNT];
        let mut next = double(l_dollar);
        for li in &mut l {
            *li = next;
            next = double(next);
        }
        Some(Self {
            aes,
            tag_len,
            l_star,
            l_dollar,
            l,
        })
    }

    /// §4.2.
    pub(super) fn seal(&self, nonce: &[u8], aad: &[u8], in_out: &mut [u8]) -> Block {
        let (offset, checksum) = self.crypt(nonce, in_out, Direction::Encrypt);
        self.tag(offset, checksum, aad)
    }

    /// §4.3.
    pub(super) fn open(&self, nonce: &[u8], aad: &[u8], in_out: &mut [u8], tag: &[u8]) -> Choice {
        let (offset, checksum) = self.crypt(nonce, in_out, Direction::Decrypt);
        let ok = tag_matches(&self.tag(offset, checksum, aad), tag);
        ct::keep_or_wipe(in_out, ok);
        ok
    }

    /// `ENCIPHER(K, Checksum_m xor Offset_* xor L_$) xor HASH(K, A)`.
    fn tag(&self, offset: u128, checksum: u128, aad: &[u8]) -> Block {
        let tag = self
            .aes
            .encrypt_block((checksum ^ offset ^ self.l_dollar).to_be_bytes());
        (u128::from_be_bytes(tag) ^ self.hash(aad)).to_be_bytes()
    }

    /// `L_{ntz(i)}` for `1 <= i < 2^L_COUNT`. `i` is public, but `tzcnt` is
    /// not a data-independent-timing instruction, so the table is scanned
    /// with the lowest set bit of `i` as the mask; seven of eight indices
    /// need no scan.
    fn l_ntz(&self, i: u64) -> u128 {
        let [l0, l1, l2, ..] = self.l;
        match i & 7 {
            1 | 3 | 5 | 7 => l0,
            2 | 6 => l1,
            4 => l2,
            _ => {
                let lowest = i & i.wrapping_neg();
                (0u32..).zip(&self.l).fold(0, |acc, (bit, l)| {
                    acc ^ (l & 0u128.wrapping_sub(u128::from((lowest >> bit) & 1)))
                })
            }
        }
    }

    /// §4.2 Nonce-dependent and per-encryption variables: `Offset_0` is
    /// 128 bits of `Stretch = Ktop || (Ktop[1..64] xor Ktop[9..72])` from
    /// bit `bottom`.
    fn initial_offset(&self, nonce: &[u8]) -> u128 {
        // num2str(TAGLEN mod 128, 7) || zeros(120 - bitlen(N)) || 1 || N
        let mut block = [0; BLOCK_LEN];
        let taglen_bits = u8::try_from(self.tag_len).unwrap_or(16) << 3;
        block[0] = (taglen_bits & 0x7f) << 1;
        let start = BLOCK_LEN.saturating_sub(nonce.len());
        if let Some(one) = block.get_mut(start.wrapping_sub(1)) {
            *one |= 1;
        }
        block
            .iter_mut()
            .skip(start)
            .zip(nonce)
            .for_each(|(b, n)| *b = *n);
        let bottom = u32::from(block[15] & 0x3f);
        block[15] &= 0xc0;
        let ktop = self.aes.encrypt_block(block);
        let top = u128::from_be_bytes(ktop);
        let [k0, k1, k2, k3, k4, k5, k6, k7, k8, ..] = ktop;
        let extra = u64::from_be_bytes([
            k0 ^ k1,
            k1 ^ k2,
            k2 ^ k3,
            k3 ^ k4,
            k4 ^ k5,
            k5 ^ k6,
            k6 ^ k7,
            k7 ^ k8,
        ]);
        if bottom == 0 {
            top
        } else {
            (top << bottom) | u128::from(extra >> 64u32.wrapping_sub(bottom))
        }
    }

    /// Encrypts or decrypts `data`, returning `Offset` after the last block
    /// and the checksum of the plaintext.
    fn crypt(&self, nonce: &[u8], data: &mut [u8], direction: Direction) -> (u128, u128) {
        let mut offset = self.initial_offset(nonce);
        let mut checksum = 0u128;
        let mut index = 0u64;
        let mut offsets = [0u128; BATCH];
        let (blocks, tail) = data.as_chunks_mut::<BLOCK_LEN>();
        for batch in blocks.chunks_mut(BATCH) {
            for (o, block) in offsets.iter_mut().zip(batch.iter_mut()) {
                index = index.wrapping_add(1);
                offset ^= self.l_ntz(index);
                *o = offset;
                let x = u128::from_be_bytes(*block);
                if direction == Direction::Encrypt {
                    checksum ^= x;
                }
                *block = (x ^ offset).to_be_bytes();
            }
            match direction {
                Direction::Encrypt => self.aes.encrypt_blocks(batch),
                Direction::Decrypt => self.aes.decrypt_blocks(batch),
            }
            for (o, block) in offsets.iter().zip(batch.iter_mut()) {
                let x = u128::from_be_bytes(*block) ^ o;
                if direction == Direction::Decrypt {
                    checksum ^= x;
                }
                *block = x.to_be_bytes();
            }
        }
        if !tail.is_empty() {
            offset ^= self.l_star;
            let pad = self.aes.encrypt_block(offset.to_be_bytes());
            if direction == Direction::Encrypt {
                checksum ^= padded(tail);
            }
            tail.iter_mut().zip(pad).for_each(|(t, p)| *t ^= p);
            if direction == Direction::Decrypt {
                checksum ^= padded(tail);
            }
        }
        overwrite(&mut offsets, [0; BATCH]);
        (offset, checksum)
    }

    /// §4.1 `HASH(K, A)`.
    fn hash(&self, aad: &[u8]) -> u128 {
        let mut sum = 0u128;
        let mut offset = 0u128;
        let mut index = 0u64;
        let mut buffer = [[0; BLOCK_LEN]; BATCH];
        let (blocks, tail) = aad.as_chunks::<BLOCK_LEN>();
        for batch in blocks.chunks(BATCH) {
            let used = buffer.get_mut(..batch.len()).unwrap_or_default();
            for (b, a) in used.iter_mut().zip(batch) {
                index = index.wrapping_add(1);
                offset ^= self.l_ntz(index);
                *b = (u128::from_be_bytes(*a) ^ offset).to_be_bytes();
            }
            self.aes.encrypt_blocks(used);
            for b in used.iter() {
                sum ^= u128::from_be_bytes(*b);
            }
        }
        if !tail.is_empty() {
            offset ^= self.l_star;
            sum ^= u128::from_be_bytes(
                self.aes
                    .encrypt_block((padded(tail) ^ offset).to_be_bytes()),
            );
        }
        sum
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        overwrite(&mut self.l_star, 0);
        overwrite(&mut self.l_dollar, 0);
        overwrite(&mut self.l, [0; L_COUNT]);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Direction {
    Encrypt,
    Decrypt,
}

/// §2 `double(S)`.
const fn double(x: u128) -> u128 {
    (x << 1) ^ (0x87 & 0u128.wrapping_sub(x >> 127))
}

/// A partial block followed by `1 || 0*`.
fn padded(tail: &[u8]) -> u128 {
    let mut block = [0; BLOCK_LEN];
    block.iter_mut().zip(tail).for_each(|(b, t)| *b = *t);
    if let Some(b) = block.get_mut(tail.len()) {
        *b = 0x80;
    }
    u128::from_be_bytes(block)
}
