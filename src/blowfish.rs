//! Blowfish (Schneier, "Description of a New Variable-Length Key, 64-Bit
//! Block Cipher", FSE 1993), for legacy protocols (OpenPGP, SSH) only.
//!
//! Constant time without table lookups: the key-dependent S-boxes are read
//! through [`sbox::lookup4`], in the key schedule as in the rounds. That
//! makes the key schedule's 521 encryptions cost about a millisecond.

mod pi;

use crate::block::sbox::{self, Table, lookup4};
use crate::block::{BlockCipher64, halves64, join64};
use crate::platform::zeroize::overwrite;

/// An expanded Blowfish key: the `P` array and the four S-boxes,
/// interleaved. Wiped on drop (best effort).
#[derive(Clone)]
pub(crate) struct Blowfish {
    p: [u32; 18],
    s: Table,
}

impl BlockCipher64 for Blowfish {
    /// Keys of 4 to 56 bytes.
    fn new(key: &[u8]) -> Option<Self> {
        if !(4..=56).contains(&key.len()) {
            return None;
        }
        let mut out = Self {
            p: pi::P,
            s: sbox::interleave([&pi::S1, &pi::S2, &pi::S3, &pi::S4]),
        };
        // `P` XOR the key, cycled, as big-endian words.
        let mut bytes = key.iter().cycle();
        for p in &mut out.p {
            let word = [0; 4].map(|_: u8| bytes.next().copied().unwrap_or(0));
            *p ^= u32::from_be_bytes(word);
        }
        // Encrypt the all-zero block, chaining, into `P1, P2, ...`, then
        // each S-box in turn.
        let mut block = (0, 0);
        for i in (0..18).step_by(2) {
            block = out.encrypt(block);
            if let Some([a, b]) = out.p.get_mut(i..).and_then(<[u32]>::first_chunk_mut) {
                (*a, *b) = block;
            }
        }
        for lane in 0..4 {
            for i in (0..256).step_by(2) {
                block = out.encrypt(block);
                for (entry, value) in out.s.iter_mut().skip(i).zip(<[u32; 2]>::from(block)) {
                    if let Some(word) = entry.get_mut(lane) {
                        *word = value;
                    }
                }
            }
        }
        Some(out)
    }

    fn encrypt_block(&self, block: [u8; 8]) -> [u8; 8] {
        let (left, right) = self.encrypt(halves64(block));
        join64(left, right)
    }

    fn decrypt_block(&self, block: [u8; 8]) -> [u8; 8] {
        let (left, right) = self.decrypt(halves64(block));
        join64(left, right)
    }
}

impl Blowfish {
    /// `F(x) = ((S1[a] + S2[b]) ^ S3[c]) + S4[d]`, `a` the top byte.
    fn f(&self, word: u32) -> u32 {
        let [s1, s2, s3, s4] = lookup4(&self.s, word.to_be_bytes());
        (s1.wrapping_add(s2) ^ s3).wrapping_add(s4)
    }

    fn encrypt(&self, (mut l, mut r): (u32, u32)) -> (u32, u32) {
        let [rounds @ .., p17, p18] = &self.p;
        for p in rounds {
            l ^= p;
            r ^= self.f(l);
            (l, r) = (r, l);
        }
        (r ^ p18, l ^ p17)
    }

    /// [`Self::encrypt`] with `P` reversed.
    fn decrypt(&self, (mut l, mut r): (u32, u32)) -> (u32, u32) {
        let [p1, p2, rounds @ ..] = &self.p;
        for p in rounds.iter().rev() {
            l ^= p;
            r ^= self.f(l);
            (l, r) = (r, l);
        }
        (r ^ p1, l ^ p2)
    }
}

impl Drop for Blowfish {
    fn drop(&mut self) {
        overwrite(&mut self.p, [0; 18]);
        overwrite(&mut self.s, [[0; 4]; 256]);
    }
}

#[cfg(test)]
mod tests;
