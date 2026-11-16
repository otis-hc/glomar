//! Ascon-AEAD128 (SP 800-232 §4.1, Algorithms 3 and 4), with tags cut to
//! 4 to 16 bytes (§4.2.1) and optional nonce masking (§4.2.2).

use super::{State, load, padded, permute};
use crate::block::{Block, Direction};
use crate::modes::{Aead, tag_matches};
use crate::platform::array::copy;
use crate::platform::ct::{self, Choice};
use crate::platform::zeroize::overwrite;

/// Algorithm 3's `IV`.
const IV: u64 = 0x0000_1000_808c_0001;

/// An Ascon-AEAD128 key: `K` for `K = 16`, or `K1 || K2` with nonce masking
/// for `K = 32`. Wiped on drop (best effort).
pub(crate) struct Key<const K: usize> {
    key: [u8; 16],
    /// `K2`, which (52) XORs into every nonce; zero without masking.
    mask: [u8; 16],
}

impl<const K: usize> Key<K> {
    /// The algorithm on `nonce ⊕ K2`, without the tag check.
    pub(super) fn crypt(
        &self,
        nonce: &[u8; 16],
        aad: &[u8],
        data: &mut [u8],
        direction: Direction,
    ) -> Block {
        // R2: a masked nonce is as secret as the key.
        let mut masked = *nonce;
        masked.iter_mut().zip(self.mask).for_each(|(n, m)| *n ^= m);
        let tag = crypt(&self.key, &masked, aad, data, direction);
        overwrite(&mut masked, [0; 16]);
        tag
    }
}

impl<const K: usize> Aead for Key<K> {
    fn new(key: &[u8], tag_len: usize) -> Option<Self> {
        const { assert!(K == 16 || K == 32) };
        // R4: at least 32 bits.
        if key.len() != K || !(4..=16).contains(&tag_len) {
            return None;
        }
        let (k, m) = key.split_at_checked(16)?;
        let mut out = Self {
            key: k.try_into().ok()?,
            mask: [0; 16],
        };
        copy(&mut out.mask, m);
        Some(out)
    }

    fn seal(&self, nonce: &[u8], aad: &[u8], in_out: &mut [u8]) -> Option<Block> {
        let nonce = nonce.try_into().ok()?;
        Some(self.crypt(nonce, aad, in_out, Direction::Encrypt))
    }

    fn open(&self, nonce: &[u8], aad: &[u8], in_out: &mut [u8], tag: &[u8]) -> Choice {
        let Ok(nonce) = nonce.try_into() else {
            in_out.fill(0);
            return Choice::from_bit(0);
        };
        let expected = self.crypt(nonce, aad, in_out, Direction::Decrypt);
        let valid = tag_matches(expected, tag);
        ct::keep_or_wipe(in_out, valid);
        valid
    }
}

impl<const K: usize> Drop for Key<K> {
    fn drop(&mut self) {
        overwrite(&mut self.key, [0; 16]);
        overwrite(&mut self.mask, [0; 16]);
    }
}

/// Encrypts or decrypts `data` in place and returns the full tag
/// (expected, when decrypting).
fn crypt(
    key: &[u8; 16],
    nonce: &[u8; 16],
    aad: &[u8],
    data: &mut [u8],
    direction: Direction,
) -> Block {
    let [k0, k1] = words(key);
    let [n0, n1] = words(nonce);
    let mut s = [IV, k0, k1, n0, n1];
    permute::<12>(&mut s);
    s[3] ^= k0;
    s[4] ^= k1;

    if !aad.is_empty() {
        let (blocks, tail) = aad.as_chunks::<16>();
        for block in blocks {
            absorb(&mut s, block);
            permute::<8>(&mut s);
        }
        absorb(&mut s, &padded(tail));
        permute::<8>(&mut s);
    }
    s[4] ^= 1 << 63;

    let (blocks, tail) = data.as_chunks_mut::<16>();
    for block in blocks {
        crypt_block(&mut s, block, direction);
        permute::<8>(&mut s);
    }
    crypt_tail(&mut s, tail, direction);

    s[2] ^= k0;
    s[3] ^= k1;
    permute::<12>(&mut s);
    let mut tag = [0; 16];
    let t = [s[3] ^ k0, s[4] ^ k1];
    for (out, word) in tag.as_chunks_mut::<8>().0.iter_mut().zip(t) {
        *out = word.to_le_bytes();
    }
    overwrite(&mut s, [0; 5]);
    tag
}

fn words(bytes: &[u8; 16]) -> [u64; 2] {
    let mut out = [0; 2];
    for (word, chunk) in out.iter_mut().zip(bytes.as_chunks::<8>().0) {
        *word = load(*chunk);
    }
    out
}

/// `S[0:127] ← S[0:127] ⊕ block`.
fn absorb(s: &mut State, block: &[u8; 16]) {
    for (word, chunk) in s.iter_mut().zip(block.as_chunks::<8>().0) {
        *word ^= load(*chunk);
    }
}

/// A whole block: the rate is the ciphertext after either direction.
fn crypt_block(s: &mut State, block: &mut [u8; 16], direction: Direction) {
    for (word, chunk) in s.iter_mut().zip(block.as_chunks_mut::<8>().0) {
        let input = load(*chunk);
        let output = *word ^ input;
        *word = match direction {
            Direction::Encrypt => output,
            Direction::Decrypt => input,
        };
        *chunk = output.to_le_bytes();
    }
}

/// The last block, shorter than 16 bytes: in both directions the rate
/// absorbs the padded plaintext (Algorithm 4 writes `C̃` and the padding,
/// the same thing).
fn crypt_tail(s: &mut State, tail: &mut [u8], direction: Direction) {
    let mut out = [0; 16];
    let rate = s.iter().take(2).flat_map(|word| word.to_le_bytes());
    for ((o, t), r) in out.iter_mut().zip(&*tail).zip(rate) {
        *o = t ^ r;
    }
    let plain = match direction {
        Direction::Encrypt => &*tail,
        Direction::Decrypt => out.get(..tail.len()).unwrap_or_default(),
    };
    let mut plain = padded::<16>(plain);
    absorb(s, &plain);
    copy(tail, &out);
    overwrite(&mut out, [0; 16]);
    overwrite(&mut plain, [0; 16]);
}
