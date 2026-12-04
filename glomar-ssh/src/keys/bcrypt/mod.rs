//! `bcrypt_pbkdf`, the KDF of OpenSSH's encrypted keys (OpenBSD's
//! `bcrypt_pbkdf.c`), over eksblowfish (Provos and Mazières, 1999).
//!
//! Blowfish's table lookups depend on the passphrase, as in every
//! implementation: a local attacker sharing the cache may learn about it.

use glomar::digest::{self, SHA512};
use glomar::zeroize::{Zeroize, Zeroizing};

use super::Error;

mod pi;

const HASH_LEN: usize = 32;
const MAX_KEY_LEN: usize = 1024;
/// The pairs of words in P and the S-boxes.
const PAIRS: usize = 9 + 4 * 128;

#[derive(Clone)]
struct Blowfish {
    p: [u32; 18],
    s: [[u32; 256]; 4],
}

impl Drop for Blowfish {
    fn drop(&mut self) {
        self.p.zeroize();
        self.s.as_flattened_mut().zeroize();
    }
}

/// Reads `data` cyclically as big-endian words.
struct Cycle<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Cycle<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self { data, at: 0 }
    }

    fn word(&mut self) -> u32 {
        let mut word = 0;
        for _ in 0..4 {
            if self.at >= self.data.len() {
                self.at = 0;
            }
            word = (word << 8) | u32::from(self.data.get(self.at).copied().unwrap_or(0));
            self.at = self.at.saturating_add(1);
        }
        word
    }
}

impl Blowfish {
    const fn new() -> Self {
        Self { p: pi::P, s: pi::S }
    }

    fn f(&self, word: u32) -> u32 {
        let [s0, s1, s2, s3] = &self.s;
        let [b0, b1, b2, b3] = word.to_be_bytes().map(usize::from);
        let lookup = |sbox: &[u32; 256], i| sbox.get(i).copied().unwrap_or(0);
        (lookup(s0, b0).wrapping_add(lookup(s1, b1)) ^ lookup(s2, b2)).wrapping_add(lookup(s3, b3))
    }

    fn encrypt(&self, [mut l, mut r]: [u32; 2]) -> [u32; 2] {
        let [rounds @ .., p16, p17] = &self.p;
        for p in rounds {
            l ^= p;
            r ^= self.f(l);
            (l, r) = (r, l);
        }
        [r ^ p17, l ^ p16]
    }

    /// The `i`th pair of words of P, then of the S-boxes.
    fn pair_mut(&mut self, i: usize) -> Option<&mut [u32; 2]> {
        let (p, _) = self.p.as_chunks_mut();
        match i.checked_sub(p.len()) {
            None => p.get_mut(i),
            Some(i) => self.s.as_flattened_mut().as_chunks_mut().0.get_mut(i),
        }
    }

    /// The key schedule, salted with `salt` when given (`Blowfish_expandstate`)
    /// or not (`Blowfish_expand0state`). Each pair is enciphered under the
    /// state as updated so far.
    fn expand(&mut self, key: &[u8], salt: Option<&[u8]>) {
        let mut key = Cycle::new(key);
        for p in &mut self.p {
            *p ^= key.word();
        }
        let mut salt = salt.map(Cycle::new);
        let mut block = [0; 2];
        for i in 0..PAIRS {
            if let Some(salt) = &mut salt {
                block[0] ^= salt.word();
                block[1] ^= salt.word();
            }
            block = self.encrypt(block);
            if let Some(pair) = self.pair_mut(i) {
                *pair = block;
            }
        }
    }
}

/// `bcrypt_hash`: 64 rounds of eksblowfish, then 64 encryptions of a
/// constant.
fn bcrypt_hash(pass: &[u8], salt: &[u8]) -> Zeroizing<[u8; HASH_LEN]> {
    let mut state = Blowfish::new();
    state.expand(pass, Some(salt));
    for _ in 0..64 {
        state.expand(salt, None);
        state.expand(pass, None);
    }
    let mut text = Cycle::new(b"OxychromaticBlowfishSwatDynamite");
    let mut blocks: [[u32; 2]; 4] = [(); 4].map(|()| [text.word(), text.word()]);
    for _ in 0..64 {
        for block in &mut blocks {
            *block = state.encrypt(*block);
        }
    }
    let mut out = Zeroizing::new([0; HASH_LEN]);
    for (chunk, word) in out
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip(blocks.as_flattened())
    {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    blocks.as_flattened_mut().zeroize();
    out
}

/// Fills `key` from `pass` and `salt` with `rounds` rounds.
///
/// # Errors
///
/// [`Error::InvalidParameters`] if an input is empty, `rounds` is zero, or
/// `key` is over 1024 bytes.
pub(super) fn bcrypt_pbkdf(
    pass: &[u8],
    salt: &[u8],
    rounds: u32,
    key: &mut [u8],
) -> Result<(), Error> {
    if pass.is_empty() || salt.is_empty() || rounds == 0 || key.is_empty() {
        return Err(Error::InvalidParameters);
    }
    if key.len() > MAX_KEY_LEN {
        return Err(Error::InvalidParameters);
    }
    let sha512 = |parts: &[&[u8]]| {
        let mut ctx = digest::Context::new(&SHA512);
        for part in parts {
            ctx.update(part);
        }
        ctx.finish()
    };
    let pass = sha512(&[pass]);
    // Output byte `i` of block `count` lands at `i * stride + count`, so
    // every block contributes to the whole key.
    let stride = key.len().div_ceil(HASH_LEN);
    for (count, start) in (1u32..).zip(0..stride) {
        let salt = sha512(&[salt, &count.to_be_bytes()]);
        let mut block = bcrypt_hash(pass.as_ref(), salt.as_ref());
        let mut out = block.clone();
        for _ in 1..rounds {
            let salt = sha512(&[block.as_slice()]);
            block = bcrypt_hash(pass.as_ref(), salt.as_ref());
            for (o, b) in out.iter_mut().zip(block.iter()) {
                *o ^= b;
            }
        }
        for (dest, &byte) in key.iter_mut().skip(start).step_by(stride).zip(out.iter()) {
            *dest = byte;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_openbsd() {
        // OpenBSD's bcrypt_pbkdf, via Python's `bcrypt.kdf`.
        let mut key = [0; 53];
        bcrypt_pbkdf(b"password", b"salt", 4, &mut key).unwrap();
        assert_eq!(
            crate::base64::encode(&key),
            "W6S/xgx6wnKTFFhAf0wcSTbqNWxVElxaJ5t5HWW/mELUnX4bVyqQUnFev6lCHn6UnY+PGb4="
        );
    }
}
