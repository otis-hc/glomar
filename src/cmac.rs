//! CMAC with AES (SP 800-38B, RFC 4493), API-compatible with
//! `aws-lc-rs::cmac`.
//!
//! # Example
//!
//! ```
//! use tachyon_crypto::cmac;
//!
//! let key = cmac::Key::new(cmac::AES_128, &[0x42; 16])?;
//! let tag = cmac::sign(&key, b"message")?;
//! cmac::verify(&key, b"message", tag.as_ref())?;
//! # Ok::<(), tachyon_crypto::error::Unspecified>(())
//! ```

use crate::aes::{Aes, BLOCK_LEN, Block};
use crate::error::Unspecified;
use crate::{ct, rand};
use core::fmt;

/// The CMAC tag length: the full AES block.
const TAG_LEN: usize = BLOCK_LEN;

/// A CMAC algorithm: AES with one key size.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Algorithm {
    name: &'static str,
    key_len: usize,
}

impl Algorithm {
    /// The key length in bytes.
    #[must_use]
    pub const fn key_len(&self) -> usize {
        self.key_len
    }

    /// The tag length in bytes.
    #[must_use]
    pub const fn tag_len(&self) -> usize {
        TAG_LEN
    }
}

impl fmt::Debug for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name)
    }
}

/// CMAC with AES-128.
pub const AES_128: Algorithm = Algorithm {
    name: "AES_128",
    key_len: 16,
};

/// CMAC with AES-192.
pub const AES_192: Algorithm = Algorithm {
    name: "AES_192",
    key_len: 24,
};

/// CMAC with AES-256.
pub const AES_256: Algorithm = Algorithm {
    name: "AES_256",
    key_len: 32,
};

/// A CMAC key. Wiped on drop (best effort).
#[derive(Clone)]
pub struct Key {
    algorithm: Algorithm,
    inner: CmacKey,
}

impl Key {
    /// Generates a random key for `algorithm`.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the system random number generator fails.
    pub fn generate(algorithm: Algorithm) -> Result<Self, Unspecified> {
        let mut bytes = [0; 32];
        let key = bytes.get_mut(..algorithm.key_len).ok_or(Unspecified)?;
        rand::fill(key)?;
        let result = Self::new(algorithm, key);
        crate::zeroize::Zeroize::zeroize(&mut bytes);
        result
    }

    /// A key from its bytes.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `key_value` is not `algorithm.key_len()` bytes.
    pub fn new(algorithm: Algorithm, key_value: &[u8]) -> Result<Self, Unspecified> {
        if key_value.len() != algorithm.key_len {
            return Err(Unspecified);
        }
        let aes = Aes::new(key_value).ok_or(Unspecified)?;
        Ok(Self {
            algorithm,
            inner: CmacKey::new(aes),
        })
    }

    /// The algorithm of this key.
    #[must_use]
    pub const fn algorithm(&self) -> Algorithm {
        self.algorithm
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Key")
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

/// A computed CMAC tag.
#[derive(Clone, Copy)]
pub struct Tag([u8; TAG_LEN]);

impl AsRef<[u8]> for Tag {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Tag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Tag")
            .field(&crate::hex::Hex(&self.0))
            .finish()
    }
}

/// An in-progress CMAC computation.
#[derive(Clone)]
pub struct Context {
    algorithm: Algorithm,
    state: Cmac<CmacKey>,
}

impl Context {
    /// Starts a computation with `key`.
    #[must_use]
    pub fn with_key(key: &Key) -> Self {
        Self {
            algorithm: key.algorithm,
            state: Cmac::new(key.inner.clone()),
        }
    }

    /// Appends `data` to the message.
    ///
    /// # Errors
    ///
    /// Never fails; the `Result` matches `aws-lc-rs`.
    pub fn update(&mut self, data: &[u8]) -> Result<(), Unspecified> {
        self.state.update(data);
        Ok(())
    }

    /// Finishes and returns the tag.
    ///
    /// # Errors
    ///
    /// Never fails; the `Result` matches `aws-lc-rs`.
    pub fn sign(self) -> Result<Tag, Unspecified> {
        Ok(Tag(self.state.finish()))
    }

    /// Finishes and checks `tag` in constant time.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `tag` is not the full, correct tag.
    pub fn verify(self, tag: &[u8]) -> Result<(), Unspecified> {
        let ok = ct::bytes_equal(&self.state.finish(), tag);
        if ok.bit() == 1 {
            Ok(())
        } else {
            Err(Unspecified)
        }
    }
}

impl fmt::Debug for Context {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Context")
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

/// The CMAC of `data` under `key`.
///
/// # Errors
///
/// Never fails; the `Result` matches `aws-lc-rs`.
pub fn sign(key: &Key, data: &[u8]) -> Result<Tag, Unspecified> {
    let mut ctx = Context::with_key(key);
    ctx.update(data)?;
    ctx.sign()
}

/// Checks the CMAC of `data` under `key` in constant time.
///
/// # Errors
///
/// [`Unspecified`] if `tag` is not the full, correct tag.
pub fn verify(key: &Key, data: &[u8], tag: &[u8]) -> Result<(), Unspecified> {
    let mut ctx = Context::with_key(key);
    ctx.update(data)?;
    ctx.verify(tag)
}

/// The cipher and the subkeys `K1`, `K2` (SP 800-38B §6.1).
#[derive(Clone)]
pub(crate) struct CmacKey {
    aes: Aes,
    k1: Block,
    k2: Block,
}

impl CmacKey {
    pub(crate) fn new(aes: Aes) -> Self {
        let k1 = dbl(aes.encrypt_block([0; BLOCK_LEN]));
        let k2 = dbl(k1);
        Self { aes, k1, k2 }
    }
}

impl Drop for CmacKey {
    fn drop(&mut self) {
        crate::zeroize::overwrite(&mut self.k1, [0; BLOCK_LEN]);
        crate::zeroize::overwrite(&mut self.k2, [0; BLOCK_LEN]);
    }
}

/// Doubling in GF(2^128) mod `x^128 + x^7 + x^2 + x + 1`, big-endian
/// (SP 800-38B §6.1; RFC 5297 §2.3 `dbl`).
pub(crate) const fn dbl(block: Block) -> Block {
    let x = u128::from_be_bytes(block);
    let carry = 0u128.wrapping_sub(x >> 127);
    ((x << 1) ^ (carry & 0x87)).to_be_bytes()
}

/// A running CMAC (SP 800-38B §6.2). The last block is held back until
/// `finish`, which needs to know whether it was complete.
#[derive(Clone)]
pub(crate) struct Cmac<K> {
    key: K,
    chain: Block,
    buffer: Block,
    buffered: usize,
}

impl<K: core::borrow::Borrow<CmacKey>> Cmac<K> {
    pub(crate) const fn new(key: K) -> Self {
        Self {
            key,
            chain: [0; BLOCK_LEN],
            buffer: [0; BLOCK_LEN],
            buffered: 0,
        }
    }

    pub(crate) fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if self.buffered == BLOCK_LEN {
                xor_into(&mut self.chain, &self.buffer);
                self.chain = self.key.borrow().aes.encrypt_block(self.chain);
                self.buffered = 0;
            }
            let free = self.buffer.get_mut(self.buffered..).unwrap_or_default();
            let taken = free.iter_mut().zip(data).map(|(d, s)| *d = *s).count();
            self.buffered = self.buffered.wrapping_add(taken);
            data = data.get(taken..).unwrap_or_default();
        }
    }

    pub(crate) fn finish(mut self) -> Block {
        let key = self.key.borrow();
        if self.buffered == BLOCK_LEN {
            xor_into(&mut self.buffer, &key.k1);
        } else {
            let padding = self.buffer.iter_mut().skip(self.buffered);
            padding
                .enumerate()
                .for_each(|(i, b)| *b = if i == 0 { 0x80 } else { 0 });
            xor_into(&mut self.buffer, &key.k2);
        }
        xor_into(&mut self.chain, &self.buffer);
        let tag = key.aes.encrypt_block(self.chain);
        crate::zeroize::overwrite(&mut self.chain, [0; BLOCK_LEN]);
        crate::zeroize::overwrite(&mut self.buffer, [0; BLOCK_LEN]);
        tag
    }
}

pub(crate) fn xor_into(dst: &mut [u8], src: &[u8]) {
    for (d, s) in dst.iter_mut().zip(src) {
        *d ^= s;
    }
}

#[cfg(test)]
mod tests;
