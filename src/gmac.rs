//! GMAC with AES (SP 800-38D §3, §7 with an empty payload): GCM's tag over
//! data it authenticates but does not encrypt.
//!
//! **Each nonce may be used once per key.** A repeated nonce reveals the
//! hash key, and with it forgeries for every nonce. Nonces are 96 bits, as
//! for [`crate::aead::AES_128_GCM`]; random ones are safe for up to `2^32`
//! tags per key (SP 800-38D §8.3).
//!
//! Keys enforce AES-GCM's usage limit, which `aws-lc-rs` does not: signing
//! fails once a key has authenticated `2^36` blocks (1 TiB), where an
//! attacker's advantage could pass `2^-57` (see [`crate::aead`]). Verifying
//! has no limit with the full 16-byte tag.
//!
//! # Example
//!
//! ```
//! use glomar::{aead::Nonce, gmac};
//!
//! let key = gmac::Key::new(gmac::AES_128, &[0x42; 16])?;
//! let tag = gmac::sign(&key, Nonce::assume_unique_for_key([1; 12]), b"message")?;
//! gmac::verify(&key, Nonce::assume_unique_for_key([1; 12]), b"message", tag.as_ref())?;
//! # Ok::<(), glomar::error::Unspecified>(())
//! ```

use crate::aead::limits::{self, Limits, Usage};
use crate::aead::{NONCE_LEN, Nonce};
use crate::aes::Aes;
use crate::block::BLOCK_LEN;
use crate::error::Unspecified;
use crate::modes::{Aead as _, gcm};
use crate::platform::stack::{self, scrubbed};
use crate::platform::{ct, zeroize::overwrite};
use core::fmt;

/// The GMAC tag length: the full block.
const TAG_LEN: usize = BLOCK_LEN;

/// SP 800-38D §5.2.1.1: at most `2^64 - 1` bits of data.
const MAX_DATA_LEN: u64 = (1 << 61) - 1;

/// GCM's, with the data as associated data and nothing encrypted.
const LIMITS: Limits = limits::gcm(TAG_LEN);

/// A GMAC algorithm: AES with one key size.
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

/// GMAC with AES-128.
pub const AES_128: Algorithm = Algorithm {
    name: "AES_128",
    key_len: 16,
};

/// GMAC with AES-192.
pub const AES_192: Algorithm = Algorithm {
    name: "AES_192",
    key_len: 24,
};

/// GMAC with AES-256.
pub const AES_256: Algorithm = Algorithm {
    name: "AES_256",
    key_len: 32,
};

/// A GMAC key. Wiped on drop (best effort).
pub struct Key {
    algorithm: Algorithm,
    inner: gcm::Key<Aes>,
    usage: Usage,
}

impl Key {
    /// A key from its bytes.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `key_value` is not `algorithm.key_len()` bytes.
    pub fn new(algorithm: Algorithm, key_value: &[u8]) -> Result<Self, Unspecified> {
        scrubbed::<{ stack::KEY }, _>(|| {
            let _dit = crate::platform::dit::enable();
            if key_value.len() != algorithm.key_len {
                return Err(Unspecified);
            }
            Ok(Self {
                algorithm,
                inner: gcm::Key::new(key_value, TAG_LEN).ok_or(Unspecified)?,
                usage: Usage::new(),
            })
        })
    }

    /// The algorithm of this key.
    #[must_use]
    pub const fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    fn tag(&self, nonce: Nonce, data: &[u8]) -> Result<[u8; TAG_LEN], Unspecified> {
        let nonce = nonce.into_inner();
        let iv = <&[u8; NONCE_LEN]>::try_from(nonce.as_ref()).map_err(|_| Unspecified)?;
        if u64::try_from(data.len()).map_err(|_| Unspecified)? > MAX_DATA_LEN {
            return Err(Unspecified);
        }
        Ok(self.inner.gmac(iv, data))
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Key")
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

/// A computed GMAC tag.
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
            .field(&crate::platform::hex::Hex(&self.0))
            .finish()
    }
}

/// The GMAC of `data` under `key` and `nonce`, which must not repeat.
///
/// # Errors
///
/// [`Unspecified`] if `nonce` is not 12 bytes, `data` is too long, or the
/// key's usage limit is spent.
pub fn sign(key: &Key, nonce: Nonce, data: &[u8]) -> Result<Tag, Unspecified> {
    scrubbed::<{ stack::SMALL_OP }, _>(|| {
        let _dit = crate::platform::dit::enable();
        let tag = key.tag(nonce, data)?;
        if key.usage.seal(&LIMITS, data.len(), 0) {
            Ok(Tag(tag))
        } else {
            Err(Unspecified)
        }
    })
}

/// Checks `tag` against the GMAC of `data`, in constant time.
///
/// # Errors
///
/// [`Unspecified`] if `tag` is not the full, correct tag.
pub fn verify(key: &Key, nonce: Nonce, data: &[u8], tag: &[u8]) -> Result<(), Unspecified> {
    scrubbed::<{ stack::SMALL_OP }, _>(|| {
        let _dit = crate::platform::dit::enable();
        let mut expected = key.tag(nonce, data)?;
        let ok = ct::bytes_equal(&expected, tag);
        overwrite(&mut expected, [0; TAG_LEN]);
        if ok.declassify() {
            Ok(())
        } else {
            Err(Unspecified)
        }
    })
}

#[cfg(test)]
mod tests;
