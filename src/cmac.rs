//! CMAC with AES (SP 800-38B, RFC 4493). The API follows `aws-lc-rs::cmac`.
//!
//! # Example
//!
//! ```
//! use glomar::cmac;
//!
//! let key = cmac::Key::new(cmac::AES_128, &[0x42; 16])?;
//! let tag = cmac::sign(&key, b"message")?;
//! cmac::verify(&key, b"message", tag.as_ref())?;
//! # Ok::<(), glomar::error::Unspecified>(())
//! ```

use crate::aes::Aes;
use crate::block::{BLOCK_LEN, BlockCipher};
use crate::error::Unspecified;
use crate::modes::cmac::{Cmac, CmacKey};
use crate::platform::ct;
use crate::platform::stack::{self, scrubbed};
use crate::rand;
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
    inner: CmacKey<Aes>,
}

impl Key {
    /// Generates a random key for `algorithm`.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the system random number generator fails.
    pub fn generate(algorithm: Algorithm) -> Result<Self, Unspecified> {
        scrubbed::<{ stack::KEY }, _>(|| {
            let mut bytes = [0; 32];
            let key = bytes.get_mut(..algorithm.key_len).ok_or(Unspecified)?;
            rand::fill(key)?;
            let result = Self::new(algorithm, key);
            crate::platform::zeroize::Zeroize::zeroize(&mut bytes);
            result
        })
    }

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
            let aes = Aes::new(key_value).ok_or(Unspecified)?;
            Ok(Self {
                algorithm,
                inner: CmacKey::new(aes),
            })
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
            .field(&crate::platform::hex::Hex(&self.0))
            .finish()
    }
}

/// An in-progress CMAC computation.
#[derive(Clone)]
pub struct Context {
    algorithm: Algorithm,
    state: Cmac<CmacKey<Aes>>,
}

impl Context {
    /// Starts a computation with `key`.
    #[must_use]
    pub fn with_key(key: &Key) -> Self {
        scrubbed::<{ stack::SMALL_OP }, _>(|| Self {
            algorithm: key.algorithm,
            state: Cmac::new(key.inner.clone()),
        })
    }

    /// Appends `data` to the message.
    ///
    /// # Errors
    ///
    /// Never fails; the `Result` matches `aws-lc-rs`.
    pub fn update(&mut self, data: &[u8]) -> Result<(), Unspecified> {
        scrubbed::<{ stack::SMALL_OP }, _>(|| {
            let _dit = crate::platform::dit::enable();
            self.state.update(data);
        });
        Ok(())
    }

    /// Finishes and returns the tag.
    ///
    /// # Errors
    ///
    /// Never fails; the `Result` matches `aws-lc-rs`.
    pub fn sign(self) -> Result<Tag, Unspecified> {
        scrubbed::<{ stack::SMALL_OP }, _>(|| {
            let _dit = crate::platform::dit::enable();
            Ok(Tag(self.state.finish()))
        })
    }

    /// Finishes and checks `tag` in constant time.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `tag` is not the full, correct tag.
    pub fn verify(self, tag: &[u8]) -> Result<(), Unspecified> {
        scrubbed::<{ stack::SMALL_OP }, _>(|| {
            let _dit = crate::platform::dit::enable();
            check(self.state, tag)
        })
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
    scrubbed::<{ stack::AES_OP }, _>(|| {
        let _dit = crate::platform::dit::enable();
        let mut state = Cmac::new(key.inner.clone());
        state.update(data);
        Ok(Tag(state.finish()))
    })
}

/// Writes the CMAC of `data` under `key` to the start of `output`,
/// returning that prefix.
///
/// # Errors
///
/// [`Unspecified`] if `output` is shorter than the tag.
pub fn sign_to_buffer<'out>(
    key: &Key,
    data: &[u8],
    output: &'out mut [u8],
) -> Result<&'out mut [u8], Unspecified> {
    let out = output.get_mut(..TAG_LEN).ok_or(Unspecified)?;
    out.copy_from_slice(sign(key, data)?.as_ref());
    Ok(out)
}

/// Checks the CMAC of `data` under `key` in constant time.
///
/// # Errors
///
/// [`Unspecified`] if `tag` is not the full, correct tag.
pub fn verify(key: &Key, data: &[u8], tag: &[u8]) -> Result<(), Unspecified> {
    scrubbed::<{ stack::AES_OP }, _>(|| {
        let _dit = crate::platform::dit::enable();
        let mut state = Cmac::new(key.inner.clone());
        state.update(data);
        check(state, tag)
    })
}

/// Finishes `state` and checks `tag` in constant time.
fn check(state: Cmac<CmacKey<Aes>>, tag: &[u8]) -> Result<(), Unspecified> {
    let mut expected = state.finish();
    let ok = ct::bytes_equal(&expected, tag);
    crate::platform::zeroize::overwrite(&mut expected, [0; TAG_LEN]);
    if ok.declassify() {
        Ok(())
    } else {
        Err(Unspecified)
    }
}

#[cfg(test)]
mod tests;
