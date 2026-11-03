//! AES Key Wrap: KW (SP 800-38F §6.2, RFC 3394) and KWP, with padding
//! (§6.3, RFC 5649). The API follows `aws-lc-rs::key_wrap`.
//!
//! # Example
//!
//! ```
//! use glomar::key_wrap::{AES_128, AesKek, KeyWrap};
//!
//! let key = [0x42; 32];
//! let mut wrapped = [0; 40];
//! let wrapped = AesKek::new(&AES_128, &[7; 16])?.wrap(&key, &mut wrapped)?;
//! let mut unwrapped = [0; 32];
//! let unwrapped = AesKek::new(&AES_128, &[7; 16])?.unwrap(wrapped, &mut unwrapped)?;
//! assert_eq!(unwrapped, &key);
//! # Ok::<(), glomar::error::Unspecified>(())
//! ```

use crate::aes::Aes;
use crate::block::BlockCipher as _;
use crate::error::Unspecified;
use crate::modes::kw::{ICV1, SEMIBLOCK, semiblocks, unwrap, unwrap_padded, wrap, wrap_padded};
#[cfg(glomar_audit)]
use crate::platform::ct::Choice;
use crate::platform::stack::{self, scrubbed};
use core::fmt;

/// A block cipher identifier.
#[non_exhaustive]
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum BlockCipherId {
    /// AES-128.
    Aes128,
    /// AES-192.
    Aes192,
    /// AES-256.
    Aes256,
}

mod sealed {
    pub trait Sealed {}
}

/// A block cipher usable for key wrapping.
pub trait BlockCipher: 'static + fmt::Debug + sealed::Sealed {
    /// The cipher identifier.
    fn id(&self) -> BlockCipherId;

    /// The key length in bytes.
    fn key_len(&self) -> usize;
}

/// AES with one key size.
pub struct AesBlockCipher {
    id: BlockCipherId,
    key_len: usize,
}

impl BlockCipher for AesBlockCipher {
    fn id(&self) -> BlockCipherId {
        self.id
    }

    fn key_len(&self) -> usize {
        self.key_len
    }
}

impl sealed::Sealed for AesBlockCipher {}

impl fmt::Debug for AesBlockCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.id, f)
    }
}

/// AES-128.
pub const AES_128: AesBlockCipher = AesBlockCipher {
    id: BlockCipherId::Aes128,
    key_len: 16,
};

/// AES-192.
pub const AES_192: AesBlockCipher = AesBlockCipher {
    id: BlockCipherId::Aes192,
    key_len: 24,
};

/// AES-256.
pub const AES_256: AesBlockCipher = AesBlockCipher {
    id: BlockCipherId::Aes256,
    key_len: 32,
};

/// Key wrapping without padding (KW).
pub trait KeyWrap: sealed::Sealed {
    /// Wraps `plaintext`, a multiple of 8 bytes and at least 16, into
    /// `output`, which needs 8 bytes more.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if a length is unsuitable.
    fn wrap<'output>(
        self,
        plaintext: &[u8],
        output: &'output mut [u8],
    ) -> Result<&'output mut [u8], Unspecified>;

    /// Unwraps `ciphertext` into `output`, which needs 8 bytes less.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if a length is unsuitable or the integrity check
    /// fails; the output is then zeroed.
    fn unwrap<'output>(
        self,
        ciphertext: &[u8],
        output: &'output mut [u8],
    ) -> Result<&'output mut [u8], Unspecified>;
}

/// Key wrapping with padding (KWP), for key data of any length.
pub trait KeyWrapPadded: sealed::Sealed {
    /// Wraps `plaintext`, 1 to `2^32 - 1` bytes, into `output`, which needs
    /// its length rounded up to 8, plus 8.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if a length is unsuitable.
    fn wrap_with_padding<'output>(
        self,
        plaintext: &[u8],
        output: &'output mut [u8],
    ) -> Result<&'output mut [u8], Unspecified>;

    /// Unwraps `ciphertext` into `output`, which needs 8 bytes less, and
    /// returns the key data.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if a length is unsuitable or the integrity check
    /// fails; the output is then zeroed.
    fn unwrap_with_padding<'output>(
        self,
        ciphertext: &[u8],
        output: &'output mut [u8],
    ) -> Result<&'output mut [u8], Unspecified>;
}

/// An AES key-encryption key.
pub type AesKek = KeyEncryptionKey<AesBlockCipher>;

/// A key-encryption key. Wiped on drop (best effort).
pub struct KeyEncryptionKey<Cipher: BlockCipher> {
    cipher: &'static Cipher,
    aes: Aes,
}

impl<Cipher: BlockCipher> KeyEncryptionKey<Cipher> {
    /// A key for `cipher`.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `key` is not `cipher.key_len()` bytes.
    pub fn new(cipher: &'static Cipher, key: &[u8]) -> Result<Self, Unspecified> {
        scrubbed::<{ stack::KEY }, _>(|| {
            let _dit = crate::platform::dit::enable();
            if key.len() != cipher.key_len() {
                return Err(Unspecified);
            }
            Ok(Self {
                cipher,
                aes: Aes::new(key).ok_or(Unspecified)?,
            })
        })
    }

    /// The cipher's identifier.
    #[must_use]
    pub fn block_cipher_id(&self) -> BlockCipherId {
        self.cipher.id()
    }
}

impl<Cipher: BlockCipher> sealed::Sealed for KeyEncryptionKey<Cipher> {}

impl<Cipher: BlockCipher> fmt::Debug for KeyEncryptionKey<Cipher> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyEncryptionKey")
            .field("cipher", self.cipher)
            .finish_non_exhaustive()
    }
}

impl KeyWrap for KeyEncryptionKey<AesBlockCipher> {
    fn wrap<'output>(
        self,
        plaintext: &[u8],
        output: &'output mut [u8],
    ) -> Result<&'output mut [u8], Unspecified> {
        scrubbed::<{ stack::SMALL_OP }, _>(|| {
            let _dit = crate::platform::dit::enable();
            let len = plaintext.len().checked_add(SEMIBLOCK).ok_or(Unspecified)?;
            let output = output.get_mut(..len).ok_or(Unspecified)?;
            let (a, r) = output
                .split_first_chunk_mut::<SEMIBLOCK>()
                .ok_or(Unspecified)?;
            let r = semiblocks(r)?;
            r.as_flattened_mut().copy_from_slice(plaintext);
            *a = wrap(&self.aes, ICV1, r);
            Ok(output)
        })
    }

    fn unwrap<'output>(
        self,
        ciphertext: &[u8],
        output: &'output mut [u8],
    ) -> Result<&'output mut [u8], Unspecified> {
        scrubbed::<{ stack::SMALL_OP }, _>(|| {
            let _dit = crate::platform::dit::enable();
            let (a, c) = ciphertext
                .split_first_chunk::<SEMIBLOCK>()
                .ok_or(Unspecified)?;
            let output = output.get_mut(..c.len()).ok_or(Unspecified)?;
            let r = semiblocks(output)?;
            r.as_flattened_mut().copy_from_slice(c);
            let ok = unwrap(&self.aes, *a, r);
            if ok.declassify() {
                Ok(output)
            } else {
                Err(Unspecified)
            }
        })
    }
}

impl KeyWrapPadded for KeyEncryptionKey<AesBlockCipher> {
    fn wrap_with_padding<'output>(
        self,
        plaintext: &[u8],
        output: &'output mut [u8],
    ) -> Result<&'output mut [u8], Unspecified> {
        scrubbed::<{ stack::SMALL_OP }, _>(|| {
            let _dit = crate::platform::dit::enable();
            let len = u32::try_from(plaintext.len()).map_err(|_| Unspecified)?;
            let padded = plaintext
                .len()
                .checked_next_multiple_of(SEMIBLOCK)
                .ok_or(Unspecified)?;
            let total = padded.checked_add(SEMIBLOCK).ok_or(Unspecified)?;
            let output = output.get_mut(..total).ok_or(Unspecified)?;
            let (a, r) = output
                .split_first_chunk_mut::<SEMIBLOCK>()
                .ok_or(Unspecified)?;
            let (r, []) = r.as_chunks_mut::<SEMIBLOCK>() else {
                return Err(Unspecified);
            };
            if len == 0 {
                return Err(Unspecified);
            }
            let flat = r.as_flattened_mut();
            flat.fill(0);
            flat.iter_mut().zip(plaintext).for_each(|(o, p)| *o = *p);
            *a = wrap_padded(&self.aes, len, r);
            Ok(output)
        })
    }

    fn unwrap_with_padding<'output>(
        self,
        ciphertext: &[u8],
        output: &'output mut [u8],
    ) -> Result<&'output mut [u8], Unspecified> {
        scrubbed::<{ stack::SMALL_OP }, _>(|| {
            let _dit = crate::platform::dit::enable();
            let (a, c) = ciphertext
                .split_first_chunk::<SEMIBLOCK>()
                .ok_or(Unspecified)?;
            let output = output.get_mut(..c.len()).ok_or(Unspecified)?;
            let (r, []) = output.as_chunks_mut::<SEMIBLOCK>() else {
                return Err(Unspecified);
            };
            if r.is_empty() {
                return Err(Unspecified);
            }
            r.as_flattened_mut().copy_from_slice(c);
            let (ok, len) = unwrap_padded(&self.aes, *a, r);
            if ok.declassify() {
                output.get_mut(..len).ok_or(Unspecified)
            } else {
                Err(Unspecified)
            }
        })
    }
}

/// Wrap then unwrap of `data` under `key`, with the unwrap verdict
/// unrevealed, for `tools/ct-audit`.
#[cfg(glomar_audit)]
pub(crate) fn audit_round_trip(key: &[u8], data: &mut [[u8; SEMIBLOCK]]) -> Choice {
    let Some(aes) = Aes::new(key) else {
        return Choice::from_bit(0);
    };
    let a = wrap(&aes, ICV1, data);
    unwrap(&aes, a, data)
}

/// KWP wrap then unwrap of `data`'s first `len` bytes under `key`, with
/// the unwrap verdict and length unrevealed, for `tools/ct-audit`.
#[cfg(glomar_audit)]
pub(crate) fn audit_padded_round_trip(
    key: &[u8],
    len: u32,
    data: &mut [[u8; SEMIBLOCK]],
) -> (Choice, usize) {
    let Some(aes) = Aes::new(key) else {
        return (Choice::from_bit(0), 0);
    };
    let a = wrap_padded(&aes, len, data);
    unwrap_padded(&aes, a, data)
}

#[cfg(test)]
mod tests;
