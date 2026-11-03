//! QUIC header protection (RFC 9001 §5.4).
//!
//! # Example
//!
//! ```
//! use glomar::aead::quic;
//!
//! let key = quic::HeaderProtectionKey::new(&quic::AES_128, &[0x42; 16])?;
//! let sample = [0x17; 16]; // from the protected packet's ciphertext
//! let mask = key.new_mask(&sample)?;
//! # let _ = mask;
//! # Ok::<(), glomar::error::Unspecified>(())
//! ```

use super::MAX_KEY_LEN;
use crate::aes::Aes;
use crate::block::{BLOCK_LEN, BlockCipher};
use crate::chacha::{self, KEY_LEN};
use crate::error::Unspecified;
use crate::hkdf;
use crate::platform::stack::{self, scrubbed};
use crate::platform::zeroize::{Zeroize, overwrite};
use core::fmt;

/// The ciphertext sample a mask is computed from.
pub type Sample = [u8; BLOCK_LEN];

/// A header protection algorithm.
#[derive(PartialEq, Eq)]
pub struct Algorithm {
    name: &'static str,
    key_len: usize,
    cipher: Cipher,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Cipher {
    Aes,
    ChaCha20,
}

impl Algorithm {
    /// The key length in bytes.
    #[must_use]
    pub const fn key_len(&self) -> usize {
        self.key_len
    }

    /// The sample length in bytes.
    #[must_use]
    pub const fn sample_len(&self) -> usize {
        BLOCK_LEN
    }
}

impl fmt::Debug for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name)
    }
}

/// Derives a key for the algorithm with HKDF, as in `ring`.
impl hkdf::KeyType for &'static Algorithm {
    fn len(&self) -> usize {
        self.key_len
    }
}

/// AES-128 header protection (§5.4.3).
pub static AES_128: Algorithm = Algorithm {
    name: "AES_128",
    key_len: 16,
    cipher: Cipher::Aes,
};

/// AES-256 header protection (§5.4.3).
pub static AES_256: Algorithm = Algorithm {
    name: "AES_256",
    key_len: 32,
    cipher: Cipher::Aes,
};

/// `ChaCha20` header protection (§5.4.4).
pub static CHACHA20: Algorithm = Algorithm {
    name: "CHACHA20",
    key_len: KEY_LEN,
    cipher: Cipher::ChaCha20,
};

/// A header protection key. Wiped on drop (best effort).
pub struct HeaderProtectionKey {
    algorithm: &'static Algorithm,
    inner: Inner,
}

#[allow(
    clippy::large_enum_variant,
    reason = "no_std without alloc: the AES key is held inline"
)]
enum Inner {
    Aes(Aes),
    ChaCha20(ChaChaKey),
    /// Fails closed. Only for the infallible conversion from
    /// [`hkdf::Okm`], which never builds it.
    Unusable,
}

struct ChaChaKey([u8; KEY_LEN]);

impl Drop for ChaChaKey {
    fn drop(&mut self) {
        overwrite(&mut self.0, [0; KEY_LEN]);
    }
}

impl Inner {
    fn new(algorithm: &Algorithm, key: &[u8]) -> Option<Self> {
        if key.len() != algorithm.key_len {
            return None;
        }
        match algorithm.cipher {
            Cipher::Aes => Aes::new(key).map(Self::Aes),
            Cipher::ChaCha20 => key.try_into().ok().map(|k| Self::ChaCha20(ChaChaKey(k))),
        }
    }
}

impl HeaderProtectionKey {
    /// A key for `algorithm` from its bytes.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `key_bytes` is not `algorithm.key_len()` bytes.
    pub fn new(algorithm: &'static Algorithm, key_bytes: &[u8]) -> Result<Self, Unspecified> {
        scrubbed::<{ stack::KEY }, _>(|| {
            let _dit = crate::platform::dit::enable();
            let inner = Inner::new(algorithm, key_bytes).ok_or(Unspecified)?;
            Ok(Self { algorithm, inner })
        })
    }

    /// The first five bytes of the mask for `sample`: AES of the sample, or
    /// `ChaCha20` from the sample's first four bytes as the little-endian
    /// counter and the rest as the nonce, over zeros.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `sample` is not `sample_len()` bytes.
    pub fn new_mask(&self, sample: &[u8]) -> Result<[u8; 5], Unspecified> {
        scrubbed::<{ stack::SMALL_OP }, _>(|| self.mask(sample))
    }

    fn mask(&self, sample: &[u8]) -> Result<[u8; 5], Unspecified> {
        let _dit = crate::platform::dit::enable();
        let sample = Sample::try_from(sample).map_err(|_| Unspecified)?;
        let mut block = match &self.inner {
            Inner::Aes(aes) => aes.encrypt_block(sample),
            Inner::ChaCha20(key) => {
                let (counter, nonce) = sample.split_first_chunk::<4>().ok_or(Unspecified)?;
                let nonce = nonce.try_into().map_err(|_| Unspecified)?;
                let mut state = chacha::state(&key.0, u32::from_le_bytes(*counter), nonce);
                let mut keystream = chacha::block(&state);
                overwrite(&mut state, [0; 16]);
                let block = keystream.first_chunk().copied().ok_or(Unspecified);
                overwrite(&mut keystream, [0; chacha::BLOCK_LEN]);
                block?
            }
            Inner::Unusable => return Err(Unspecified),
        };
        let mask = block.first_chunk().copied().ok_or(Unspecified);
        block.zeroize();
        mask
    }

    /// The algorithm of this key.
    #[must_use]
    pub const fn algorithm(&self) -> &'static Algorithm {
        self.algorithm
    }
}

impl From<hkdf::Okm<'_, &'static Algorithm>> for HeaderProtectionKey {
    fn from(okm: hkdf::Okm<'_, &'static Algorithm>) -> Self {
        scrubbed::<{ stack::KEY }, _>(|| {
            let _dit = crate::platform::dit::enable();
            let algorithm = *okm.len();
            let mut bytes = [0; MAX_KEY_LEN];
            let key = bytes.get_mut(..algorithm.key_len).unwrap_or_default();
            okm.fill_exact(key);
            let inner = Inner::new(algorithm, key).unwrap_or(Inner::Unusable);
            bytes.zeroize();
            Self { algorithm, inner }
        })
    }
}

impl fmt::Debug for HeaderProtectionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HeaderProtectionKey")
            .field("algorithm", self.algorithm)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
