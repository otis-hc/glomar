//! HKDF (RFC 5869), including over SHA-3.
//!
//! # Example
//!
//! ```
//! use glomar::{hkdf, hmac};
//!
//! let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, b"salt");
//! let prk = salt.extract(b"input key material");
//!
//! // Any length: a key type of your own.
//! struct Len(usize);
//! impl hkdf::KeyType for Len {
//!     fn len(&self) -> usize {
//!         self.0
//!     }
//! }
//! let mut okm = [0; 42];
//! prk.expand(&[b"info"], Len(42))?.fill(&mut okm)?;
//!
//! // Or a key for another algorithm directly.
//! let mac_key: hmac::Key = prk.expand(&[b"mac"], hmac::HMAC_SHA256)?.into();
//! # Ok::<(), glomar::error::Unspecified>(())
//! ```

use crate::error::Unspecified;
use crate::platform::stack::{self, scrubbed};
use crate::platform::zeroize::Zeroize;
use crate::{digest, hmac};

/// An HKDF algorithm: HKDF over one HMAC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Algorithm(hmac::Algorithm);

impl Algorithm {
    pub(crate) const fn new(digest: &'static digest::Algorithm) -> Self {
        Self(hmac::Algorithm::new(digest))
    }

    /// The underlying HMAC algorithm.
    #[must_use]
    pub const fn hmac_algorithm(&self) -> hmac::Algorithm {
        self.0
    }
}

/// HKDF-SHA-1, for legacy protocols only.
pub static HKDF_SHA1_FOR_LEGACY_USE_ONLY: Algorithm =
    Algorithm::new(&digest::SHA1_FOR_LEGACY_USE_ONLY);
/// HKDF-SHA-224. Not in `ring` or `aws-lc-rs`.
pub static HKDF_SHA224: Algorithm = Algorithm::new(&digest::SHA224);
/// HKDF-SHA-256.
pub static HKDF_SHA256: Algorithm = Algorithm::new(&digest::SHA256);
/// HKDF-SHA-384.
pub static HKDF_SHA384: Algorithm = Algorithm::new(&digest::SHA384);
/// HKDF-SHA-512.
pub static HKDF_SHA512: Algorithm = Algorithm::new(&digest::SHA512);
/// HKDF-SHA-512/224. Not in `ring` or `aws-lc-rs`.
pub static HKDF_SHA512_224: Algorithm = Algorithm::new(&digest::SHA512_224);
/// HKDF-SHA-512/256. Not in `ring` or `aws-lc-rs`.
pub static HKDF_SHA512_256: Algorithm = Algorithm::new(&digest::SHA512_256);
/// HKDF-SHA3-224. Not in `ring` or `aws-lc-rs`.
pub static HKDF_SHA3_224: Algorithm = Algorithm::new(&digest::SHA3_224);
/// HKDF-SHA3-256. Not in `ring` or `aws-lc-rs`.
pub static HKDF_SHA3_256: Algorithm = Algorithm::new(&digest::SHA3_256);
/// HKDF-SHA3-384. Not in `ring` or `aws-lc-rs`.
pub static HKDF_SHA3_384: Algorithm = Algorithm::new(&digest::SHA3_384);
/// HKDF-SHA3-512. Not in `ring` or `aws-lc-rs`.
pub static HKDF_SHA3_512: Algorithm = Algorithm::new(&digest::SHA3_512);
/// HKDF-SM3, as RFC 8998's TLS 1.3 suites use it. Not in `ring` or
/// `aws-lc-rs`.
pub static HKDF_SM3: Algorithm = Algorithm::new(&digest::SM3);
/// HKDF-Streebog-256, as RFC 9367's TLS 1.3 suites use it. Not in `ring` or
/// `aws-lc-rs`.
pub static HKDF_STREEBOG_256: Algorithm = Algorithm::new(&digest::STREEBOG_256);
/// HKDF-Streebog-512. Not in `ring` or `aws-lc-rs`.
pub static HKDF_STREEBOG_512: Algorithm = Algorithm::new(&digest::STREEBOG_512);

/// The type of key [`Prk::expand`] derives, which fixes its length.
#[allow(
    clippy::len_without_is_empty,
    reason = "`ring`'s trait, kept as is for compatibility"
)]
pub trait KeyType {
    /// The length of the key, in bytes.
    fn len(&self) -> usize;
}

impl KeyType for Algorithm {
    fn len(&self) -> usize {
        self.0.digest_algorithm().output_len()
    }
}

/// A salt for [`Salt::extract`].
#[derive(Debug)]
pub struct Salt(hmac::Key);

impl Salt {
    /// A salt for `algorithm`. An empty `value` is RFC 5869's default salt,
    /// `HashLen` zero bytes.
    #[must_use]
    pub fn new(algorithm: Algorithm, value: &[u8]) -> Self {
        scrubbed::<{ stack::SMALL_KEY }, _>(|| Self(hmac::Key::unscrubbed(algorithm.0, value)))
    }

    /// RFC 5869's default salt, `HashLen` zero bytes: the same as an empty
    /// salt for [`Self::new`]. As in `aws-lc-rs`.
    ///
    /// Prefer a random salt where there is one (RFC 5869 §3.1).
    #[must_use]
    pub fn none(algorithm: Algorithm) -> Self {
        Self::new(algorithm, &[])
    }

    /// RFC 5869 §2.2: `PRK = HMAC-Hash(salt, secret)`.
    #[must_use]
    pub fn extract(&self, secret: &[u8]) -> Prk {
        scrubbed::<{ stack::SMALL_KEY }, _>(|| {
            let mut prk = hmac::tag(&self.0, secret);
            let key = hmac::Key::unscrubbed(self.0.algorithm(), prk.as_ref());
            prk.zeroize();
            Prk(key)
        })
    }

    /// The algorithm of this salt.
    #[must_use]
    pub const fn algorithm(&self) -> Algorithm {
        Algorithm(self.0.algorithm())
    }
}

impl From<Okm<'_, Algorithm>> for Salt {
    fn from(okm: Okm<'_, Algorithm>) -> Self {
        scrubbed::<{ stack::KEY }, _>(|| Self(okm.into_key()))
    }
}

/// A pseudorandom key, the output of [`Salt::extract`]. Wiped on drop (best
/// effort).
#[derive(Clone, Debug)]
pub struct Prk(hmac::Key);

impl Prk {
    /// Uses `value` as a PRK directly, skipping extraction. Only for keys
    /// that are already uniformly random, such as a TLS 1.3 secret.
    #[must_use]
    pub fn new_less_safe(algorithm: Algorithm, value: &[u8]) -> Self {
        scrubbed::<{ stack::SMALL_KEY }, _>(|| Self(hmac::Key::unscrubbed(algorithm.0, value)))
    }

    /// RFC 5869 §2.3 with `info` the concatenation of the slices, deriving
    /// `len.len()` bytes.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `len.len()` exceeds `255 * HashLen`.
    pub fn expand<'a, L: KeyType>(
        &'a self,
        info: &'a [&'a [u8]],
        len: L,
    ) -> Result<Okm<'a, L>, Unspecified> {
        let hash_len = self.0.algorithm().digest_algorithm().output_len();
        let len_cached = len.len();
        if len_cached > hash_len.saturating_mul(255) {
            return Err(Unspecified);
        }
        Ok(Okm {
            prk: self,
            info,
            len,
            len_cached,
        })
    }
}

impl From<Okm<'_, Algorithm>> for Prk {
    fn from(okm: Okm<'_, Algorithm>) -> Self {
        scrubbed::<{ stack::KEY }, _>(|| Self(okm.into_key()))
    }
}

impl Okm<'_, Algorithm> {
    /// An HMAC key of `HashLen` bytes of this output.
    fn into_key(self) -> hmac::Key {
        let algorithm = self.len.0;
        let mut bytes = [0; digest::MAX_OUTPUT_LEN];
        let bytes = bytes
            .get_mut(..algorithm.digest_algorithm().output_len())
            .unwrap_or_default();
        self.fill_exact(bytes);
        let key = hmac::Key::unscrubbed(algorithm, bytes);
        bytes.zeroize();
        key
    }
}

/// Output keying material: the result of [`Prk::expand`], not yet computed.
pub struct Okm<'a, L: KeyType> {
    prk: &'a Prk,
    info: &'a [&'a [u8]],
    len: L,
    len_cached: usize,
}

impl<L: KeyType> core::fmt::Debug for Okm<'_, L> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Okm")
            .field("len", &self.len_cached)
            .finish_non_exhaustive()
    }
}

impl<L: KeyType> Okm<'_, L> {
    /// The key type, which fixes the length.
    pub const fn len(&self) -> &L {
        &self.len
    }

    /// Writes the output keying material to `out`.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `out` is not `self.len().len()` bytes.
    pub fn fill(self, out: &mut [u8]) -> Result<(), Unspecified> {
        if out.len() != self.len_cached {
            return Err(Unspecified);
        }
        scrubbed::<{ stack::LARGE_OP }, _>(|| self.fill_exact(out));
        Ok(())
    }

    /// [`Self::fill`] for an `out` of the right length; RFC 5869 §2.3:
    /// `T(i) = HMAC-Hash(PRK, T(i - 1) || info || i)`.
    pub(crate) fn fill_exact(self, out: &mut [u8]) {
        let _dit = crate::platform::dit::enable();
        let key = &self.prk.0;
        let hash_len = key.algorithm().digest_algorithm().output_len().max(1);
        let mut t: Option<hmac::Tag> = None;
        // At most 255 blocks, checked by `expand`.
        for (chunk, i) in out.chunks_mut(hash_len).zip(1..=255u8) {
            let mut ctx = hmac::Context::start(key);
            if let Some(previous) = &t {
                ctx.absorb(previous.as_ref());
            }
            self.info.iter().for_each(|part| ctx.absorb(part));
            ctx.absorb(&[i]);
            let tag = t.insert(ctx.finish());
            chunk
                .iter_mut()
                .zip(tag.as_ref())
                .for_each(|(o, &b)| *o = b);
        }
        if let Some(tag) = &mut t {
            tag.zeroize();
        }
    }
}

#[cfg(test)]
mod tests;
