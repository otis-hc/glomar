//! The TLS 1.2 PRF (RFC 5246 §5), for the master secret (with RFC 7627's
//! extended master secret) and key block, in `aws-lc-rs`'s API.
//!
//! `PRF(secret, label, seed) = P_hash(secret, label || seed)`, where
//! `P_hash` concatenates `HMAC(secret, A(i) || label || seed)` with
//! `A(0) = label || seed` and `A(i) = HMAC(secret, A(i - 1))`.
//!
//! Secrets and outputs are at most [`MAX_SECRET_LEN`] bytes, held inline:
//! enough for an ffdhe8192 premaster secret.
//!
//! # Example
//!
//! ```
//! use glomar::tls_prf::{P_SHA256, Secret};
//!
//! let premaster = Secret::new(&P_SHA256, &[42; 32])?;
//! let master = premaster.derive(b"extended master secret", &[7; 32], 48)?;
//! assert_eq!(master.as_ref().len(), 48);
//! # Ok::<(), glomar::error::Unspecified>(())
//! ```

use crate::error::Unspecified;
use crate::hmac;
use crate::platform::array::{ArrayBuf, copy};
use crate::platform::stack::{self, scrubbed};
use crate::platform::zeroize::{Zeroize, Zeroizing};
use core::fmt;

/// The longest secret [`Secret`] holds, and the longest output it derives,
/// in bytes: an ffdhe8192 premaster secret (RFC 7919).
pub const MAX_SECRET_LEN: usize = 1024;

/// A `P_hash` function.
pub struct Algorithm(&'static hmac::Algorithm);

impl fmt::Debug for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.0.digest_algorithm(), f)
    }
}

/// `P_SHA256`.
pub static P_SHA256: Algorithm = Algorithm(&hmac::HMAC_SHA256);
/// `P_SHA384`.
pub static P_SHA384: Algorithm = Algorithm(&hmac::HMAC_SHA384);
/// `P_SHA512`.
pub static P_SHA512: Algorithm = Algorithm(&hmac::HMAC_SHA512);
/// `P_hash` with Streebog-256, `PRF_TLS_GOSTR3411_2012_256` (RFC 7836
/// §4.2.1), the PRF of RFC 9189's TLS 1.2 suites. Not in `aws-lc-rs`.
pub static P_STREEBOG_256: Algorithm = Algorithm(&hmac::HMAC_STREEBOG_256);
/// `P_hash` with Streebog-512, `PRF_TLS_GOSTR3411_2012_512` (RFC 7836
/// §4.2.2). Not in `aws-lc-rs`.
pub static P_STREEBOG_512: Algorithm = Algorithm(&hmac::HMAC_STREEBOG_512);

/// A secret for the PRF, or its output. Wiped on drop (best effort).
pub struct Secret {
    algorithm: &'static Algorithm,
    bytes: Zeroizing<ArrayBuf<MAX_SECRET_LEN>>,
}

impl Secret {
    /// A secret for `algorithm`.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `secret` is empty or longer than
    /// [`MAX_SECRET_LEN`].
    pub fn new(algorithm: &'static Algorithm, secret: &[u8]) -> Result<Self, Unspecified> {
        scrubbed::<{ stack::SMALL_KEY }, _>(|| {
            let mut new = Self::empty(algorithm, secret.len())?;
            copy(new.bytes.as_mut(), secret);
            Ok(new)
        })
    }

    const fn empty(algorithm: &'static Algorithm, len: usize) -> Result<Self, Unspecified> {
        if len == 0 {
            return Err(Unspecified);
        }
        match ArrayBuf::zeroed(len) {
            Some(bytes) => Ok(Self {
                algorithm,
                bytes: Zeroizing(bytes),
            }),
            None => Err(Unspecified),
        }
    }

    /// `PRF(secret, label, seed)`, `len` bytes of it, as a secret for the
    /// same algorithm.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `len` is 0 or above [`MAX_SECRET_LEN`].
    pub fn derive(self, label: &[u8], seed: &[u8], len: usize) -> Result<Self, Unspecified> {
        self.prf([label, seed, &[]], len)
    }

    /// As [`Self::derive`] with the seed `seed1 || seed2`, such as the
    /// client and server randoms. The name is `aws-lc-rs`'s.
    ///
    /// # Errors
    ///
    /// As [`Self::derive`].
    pub fn derive_with_seed_concatination(
        self,
        label: &[u8],
        seed1: &[u8],
        seed2: &[u8],
        len: usize,
    ) -> Result<Self, Unspecified> {
        self.prf([label, seed1, seed2], len)
    }

    /// `P_hash(secret, label || seed)` (RFC 5246 §5).
    fn prf(&self, label_and_seed: [&[u8]; 3], len: usize) -> Result<Self, Unspecified> {
        scrubbed::<{ stack::KEY }, _>(|| {
            let mut out = Self::empty(self.algorithm, len)?;
            let key = hmac::Key::unscrubbed(*self.algorithm.0, self.as_ref());
            let sign = |parts: &[&[u8]]| {
                let mut ctx = hmac::Context::start(&key);
                for part in parts {
                    ctx.absorb(part);
                }
                ctx.finish()
            };
            let [label, seed1, seed2] = label_and_seed;
            let mut a = sign(&label_and_seed);
            let tag_len = self.algorithm.0.tag_len().max(1);
            for chunk in out.bytes.as_mut().chunks_mut(tag_len) {
                let mut block = sign(&[a.as_ref(), label, seed1, seed2]);
                copy(chunk, block.as_ref());
                block.zeroize();
                let next = sign(&[a.as_ref()]);
                a.zeroize();
                a = next;
            }
            a.zeroize();
            Ok(out)
        })
    }
}

impl AsRef<[u8]> for Secret {
    fn as_ref(&self) -> &[u8] {
        self.bytes.as_ref()
    }
}

impl<const L: usize> TryFrom<Secret> for [u8; L] {
    type Error = Unspecified;

    fn try_from(secret: Secret) -> Result<Self, Unspecified> {
        let bytes = secret.as_ref().try_into().map_err(|_| Unspecified)?;
        Ok(bytes)
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Secret")
            .field("algorithm", self.algorithm)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
