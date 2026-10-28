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
//! use tachyon_crypto::tls_prf::{P_SHA256, Secret};
//!
//! let premaster = Secret::new(&P_SHA256, &[42; 32])?;
//! let master = premaster.derive(b"extended master secret", &[7; 32], 48)?;
//! assert_eq!(master.as_ref().len(), 48);
//! # Ok::<(), tachyon_crypto::error::Unspecified>(())
//! ```

use crate::error::Unspecified;
use crate::hmac;
use crate::platform::zeroize::Zeroize;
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

/// A secret for the PRF, or its output. Wiped on drop (best effort).
pub struct Secret {
    algorithm: &'static Algorithm,
    bytes: [u8; MAX_SECRET_LEN],
    len: usize,
}

impl Secret {
    /// A secret for `algorithm`.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `secret` is empty or longer than
    /// [`MAX_SECRET_LEN`].
    pub fn new(algorithm: &'static Algorithm, secret: &[u8]) -> Result<Self, Unspecified> {
        let mut new = Self::empty(algorithm, secret.len())?;
        copy(&mut new.bytes, secret);
        Ok(new)
    }

    const fn empty(algorithm: &'static Algorithm, len: usize) -> Result<Self, Unspecified> {
        if len == 0 || len > MAX_SECRET_LEN {
            return Err(Unspecified);
        }
        Ok(Self {
            algorithm,
            bytes: [0; MAX_SECRET_LEN],
            len,
        })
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
        let _dit = crate::platform::dit::enable();
        let mut out = Self::empty(self.algorithm, len)?;
        let key = hmac::Key::new(*self.algorithm.0, self.as_ref());
        let sign = |parts: &[&[u8]]| {
            let mut ctx = hmac::Context::with_key(&key);
            for part in parts {
                ctx.update(part);
            }
            ctx.sign()
        };
        let [label, seed1, seed2] = label_and_seed;
        let mut a = sign(&label_and_seed);
        let tag_len = self.algorithm.0.tag_len().max(1);
        for chunk in out
            .bytes
            .get_mut(..len)
            .unwrap_or_default()
            .chunks_mut(tag_len)
        {
            let mut block = sign(&[a.as_ref(), label, seed1, seed2]);
            copy(chunk, block.as_ref());
            block.zeroize();
            let next = sign(&[a.as_ref()]);
            a.zeroize();
            a = next;
        }
        a.zeroize();
        Ok(out)
    }
}

impl AsRef<[u8]> for Secret {
    fn as_ref(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or_default()
    }
}

impl<const L: usize> TryFrom<Secret> for [u8; L] {
    type Error = Unspecified;

    fn try_from(secret: Secret) -> Result<Self, Unspecified> {
        let bytes = secret.as_ref().try_into().map_err(|_| Unspecified)?;
        Ok(bytes)
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Secret")
            .field("algorithm", self.algorithm)
            .finish_non_exhaustive()
    }
}

fn copy(out: &mut [u8], src: &[u8]) {
    out.iter_mut().zip(src).for_each(|(o, &b)| *o = b);
}

#[cfg(test)]
mod tests;
