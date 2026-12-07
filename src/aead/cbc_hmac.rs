//! AES-CBC with HMAC-SHA-2 as an AEAD (RFC 7518 §5.2): JOSE's
//! `A128CBC-HS256`, `A192CBC-HS384` and `A256CBC-HS512`, for JWE. Not in
//! `ring` or `aws-lc-rs`.
//!
//! Encrypt-then-MAC: CBC with PKCS#7 padding under the key's second half,
//! then HMAC under its first over `A || IV || E || AL`, cut to half its
//! length. The key draws every IV itself, as [`super::RandomizedNonceKey`]
//! draws nonces, and returns it for the opener. Opening checks the tag
//! before decrypting, so a forgery never reaches the padding check.
//!
//! Prefer an AEAD from [`super`] unless a format requires this one: its
//! ciphertexts are a padded block longer and it is slower. RFC 7518 sets no
//! usage limits, and nor does this module.
//!
//! # Example
//!
//! ```
//! use glomar::aead::{Aad, cbc_hmac};
//!
//! let key = cbc_hmac::Key::new(&cbc_hmac::AES_128_CBC_HMAC_SHA_256, &[0x42; 32])?;
//! let mut in_out = b"hello, world".to_vec();
//! let iv = key.seal_in_place_append_tag(Aad::from(b"header"), &mut in_out)?;
//! assert_eq!(in_out.len(), 16 + 16);
//! let opened = key.open_in_place(&iv, Aad::from(b"header"), &mut in_out)?;
//! assert_eq!(opened, b"hello, world");
//! # Ok::<(), glomar::error::Unspecified>(())
//! ```

use super::Aad;
use crate::aes::Aes;
use crate::block::{BLOCK_LEN, BlockCipher};
use crate::error::Unspecified;
use crate::hmac;
use crate::modes::pkcs7;
use crate::modes::sp800_38a::{cbc_decrypt, cbc_encrypt};
use crate::platform::ct;
use crate::platform::stack::{self, scrubbed};
use crate::platform::zeroize::Zeroize;
use core::fmt;

/// The IV's length in bytes.
pub const IV_LEN: usize = 16;

/// An AES and HMAC-SHA-2 pairing (RFC 7518 §5.2.3-5.2.5).
pub struct Algorithm {
    name: &'static str,
    enc_key_len: usize,
    mac: hmac::Algorithm,
}

impl Algorithm {
    /// The key length in bytes: the MAC key, then the AES key, of equal
    /// lengths.
    #[must_use]
    pub const fn key_len(&self) -> usize {
        self.enc_key_len.saturating_mul(2)
    }

    /// The tag length in bytes, half the HMAC's output and as long as the
    /// AES key.
    #[must_use]
    pub const fn tag_len(&self) -> usize {
        self.enc_key_len
    }
}

impl PartialEq for Algorithm {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
    }
}

impl Eq for Algorithm {}

impl fmt::Debug for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name)
    }
}

/// `AES_128_CBC_HMAC_SHA_256` (RFC 7518 §5.2.3), JOSE's `A128CBC-HS256`.
pub static AES_128_CBC_HMAC_SHA_256: Algorithm = Algorithm {
    name: "AES_128_CBC_HMAC_SHA_256",
    enc_key_len: 16,
    mac: hmac::HMAC_SHA256,
};

/// `AES_192_CBC_HMAC_SHA_384` (RFC 7518 §5.2.4), JOSE's `A192CBC-HS384`.
pub static AES_192_CBC_HMAC_SHA_384: Algorithm = Algorithm {
    name: "AES_192_CBC_HMAC_SHA_384",
    enc_key_len: 24,
    mac: hmac::HMAC_SHA384,
};

/// `AES_256_CBC_HMAC_SHA_512` (RFC 7518 §5.2.5), JOSE's `A256CBC-HS512`.
pub static AES_256_CBC_HMAC_SHA_512: Algorithm = Algorithm {
    name: "AES_256_CBC_HMAC_SHA_512",
    enc_key_len: 32,
    mac: hmac::HMAC_SHA512,
};

/// A key that seals under fresh random IVs and opens what they sealed.
/// Wiped on drop (best effort).
pub struct Key {
    algorithm: &'static Algorithm,
    mac: hmac::Key,
    cipher: Aes,
}

impl Key {
    /// A key for `algorithm` from `MAC_KEY || ENC_KEY` (§5.2.2.1).
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `key_bytes` is not `algorithm.key_len()` bytes.
    pub fn new(algorithm: &'static Algorithm, key_bytes: &[u8]) -> Result<Self, Unspecified> {
        if key_bytes.len() != algorithm.key_len() {
            return Err(Unspecified);
        }
        let (mac_key, enc_key) = key_bytes.split_at(algorithm.enc_key_len);
        scrubbed::<{ stack::KEY }, _>(|| {
            Ok(Self {
                algorithm,
                mac: hmac::Key::unscrubbed(algorithm.mac, mac_key),
                cipher: Aes::new(enc_key).ok_or(Unspecified)?,
            })
        })
    }

    /// The algorithm of this key.
    #[must_use]
    pub const fn algorithm(&self) -> &'static Algorithm {
        self.algorithm
    }

    /// Pads and encrypts `in_out` in place under a fresh random IV, appends
    /// the tag, and returns the IV (§5.2.2.1). `in_out` grows by 1 to 16
    /// bytes of padding and the tag.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the random number generator fails or `aad` is
    /// `2^61` bytes or longer; `in_out` is then left as it was.
    pub fn seal_in_place_append_tag<A, InOut>(
        &self,
        aad: Aad<A>,
        in_out: &mut InOut,
    ) -> Result<[u8; IV_LEN], Unspecified>
    where
        A: AsRef<[u8]>,
        InOut: AsMut<[u8]> + for<'in_out> Extend<&'in_out u8>,
    {
        let mut iv = [0; IV_LEN];
        crate::rand::fill_public(&mut iv)?;
        self.seal_with_iv(&iv, aad.into_inner().as_ref(), in_out)?;
        Ok(iv)
    }

    /// [`Self::seal_in_place_append_tag`] under `iv`, for known-answer
    /// tests and ct-audit.
    pub(crate) fn seal_with_iv<InOut>(
        &self,
        iv: &[u8; IV_LEN],
        aad: &[u8],
        in_out: &mut InOut,
    ) -> Result<(), Unspecified>
    where
        InOut: AsMut<[u8]> + for<'in_out> Extend<&'in_out u8>,
    {
        let al = aad_bits(aad)?;
        let padding = pkcs7::padding(in_out.as_mut().len(), BLOCK_LEN);
        in_out.extend(padding.as_ref());
        let mut tag = scrubbed::<{ stack::COMPOSED_OP }, _>(|| {
            let _dit = crate::platform::dit::enable();
            let data = in_out.as_mut();
            cbc_encrypt(&self.cipher, *iv, data).map(|()| self.tag(aad, iv, data, al))
        })?;
        in_out.extend(tag.get(..self.algorithm.tag_len()).unwrap_or_default());
        tag.zeroize();
        Ok(())
    }

    /// Authenticates, decrypts and unpads `in_out` (ciphertext then tag) in
    /// place (§5.2.2.2), returning the plaintext at its start.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `iv` is not [`IV_LEN`] bytes, the ciphertext is
    /// not whole blocks, authentication fails, or the padding is invalid;
    /// `in_out` but the tag is then zeroed, except for a length refused
    /// before any check.
    pub fn open_in_place<'in_out, A: AsRef<[u8]>>(
        &self,
        iv: &[u8],
        aad: Aad<A>,
        in_out: &'in_out mut [u8],
    ) -> Result<&'in_out mut [u8], Unspecified> {
        let iv = <[u8; IV_LEN]>::try_from(iv).map_err(|_| Unspecified)?;
        let aad = aad.into_inner();
        let al = aad_bits(aad.as_ref())?;
        let tag_len = self.algorithm.tag_len();
        let tag_start = in_out.len().checked_sub(tag_len).ok_or(Unspecified)?;
        let (ciphertext, tag) = in_out.split_at_mut(tag_start);
        if ciphertext.is_empty() || !ciphertext.as_chunks::<BLOCK_LEN>().1.is_empty() {
            return Err(Unspecified);
        }
        let len = scrubbed::<{ stack::COMPOSED_OP }, _>(|| {
            let _dit = crate::platform::dit::enable();
            let mut expected = self.tag(aad.as_ref(), &iv, ciphertext, al);
            let authentic = ct::bytes_equal(expected.get(..tag_len).unwrap_or_default(), tag);
            expected.zeroize();
            if !authentic.declassify() {
                ciphertext.fill(0);
                return Err(Unspecified);
            }
            cbc_decrypt(&self.cipher, iv, ciphertext)?;
            let (valid, mut len) = pkcs7::unpad(ciphertext, BLOCK_LEN);
            // Only a sealer holding the key can produce bad padding.
            if !valid.declassify() {
                ciphertext.fill(0);
                return Err(Unspecified);
            }
            // The caller gets the plaintext, and with it its length.
            ct::declassify(&mut len);
            Ok(len)
        })?;
        in_out.get_mut(..len).ok_or(Unspecified)
    }

    /// `HMAC(MAC_KEY, A || IV || E || AL)`, in full.
    fn tag(&self, aad: &[u8], iv: &[u8; IV_LEN], ciphertext: &[u8], al: u64) -> Tag {
        let mut context = hmac::Context::start(&self.mac);
        for part in [aad, iv, ciphertext, &al.to_be_bytes()] {
            context.absorb(part);
        }
        let mut tag = context.finish();
        let mut out = [0; MAX_TAG_LEN];
        out.iter_mut().zip(tag.as_ref()).for_each(|(o, &t)| *o = t);
        tag.zeroize();
        out
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Key")
            .field("algorithm", self.algorithm)
            .finish_non_exhaustive()
    }
}

/// HMAC-SHA-512's output, the longest.
const MAX_TAG_LEN: usize = 64;
type Tag = [u8; MAX_TAG_LEN];

/// `AL`: the associated data's length in bits, as 64 bits.
fn aad_bits(aad: &[u8]) -> Result<u64, Unspecified> {
    u64::try_from(aad.len())
        .ok()
        .and_then(|len| len.checked_mul(8))
        .ok_or(Unspecified)
}

#[cfg(test)]
mod tests;
