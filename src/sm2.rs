//! SM2 public-key encryption (GB/T 32918.4-2016).
//!
//! Ciphertexts are `C1 || C3 || C2`: the ephemeral point `[k]G`
//! (uncompressed), the SM3 check value, then the message masked with SM3's
//! KDF. Not in `ring` or `aws-lc-rs`.
//!
//! Keys are SM2 keys as [`signature::SM2_SM3_ASN1_SIGNING`] uses them, in
//! the same PKCS#8 and SEC 1 encodings. The older `C1 || C2 || C3` order
//! (GB/T 32918.4-2012 drafts) and GM/T 0009's ASN.1 form are not
//! produced or read.
//!
//! [`signature::SM2_SM3_ASN1_SIGNING`]: crate::signature::SM2_SM3_ASN1_SIGNING
//!
//! # Example
//!
//! ```
//! use glomar::rand::SystemRandom;
//! use glomar::sm2::{PrivateDecryptingKey, ciphertext_len};
//!
//! let private_key = PrivateDecryptingKey::generate()?;
//! let public_key = private_key.public_key();
//!
//! let mut ciphertext = vec![0; ciphertext_len(5)];
//! let ciphertext = public_key.encrypt(&SystemRandom::new(), b"hello", &mut ciphertext)?;
//!
//! let mut plaintext = vec![0; ciphertext.len()];
//! assert_eq!(private_key.decrypt(ciphertext, &mut plaintext)?, b"hello");
//! # Ok::<(), glomar::error::Unspecified>(())
//! ```

use crate::der;
use crate::error::{KeyRejected, Unspecified};
use crate::pkcs8;
use crate::platform::array::copy;
use crate::platform::stack::{self, scrubbed};
use crate::platform::zeroize::Zeroizing;
use crate::rand::{SecureRandom, SystemRandom};
use crate::weierstrass::sm2::{Sm2, dsa, pke};
use crate::weierstrass::{self, Affine, Curve};
use core::fmt;

/// The ciphertext length for a `plaintext_len`-byte message: 97 bytes more.
#[must_use]
pub const fn ciphertext_len(plaintext_len: usize) -> usize {
    plaintext_len.saturating_add(pke::OVERHEAD)
}

/// An SM2 public key, for encryption.
#[derive(Clone)]
pub struct PublicEncryptingKey {
    point: Affine<Sm2>,
    encoded: [u8; 65],
}

impl PublicEncryptingKey {
    /// A SEC 1 point (uncompressed, compressed or hybrid) on SM2's curve.
    ///
    /// # Errors
    ///
    /// [`KeyRejected`] if it is not a point on the curve.
    pub fn from_sec1(public_key: &[u8]) -> Result<Self, KeyRejected> {
        let point =
            Affine::<Sm2>::decode_sec1(public_key).ok_or_else(KeyRejected::invalid_encoding)?;
        Ok(Self::from_point(point))
    }

    /// An X.509 `SubjectPublicKeyInfo`: `id-ecPublicKey` with SM2's curve
    /// and an uncompressed point.
    ///
    /// # Errors
    ///
    /// [`KeyRejected`] for malformed input, another algorithm or curve, or
    /// a point off the curve.
    pub fn from_der(spki: &[u8]) -> Result<Self, KeyRejected> {
        let key = der::spki_key(spki, [&pkcs8::EC_PUBLIC_KEY, Sm2::OID])?;
        let point = Affine::<Sm2>::decode(key).ok_or_else(KeyRejected::invalid_encoding)?;
        Ok(Self::from_point(point))
    }

    fn from_point(point: Affine<Sm2>) -> Self {
        let mut encoded = [0; 65];
        let _ = point.encode(&mut encoded);
        Self { point, encoded }
    }

    /// Encrypts `plaintext` (GB/T 32918.4-2016 §6.1) into the first
    /// [`ciphertext_len`] bytes of `ciphertext`, with a fresh `k` from
    /// `rng`, and returns them.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `plaintext` is empty (its key stream would be
    /// empty, which §6.1 treats as all zero), `ciphertext` is too short, or
    /// `rng` fails.
    pub fn encrypt<'c>(
        &self,
        rng: &dyn SecureRandom,
        plaintext: &[u8],
        ciphertext: &'c mut [u8],
    ) -> Result<&'c mut [u8], Unspecified> {
        let len = scrubbed::<{ stack::PRIVATE_OP }, _>(|| {
            let dit = crate::platform::dit::enable();
            pke::encrypt(&self.point, rng, plaintext, ciphertext, &dit)
        })?;
        ciphertext.get_mut(..len).ok_or(Unspecified)
    }
}

impl AsRef<[u8]> for PublicEncryptingKey {
    /// The uncompressed SEC 1 encoding.
    fn as_ref(&self) -> &[u8] {
        &self.encoded
    }
}

impl fmt::Debug for PublicEncryptingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("PublicEncryptingKey")
            .field(&crate::platform::hex::Hex(&self.encoded))
            .finish()
    }
}

/// An SM2 private key, for decryption. Wiped from memory on drop (best
/// effort).
pub struct PrivateDecryptingKey {
    private_key: Zeroizing<[u8; 32]>,
    public_key: PublicEncryptingKey,
}

impl PrivateDecryptingKey {
    /// Generates a key with the system random number generator.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the random number generator fails.
    pub fn generate() -> Result<Self, Unspecified> {
        scrubbed::<{ stack::SMALL_KEY }, _>(|| {
            let dit = crate::platform::dit::enable();
            let mut d = Zeroizing([0; 32]);
            // `n - 1`, which SM2 does not allow, comes up with probability
            // `2^-256`; it fails like a broken generator.
            weierstrass::generate_scalar::<Sm2>(&SystemRandom::new(), &mut *d, &dit)?;
            Self::from_private_key(&*d).map_err(|_| Unspecified)
        })
    }

    /// Parses a PKCS#8 v1 document or a bare RFC 5915 `ECPrivateKey` for
    /// SM2's curve; a public key, if present, must match.
    ///
    /// # Errors
    ///
    /// [`KeyRejected`] for malformed input, another curve, a private key
    /// not in `[1, n - 2]`, or a mismatched public key.
    pub fn from_pkcs8(pkcs8: &[u8]) -> Result<Self, KeyRejected> {
        scrubbed::<{ stack::SMALL_KEY }, _>(|| {
            let parsed = pkcs8::parse_ec_der(pkcs8, Sm2::OID, 32)?;
            let key = Self::from_private_key(parsed.private_key())?;
            let public_key = parsed.public_key();
            if !public_key.is_empty() && public_key != key.public_key.as_ref() {
                return Err(KeyRejected::inconsistent_components());
            }
            Ok(key)
        })
    }

    /// The key with the 32-byte big-endian scalar `private_key`.
    ///
    /// # Errors
    ///
    /// [`KeyRejected`] for the wrong length, or a scalar not in
    /// `[1, n - 2]` (GB/T 32918.1-2016 §6.1).
    pub fn from_private_key(private_key: &[u8]) -> Result<Self, KeyRejected> {
        scrubbed::<{ stack::KEY }, _>(|| {
            let dit = crate::platform::dit::enable();
            let mut d = Zeroizing([0; 32]);
            if private_key.len() != d.len() {
                return Err(KeyRejected::invalid_encoding());
            }
            copy(&mut *d, private_key);
            if !dsa::usable(&*d, &dit) {
                return Err(KeyRejected::invalid_component());
            }
            let mut encoded = [0; 65];
            weierstrass::public_key::<Sm2>(&*d, &mut encoded, &dit)
                .map_err(|_| KeyRejected::invalid_component())?;
            let public_key = PublicEncryptingKey::from_sec1(&encoded)?;
            Ok(Self {
                private_key: d,
                public_key,
            })
        })
    }

    /// The key as a PKCS#8 v1 document with its public key.
    ///
    /// # Errors
    ///
    /// Never fails in practice.
    pub fn to_pkcs8v1(&self) -> Result<pkcs8::Document, Unspecified> {
        scrubbed::<{ stack::SMALL_KEY }, _>(|| {
            pkcs8::ec_document(Sm2::OID, &*self.private_key, self.public_key.as_ref())
        })
    }

    /// The matching public key.
    #[must_use]
    pub const fn public_key(&self) -> &PublicEncryptingKey {
        &self.public_key
    }

    /// Decrypts `ciphertext` (GB/T 32918.4-2016 §7.1) into the first
    /// `ciphertext.len() - 97` bytes of `plaintext`, and returns them.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the ciphertext is malformed or fails its check,
    /// or `plaintext` is too short. `plaintext` is zeroed on a failed
    /// check: nothing unauthenticated is released.
    pub fn decrypt<'p>(
        &self,
        ciphertext: &[u8],
        plaintext: &'p mut [u8],
    ) -> Result<&'p mut [u8], Unspecified> {
        let len = scrubbed::<{ stack::PRIVATE_OP }, _>(|| {
            let dit = crate::platform::dit::enable();
            pke::decrypt(&*self.private_key, ciphertext, plaintext, &dit)
        })?;
        plaintext.get_mut(..len).ok_or(Unspecified)
    }
}

impl fmt::Debug for PrivateDecryptingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateDecryptingKey")
            .field("public_key", &self.public_key)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
