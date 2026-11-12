//! RSA encryption, API-compatible with `aws_lc_rs::rsa`: RSAES-OAEP (RFC
//! 8017 §7.1) and RSAES-PKCS1-v1_5 (§7.2), with keys of 2048 to 8192 bits.
//!
//! PKCS#1 v1.5 decryption rejects invalid padding implicitly
//! (draft-irtf-cfrg-rsa-guidance-08 §7.2), returning a synthetic message
//! instead of a verdict, so it is no Bleichenbacher (1998) padding oracle.
//! Use OAEP for anything new.

use super::eme;
use super::keygen::KeySize;
use super::{KeyPair, PublicKey, PublicKeyComponents};
use crate::bignum::{MAX_LIMBS, Secret};
use crate::digest::{self, Algorithm};
use crate::encoding::{AsDer, Pkcs8V1Der, PublicKeyX509Der};
use crate::error::{KeyRejected, Unspecified};
use crate::field::{words_from_be, words_to_be};
use crate::platform::ct::Choice;
use crate::platform::stack::{self, scrubbed};
use crate::platform::zeroize::{Zeroize, Zeroizing};
use crate::rand::SystemRandom;
use core::fmt;

/// The longest modulus, in bytes.
const MAX_LEN: usize = MAX_LIMBS * 8;

/// An encryption algorithm's identifier.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncryptionAlgorithmId {
    /// OAEP with SHA-1, and MGF1 with SHA-1.
    OaepSha1Mgf1sha1,
    /// OAEP with SHA-256, and MGF1 with SHA-256.
    OaepSha256Mgf1sha256,
    /// OAEP with SHA-384, and MGF1 with SHA-384.
    OaepSha384Mgf1sha384,
    /// OAEP with SHA-512, and MGF1 with SHA-512.
    OaepSha512Mgf1sha512,
}

/// An RSA-OAEP algorithm: its hash, also MGF1's.
pub struct OaepAlgorithm {
    id: EncryptionAlgorithmId,
    digest: &'static Algorithm,
}

impl OaepAlgorithm {
    /// The algorithm's identifier.
    #[must_use]
    pub const fn id(&self) -> EncryptionAlgorithmId {
        self.id
    }
}

impl fmt::Debug for OaepAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.id, f)
    }
}

/// RSA-OAEP with SHA-1 and MGF1 with SHA-1.
pub static OAEP_SHA1_MGF1SHA1: OaepAlgorithm = OaepAlgorithm {
    id: EncryptionAlgorithmId::OaepSha1Mgf1sha1,
    digest: &digest::SHA1_FOR_LEGACY_USE_ONLY,
};
/// RSA-OAEP with SHA-256 and MGF1 with SHA-256.
pub static OAEP_SHA256_MGF1SHA256: OaepAlgorithm = OaepAlgorithm {
    id: EncryptionAlgorithmId::OaepSha256Mgf1sha256,
    digest: &digest::SHA256,
};
/// RSA-OAEP with SHA-384 and MGF1 with SHA-384.
pub static OAEP_SHA384_MGF1SHA384: OaepAlgorithm = OaepAlgorithm {
    id: EncryptionAlgorithmId::OaepSha384Mgf1sha384,
    digest: &digest::SHA384,
};
/// RSA-OAEP with SHA-512 and MGF1 with SHA-512.
pub static OAEP_SHA512_MGF1SHA512: OaepAlgorithm = OaepAlgorithm {
    id: EncryptionAlgorithmId::OaepSha512Mgf1sha512,
    digest: &digest::SHA512,
};

/// An RSA private key for decryption, of 2048 to 8192 bits. Its private key
/// is wiped from memory on drop (best effort).
#[derive(Clone)]
pub struct PrivateDecryptingKey(KeyPair);

impl PrivateDecryptingKey {
    /// Generates a key with `e = 65537`, as [`KeyPair::generate`] does.
    ///
    /// # Errors
    ///
    /// As [`KeyPair::generate`].
    pub fn generate(size: KeySize) -> Result<Self, Unspecified> {
        scrubbed::<{ stack::RSA_KEY }, _>(|| KeyPair::generate(size).map(Self))
    }

    /// Parses a PKCS#8 v1 document, as [`KeyPair::from_pkcs8`] does.
    ///
    /// # Errors
    ///
    /// As [`KeyPair::from_pkcs8`].
    pub fn from_pkcs8(pkcs8: &[u8]) -> Result<Self, KeyRejected> {
        scrubbed::<{ stack::RSA_KEY }, _>(|| KeyPair::from_pkcs8(pkcs8).map(Self))
    }

    /// The length of the modulus in bytes.
    #[must_use]
    pub const fn key_size_bytes(&self) -> usize {
        self.0.public().modulus_len()
    }

    /// The key pair as a decryption key, for formats that store one key for
    /// signing and decryption (OpenPGP's RSA, RFC 9580 §5.5.5.1). Not in
    /// `ring` or `aws-lc-rs`.
    #[must_use]
    pub const fn from_key_pair(key_pair: KeyPair) -> Self {
        Self(key_pair)
    }

    /// The length of the modulus in bits.
    #[must_use]
    pub const fn key_size_bits(&self) -> usize {
        self.0.public().bits
    }

    /// The public key.
    #[must_use]
    pub fn public_key(&self) -> PublicEncryptingKey {
        PublicEncryptingKey(self.0.public().clone())
    }

    /// RSADP of `ciphertext` into a wiped-on-drop block, then `decode` it;
    /// `decode` gives the verdict and where the message starts.
    fn decrypt<'p>(
        &self,
        ciphertext: &[u8],
        plaintext: &'p mut [u8],
        decode: impl FnOnce(&mut [u8]) -> (Choice, usize),
    ) -> Result<&'p mut [u8], Unspecified> {
        let dit = crate::platform::dit::enable();
        let k = self.key_size_bytes();
        if plaintext.len() < k {
            return Err(Unspecified);
        }
        let mut em = Zeroizing([0; MAX_LEN]);
        let em = em.0.get_mut(..k).ok_or(Unspecified)?;
        self.0
            .decrypt_raw(ciphertext, em, &dit)
            .ok_or(Unspecified)?;
        let (valid, start) = decode(em);
        if !valid.declassify() {
            return Err(Unspecified);
        }
        // The whole block, shifted: copying just the message would take
        // time in its length, which tells a valid PKCS#1 v1.5 message of a
        // known length from implicit rejection's (OpenSSL shifts too).
        let len = k.checked_sub(start).ok_or(Unspecified)?;
        eme::shift_out(em, start);
        plaintext
            .iter_mut()
            .zip(em.iter())
            .for_each(|(o, &m)| *o = m);
        plaintext.get_mut(..len).ok_or(Unspecified)
    }
}

impl crate::encoding::sealed::Sealed for PrivateDecryptingKey {}

impl AsDer<Pkcs8V1Der<'static>> for PrivateDecryptingKey {
    fn as_der(&self) -> Result<Pkcs8V1Der<'static>, Unspecified> {
        scrubbed::<{ stack::RSA_KEY }, _>(|| self.0.as_der())
    }
}

impl fmt::Debug for PrivateDecryptingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("PrivateDecryptingKey").finish()
    }
}

/// An RSA public key for encryption, of 2048 to 8192 bits.
#[derive(Clone)]
pub struct PublicEncryptingKey(PublicKey);

impl PublicEncryptingKey {
    /// Parses a DER X.509 `SubjectPublicKeyInfo` for `rsaEncryption`, with
    /// `e` odd and at least 3.
    ///
    /// # Errors
    ///
    /// [`KeyRejected`] for malformed input or an unsupported key.
    pub fn from_der(value: &[u8]) -> Result<Self, KeyRejected> {
        PublicKey::from_spki(value, 3).map(Self)
    }

    /// The length of the modulus in bytes.
    #[must_use]
    pub const fn key_size_bytes(&self) -> usize {
        self.0.modulus_len()
    }

    /// The length of the modulus in bits.
    #[must_use]
    pub const fn key_size_bits(&self) -> usize {
        self.0.bits
    }

    /// RSAEP of `em`, the encoded message, into `ciphertext`; `em` is wiped.
    fn encrypt<'c>(
        &self,
        em: &mut [u8],
        ciphertext: &'c mut [u8],
    ) -> Result<&'c mut [u8], Unspecified> {
        let out = ciphertext.get_mut(..em.len()).ok_or(Unspecified)?;
        let m = Secret(words_from_be::<MAX_LIMBS>(em));
        em.zeroize();
        // `m < n`, as `em` starts with a zero byte. `m` is secret; the power
        // is constant time in it.
        words_to_be(&self.0.n.pow_vartime(&m.0, self.0.e), out);
        Ok(out)
    }
}

impl<B: AsRef<[u8]>> TryFrom<PublicKeyComponents<B>> for PublicEncryptingKey {
    type Error = Unspecified;

    /// The key, validated as [`Self::from_der`] does.
    fn try_from(components: PublicKeyComponents<B>) -> Result<Self, Unspecified> {
        Ok(Self(components.public_key()?))
    }
}

impl crate::encoding::sealed::Sealed for PublicEncryptingKey {}

impl AsDer<PublicKeyX509Der<'static>> for PublicEncryptingKey {
    fn as_der(&self) -> Result<PublicKeyX509Der<'static>, Unspecified> {
        self.0.as_der()
    }
}

impl fmt::Debug for PublicEncryptingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("PublicEncryptingKey").field(&self.0).finish()
    }
}

/// An RSA-OAEP public key, for encryption.
#[derive(Clone, Debug)]
pub struct OaepPublicEncryptingKey {
    public_key: PublicEncryptingKey,
}

impl OaepPublicEncryptingKey {
    /// Wraps `public_key` for OAEP.
    ///
    /// # Errors
    ///
    /// Never; the `Result` matches `aws-lc-rs`.
    pub const fn new(public_key: PublicEncryptingKey) -> Result<Self, Unspecified> {
        Ok(Self { public_key })
    }

    /// Encrypts `plaintext`, at most [`Self::max_plaintext_size`] bytes, with
    /// an optional `label`, into the first [`Self::ciphertext_size`] bytes of
    /// `ciphertext`, which it returns. The seed comes from [`SystemRandom`].
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `plaintext` is too long, `ciphertext` too short,
    /// or the RNG fails.
    pub fn encrypt<'ciphertext>(
        &self,
        algorithm: &'static OaepAlgorithm,
        plaintext: &[u8],
        ciphertext: &'ciphertext mut [u8],
        label: Option<&[u8]>,
    ) -> Result<&'ciphertext mut [u8], Unspecified> {
        let _dit = crate::platform::dit::enable();
        let mut em = Zeroizing([0; MAX_LEN]);
        let em = em.0.get_mut(..self.ciphertext_size()).ok_or(Unspecified)?;
        let label = label.unwrap_or_default();
        eme::oaep_encode(algorithm.digest, label, plaintext, em, &SystemRandom::new())?;
        self.public_key.encrypt(em, ciphertext)
    }

    /// The length of the modulus in bytes.
    #[must_use]
    pub const fn key_size_bytes(&self) -> usize {
        self.public_key.key_size_bytes()
    }

    /// The length of the modulus in bits.
    #[must_use]
    pub const fn key_size_bits(&self) -> usize {
        self.public_key.key_size_bits()
    }

    /// The longest plaintext `algorithm` can encrypt with this key:
    /// `k - 2 * hLen - 2` bytes.
    #[must_use]
    pub const fn max_plaintext_size(&self, algorithm: &'static OaepAlgorithm) -> usize {
        self.key_size_bytes()
            .saturating_sub(algorithm.digest.output_len().saturating_mul(2))
            .saturating_sub(2)
    }

    /// The length of the ciphertexts, the modulus's.
    #[must_use]
    pub const fn ciphertext_size(&self) -> usize {
        self.key_size_bytes()
    }
}

/// An RSA-OAEP private key, for decryption.
#[derive(Clone, Debug)]
pub struct OaepPrivateDecryptingKey {
    private_key: PrivateDecryptingKey,
}

impl OaepPrivateDecryptingKey {
    /// Wraps `private_key` for OAEP.
    ///
    /// # Errors
    ///
    /// Never; the `Result` matches `aws-lc-rs`.
    pub const fn new(private_key: PrivateDecryptingKey) -> Result<Self, Unspecified> {
        Ok(Self { private_key })
    }

    /// Decrypts `ciphertext`, as long as the modulus, with an optional
    /// `label`, into `plaintext`, at least [`Self::min_output_size`] bytes,
    /// returning the plaintext's prefix that holds the message. Constant
    /// time until the verdict.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] for a ciphertext of the wrong length or outside
    /// `1 < c < n - 1` (SP 800-56B rev. 2 §7.1.2.1), invalid OAEP encoding
    /// or label, or a short `plaintext`; the same for every cause.
    pub fn decrypt<'plaintext>(
        &self,
        algorithm: &'static OaepAlgorithm,
        ciphertext: &[u8],
        plaintext: &'plaintext mut [u8],
        label: Option<&[u8]>,
    ) -> Result<&'plaintext mut [u8], Unspecified> {
        let label = label.unwrap_or_default();
        scrubbed::<{ stack::RSA_OP }, _>(|| {
            self.private_key.decrypt(ciphertext, plaintext, |em| {
                eme::oaep_decode(algorithm.digest, label, em)
            })
        })
    }

    /// The length of the modulus in bytes.
    #[must_use]
    pub const fn key_size_bytes(&self) -> usize {
        self.private_key.key_size_bytes()
    }

    /// The length of the modulus in bits.
    #[must_use]
    pub const fn key_size_bits(&self) -> usize {
        self.private_key.key_size_bits()
    }

    /// The shortest `plaintext` buffer [`Self::decrypt`] takes: the
    /// modulus's length.
    #[must_use]
    pub const fn min_output_size(&self) -> usize {
        self.key_size_bytes()
    }
}

/// An RSA PKCS#1 v1.5 public key, for encryption. For legacy protocols
/// only; see the module documentation.
#[derive(Clone, Debug)]
pub struct Pkcs1PublicEncryptingKey {
    public_key: PublicEncryptingKey,
}

impl Pkcs1PublicEncryptingKey {
    /// Wraps `public_key` for PKCS#1 v1.5.
    ///
    /// # Errors
    ///
    /// Never; the `Result` matches `aws-lc-rs`.
    pub const fn new(public_key: PublicEncryptingKey) -> Result<Self, Unspecified> {
        Ok(Self { public_key })
    }

    /// Encrypts `plaintext`, at most [`Self::max_plaintext_size`] bytes,
    /// into the first [`Self::ciphertext_size`] bytes of `ciphertext`, which
    /// it returns. The padding comes from [`SystemRandom`].
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `plaintext` is too long, `ciphertext` too short,
    /// or the RNG fails.
    pub fn encrypt<'ciphertext>(
        &self,
        plaintext: &[u8],
        ciphertext: &'ciphertext mut [u8],
    ) -> Result<&'ciphertext mut [u8], Unspecified> {
        let _dit = crate::platform::dit::enable();
        let mut em = Zeroizing([0; MAX_LEN]);
        let em = em.0.get_mut(..self.ciphertext_size()).ok_or(Unspecified)?;
        eme::pkcs1_encode(plaintext, em, &SystemRandom::new())?;
        self.public_key.encrypt(em, ciphertext)
    }

    /// The length of the modulus in bytes.
    #[must_use]
    pub const fn key_size_bytes(&self) -> usize {
        self.public_key.key_size_bytes()
    }

    /// The length of the modulus in bits.
    #[must_use]
    pub const fn key_size_bits(&self) -> usize {
        self.public_key.key_size_bits()
    }

    /// The longest plaintext: `k - 11` bytes.
    #[must_use]
    pub const fn max_plaintext_size(&self) -> usize {
        self.key_size_bytes().saturating_sub(11)
    }

    /// The length of the ciphertexts, the modulus's.
    #[must_use]
    pub const fn ciphertext_size(&self) -> usize {
        self.key_size_bytes()
    }
}

/// An RSA PKCS#1 v1.5 private key, for decryption. For legacy protocols
/// only; see the module documentation.
#[derive(Clone, Debug)]
pub struct Pkcs1PrivateDecryptingKey {
    private_key: PrivateDecryptingKey,
}

impl Pkcs1PrivateDecryptingKey {
    /// Wraps `private_key` for PKCS#1 v1.5.
    ///
    /// # Errors
    ///
    /// Never; the `Result` matches `aws-lc-rs`.
    pub const fn new(private_key: PrivateDecryptingKey) -> Result<Self, Unspecified> {
        Ok(Self { private_key })
    }

    /// Decrypts `ciphertext`, as long as the modulus, into `plaintext`, at
    /// least [`Self::min_output_size`] bytes, returning the plaintext's
    /// prefix that holds the message.
    ///
    /// Invalid padding is rejected implicitly, as OpenSSL 3.2 and later do
    /// by default (draft-irtf-cfrg-rsa-guidance-08 §7.2): instead of an
    /// error, the result is a pseudo-random message of pseudo-random length,
    /// derived from the private key and the ciphertext, so the same
    /// ciphertext always gives the same message. Which one was returned is
    /// not revealed, by the result or its timing, so there is no
    /// Bleichenbacher oracle; a protocol notices only later, when the
    /// message does not authenticate. For the same key and ciphertext, the
    /// message is byte for byte OpenSSL's. Unlike `aws-lc-rs`, which returns
    /// an error.
    ///
    /// # Errors
    ///
    /// [`Unspecified`], from public facts only: a ciphertext of the wrong
    /// length or outside `1 < c < n - 1` (SP 800-56B rev. 2 §7.1.2.1), or a
    /// short `plaintext`.
    pub fn decrypt<'plaintext>(
        &self,
        ciphertext: &[u8],
        plaintext: &'plaintext mut [u8],
    ) -> Result<&'plaintext mut [u8], Unspecified> {
        scrubbed::<{ stack::RSA_OP }, _>(|| {
            let mut kdk = self
                .private_key
                .0
                .rejection_key(ciphertext)
                .ok_or(Unspecified)?;
            let result = self.private_key.decrypt(ciphertext, plaintext, |em| {
                (Choice::from_bit(1), eme::pkcs1_decode_implicit(em, &kdk))
            });
            kdk.zeroize();
            result
        })
    }

    /// Decrypts `ciphertext`, as long as the modulus, into `session_key`
    /// without a padding oracle, as RFC 5246 §7.4.7.1 asks: the caller
    /// fills `session_key` with random bytes first, and it takes the message
    /// only if the padding is valid and the message is exactly
    /// `session_key.len()` bytes. Otherwise it keeps its random bytes, in
    /// the same time and with the same result, so a failure only shows
    /// later, when the key does not work.
    ///
    /// ```
    /// # use glomar::rand::{SecureRandom, SystemRandom};
    /// # use glomar::rsa::{KeySize, Pkcs1PrivateDecryptingKey, Pkcs1PublicEncryptingKey, PrivateDecryptingKey};
    /// # let private = PrivateDecryptingKey::generate(KeySize::Rsa2048)?;
    /// # let public = Pkcs1PublicEncryptingKey::new(private.public_key())?;
    /// # let mut ct = [0; 256];
    /// # let ct = public.encrypt(&[7; 32], &mut ct)?;
    /// let key = Pkcs1PrivateDecryptingKey::new(private)?;
    /// let mut session_key = [0; 32];
    /// SystemRandom::new().fill(&mut session_key)?;
    /// key.decrypt_session_key(ct, &mut session_key)?;
    /// # assert_eq!(session_key, [7; 32]);
    /// # Ok::<(), glomar::error::Unspecified>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`Unspecified`], from public facts only: a ciphertext of the wrong
    /// length or outside `1 < c < n - 1` (SP 800-56B rev. 2 §7.1.2.1), or a
    /// `session_key` longer than [`Pkcs1PublicEncryptingKey::max_plaintext_size`].
    pub fn decrypt_session_key(
        &self,
        ciphertext: &[u8],
        session_key: &mut [u8],
    ) -> Result<(), Unspecified> {
        scrubbed::<{ stack::RSA_OP }, _>(|| {
            let dit = crate::platform::dit::enable();
            let k = self.key_size_bytes();
            if session_key.len() > k.saturating_sub(11) {
                return Err(Unspecified);
            }
            let mut em = Zeroizing([0; MAX_LEN]);
            let em = em.0.get_mut(..k).ok_or(Unspecified)?;
            self.private_key
                .0
                .decrypt_raw(ciphertext, em, &dit)
                .ok_or(Unspecified)?;
            eme::pkcs1_decode_session_key(em, session_key);
            Ok(())
        })
    }

    /// The length of the modulus in bytes.
    #[must_use]
    pub const fn key_size_bytes(&self) -> usize {
        self.private_key.key_size_bytes()
    }

    /// The length of the modulus in bits.
    #[must_use]
    pub const fn key_size_bits(&self) -> usize {
        self.private_key.key_size_bits()
    }

    /// The shortest `plaintext` buffer [`Self::decrypt`] takes: the
    /// modulus's length.
    #[must_use]
    pub const fn min_output_size(&self) -> usize {
        self.key_size_bytes()
    }
}

#[cfg(test)]
mod tests;
