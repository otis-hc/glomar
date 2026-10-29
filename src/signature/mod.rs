//! Signatures, API-compatible with `ring::signature` and `aws-lc-rs`.
//!
//! Ed25519 and Ed448 (RFC 8032), ECDSA (FIPS 186-5) on P-256, P-384, P-521
//! and secp256k1, with fixed-length (`r || s`) or ASN.1 DER signatures, and
//! RSA PKCS#1 v1.5 and PSS (RFC 8017; see [`crate::rsa`]).
//!
//! Every signing operation hedges its nonce with fresh randomness
//! (draft-irtf-cfrg-det-sigs-with-noise), against fault and side-channel
//! attacks on deterministic nonces. The signatures are standard ones that
//! any verifier accepts; signing a message twice gives two different ones.
//!
//! # Example
//!
//! ```
//! use tachyon_crypto::{rand, signature::{self, Ed25519KeyPair, EcdsaKeyPair, KeyPair}};
//!
//! let rng = rand::SystemRandom::new();
//! let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)?;
//! let key_pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())?;
//! let sig = key_pair.sign(b"hello");
//! let peer = signature::UnparsedPublicKey::new(&signature::ED25519, key_pair.public_key().as_ref());
//! peer.verify(b"hello", sig.as_ref())?;
//!
//! let alg = &signature::ECDSA_P256_SHA256_ASN1_SIGNING;
//! let pkcs8 = EcdsaKeyPair::generate_pkcs8(alg, &rng)?;
//! let key_pair = EcdsaKeyPair::from_pkcs8(alg, pkcs8.as_ref(), &rng)?;
//! let sig = key_pair.sign(&rng, b"hello")?;
//! let peer = signature::UnparsedPublicKey::new(
//!     &signature::ECDSA_P256_SHA256_ASN1,
//!     key_pair.public_key().as_ref(),
//! );
//! peer.verify(b"hello", sig.as_ref())?;
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```

mod ecdsa;
mod eddsa;
mod pqdsa;

pub use crate::rsa::{
    PublicKey as RsaSubjectPublicKey, PublicKeyComponents as RsaPublicKeyComponents,
    RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY, RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY,
    RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY, RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY,
    RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_2048_8192_SHA384, RSA_PKCS1_2048_8192_SHA512,
    RSA_PKCS1_3072_8192_SHA384, RSA_PKCS1_SHA256, RSA_PKCS1_SHA384, RSA_PKCS1_SHA512,
    RSA_PSS_2048_8192_SHA256, RSA_PSS_2048_8192_SHA384, RSA_PSS_2048_8192_SHA512, RSA_PSS_SHA256,
    RSA_PSS_SHA384, RSA_PSS_SHA512, RsaEncoding, RsaParameters, RsaSignatureEncoding,
};
pub use ecdsa::{
    ECDSA_P256_SHA1_ASN1, ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_ASN1_SIGNING,
    ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P256_SHA384_ASN1,
    ECDSA_P256_SHA512_ASN1, ECDSA_P256K1_SHA3_256_ASN1, ECDSA_P256K1_SHA3_256_ASN1_SIGNING,
    ECDSA_P256K1_SHA3_256_FIXED, ECDSA_P256K1_SHA3_256_FIXED_SIGNING, ECDSA_P256K1_SHA256_ASN1,
    ECDSA_P256K1_SHA256_ASN1_SIGNING, ECDSA_P256K1_SHA256_FIXED, ECDSA_P256K1_SHA256_FIXED_SIGNING,
    ECDSA_P384_SHA3_384_ASN1, ECDSA_P384_SHA3_384_ASN1_SIGNING, ECDSA_P384_SHA3_384_FIXED,
    ECDSA_P384_SHA3_384_FIXED_SIGNING, ECDSA_P384_SHA256_ASN1, ECDSA_P384_SHA384_ASN1,
    ECDSA_P384_SHA384_ASN1_SIGNING, ECDSA_P384_SHA384_FIXED, ECDSA_P384_SHA384_FIXED_SIGNING,
    ECDSA_P384_SHA512_ASN1, ECDSA_P521_SHA1_ASN1, ECDSA_P521_SHA1_FIXED, ECDSA_P521_SHA3_512_ASN1,
    ECDSA_P521_SHA3_512_ASN1_SIGNING, ECDSA_P521_SHA3_512_FIXED, ECDSA_P521_SHA3_512_FIXED_SIGNING,
    ECDSA_P521_SHA224_ASN1, ECDSA_P521_SHA224_ASN1_SIGNING, ECDSA_P521_SHA224_FIXED,
    ECDSA_P521_SHA224_FIXED_SIGNING, ECDSA_P521_SHA256_ASN1, ECDSA_P521_SHA256_ASN1_SIGNING,
    ECDSA_P521_SHA256_FIXED, ECDSA_P521_SHA256_FIXED_SIGNING, ECDSA_P521_SHA384_ASN1,
    ECDSA_P521_SHA384_ASN1_SIGNING, ECDSA_P521_SHA384_FIXED, ECDSA_P521_SHA384_FIXED_SIGNING,
    ECDSA_P521_SHA512_ASN1, ECDSA_P521_SHA512_ASN1_SIGNING, ECDSA_P521_SHA512_FIXED,
    ECDSA_P521_SHA512_FIXED_SIGNING, EcdsaKeyPair, EcdsaPrivateKey, EcdsaSigningAlgorithm,
    EcdsaVerificationAlgorithm,
};
pub use eddsa::{
    ED448, ED25519, ED25519_PUBLIC_KEY_LEN, Ed448KeyPair, Ed25519KeyPair, Ed25519Seed,
    EdDSAParameters,
};
pub use pqdsa::{
    ML_DSA_44, ML_DSA_44_SIGNING, ML_DSA_65, ML_DSA_65_SIGNING, ML_DSA_87, ML_DSA_87_SIGNING,
    PqdsaKeyPair, PqdsaPrivateKey, PqdsaPublicKey, PqdsaSigningAlgorithm,
    PqdsaVerificationAlgorithm, SLH_DSA_SHA2_128F, SLH_DSA_SHA2_128F_SIGNING, SLH_DSA_SHA2_128S,
    SLH_DSA_SHA2_128S_SIGNING, SLH_DSA_SHA2_192F, SLH_DSA_SHA2_192F_SIGNING, SLH_DSA_SHA2_192S,
    SLH_DSA_SHA2_192S_SIGNING, SLH_DSA_SHA2_256F, SLH_DSA_SHA2_256F_SIGNING, SLH_DSA_SHA2_256S,
    SLH_DSA_SHA2_256S_SIGNING, SLH_DSA_SHAKE_128F, SLH_DSA_SHAKE_128F_SIGNING, SLH_DSA_SHAKE_128S,
    SLH_DSA_SHAKE_128S_SIGNING, SLH_DSA_SHAKE_192F, SLH_DSA_SHAKE_192F_SIGNING, SLH_DSA_SHAKE_192S,
    SLH_DSA_SHAKE_192S_SIGNING, SLH_DSA_SHAKE_256F, SLH_DSA_SHAKE_256F_SIGNING, SLH_DSA_SHAKE_256S,
    SLH_DSA_SHAKE_256S_SIGNING,
};

/// An RSA key pair, for signing.
pub type RsaKeyPair = crate::rsa::KeyPair;

/// The public key of an [`EcdsaKeyPair`], as `aws-lc-rs` names it.
pub type EcdsaPublicKey = PublicKey;

/// The public key of an [`Ed25519KeyPair`], as `aws-lc-rs` names it.
pub type Ed25519PublicKey = PublicKey;

use crate::digest::Digest;
use crate::encoding::{
    AsBigEndian, AsDer, EcPublicKeyCompressedBin, EcPublicKeyUncompressedBin, MAX_SPKI_LEN,
    PublicKeyX509Der,
};
use crate::error::{KeyRejected, Unspecified};
use crate::platform::hex::Hex;
use crate::weierstrass::MAX_POINT_LEN;
use core::fmt;

/// A key pair whose public key can be shared.
pub trait KeyPair: fmt::Debug + Send + Sized + Sync {
    /// The type of the public key.
    type PublicKey: AsRef<[u8]> + Clone + fmt::Debug + Send + Sized + Sync;

    /// The public key.
    fn public_key(&self) -> &Self::PublicKey;
}

/// A signature verification algorithm. Sealed.
pub trait VerificationAlgorithm: core::any::Any + fmt::Debug + Sync + sealed::Sealed {
    /// Verifies `signature` over `msg` with `public_key`, in the encoding
    /// [`UnparsedPublicKey`] takes. As in `aws-lc-rs`.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the key or signature is malformed or the signature
    /// is invalid.
    fn verify_sig(
        &self,
        public_key: &[u8],
        msg: &[u8],
        signature: &[u8],
    ) -> Result<(), Unspecified> {
        ok_or_unspecified(self.verify(public_key, msg, signature))
    }

    /// As [`Self::verify_sig`], for the precomputed hash of the message.
    /// As in `aws-lc-rs`.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] also if `digest` is not of the algorithm's hash, and
    /// always for `EdDSA`, ML-DSA and SLH-DSA, which sign the message itself.
    fn verify_digest_sig(
        &self,
        public_key: &[u8],
        digest: &Digest,
        signature: &[u8],
    ) -> Result<(), Unspecified> {
        ok_or_unspecified(self.verify_digest(public_key, digest, signature))
    }
}

fn ok_or_unspecified(ok: bool) -> Result<(), Unspecified> {
    ok.then_some(()).ok_or(Unspecified)
}

/// The longest signature: ASN.1 ECDSA, a `SEQUENCE` of two `INTEGER`s of
/// up to a field element and a sign byte each.
const MAX_LEN: usize = crate::der::tlv_len(
    crate::der::tlv_len(crate::field::MAX_LEN.saturating_add(1)).saturating_mul(2),
);
const _: () = assert!(crate::pkcs8::MAX_EDDSA_LEN.saturating_mul(2) <= MAX_LEN);

/// A signature.
#[derive(Clone, Copy)]
pub struct Signature {
    bytes: [u8; MAX_LEN],
    len: usize,
}

impl Signature {
    fn new(write: impl FnOnce(&mut [u8; MAX_LEN]) -> usize) -> Self {
        let mut bytes = [0; MAX_LEN];
        let len = write(&mut bytes);
        Self { bytes, len }
    }

    /// As [`Self::new`], for an encoding that can fail.
    fn try_new(write: impl FnOnce(&mut [u8; MAX_LEN]) -> Option<usize>) -> Option<Self> {
        let mut bytes = [0; MAX_LEN];
        let len = write(&mut bytes)?;
        Some(Self { bytes, len })
    }
}

impl AsRef<[u8]> for Signature {
    fn as_ref(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or_default()
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Signature")
            .field(&Hex(self.as_ref()))
            .finish()
    }
}

/// A public key: an `EdDSA` encoding, or an uncompressed SEC 1 point.
/// [`AsDer`] gives its X.509 `SubjectPublicKeyInfo`, and [`AsBigEndian`]
/// an ECDSA key's SEC 1 point, compressed or not.
#[derive(Clone, Copy)]
pub struct PublicKey {
    algorithm: &'static dyn VerificationAlgorithm,
    bytes: [u8; MAX_POINT_LEN],
    len: usize,
}

impl PublicKey {
    fn new(algorithm: &'static dyn VerificationAlgorithm, key: &[u8]) -> Self {
        let mut bytes = [0; MAX_POINT_LEN];
        bytes.iter_mut().zip(key).for_each(|(o, &b)| *o = b);
        Self {
            algorithm,
            bytes,
            len: key.len().min(MAX_POINT_LEN),
        }
    }

    /// `x` and `y` of an ECDSA key, else `None`.
    fn ec_coordinates(&self) -> Option<(&[u8], &[u8])> {
        if self.algorithm.spki_algorithm()[0] != crate::pkcs8::EC_PUBLIC_KEY {
            return None;
        }
        let (_, xy) = self.as_ref().split_first()?;
        xy.split_at_checked(xy.len() >> 1)
    }
}

impl crate::encoding::sealed::Sealed for PublicKey {}

impl AsDer<PublicKeyX509Der<'static>> for PublicKey {
    fn as_der(&self) -> Result<PublicKeyX509Der<'static>, Unspecified> {
        PublicKeyX509Der::from_writer(|w| {
            w.spki(self.algorithm.spki_algorithm(), self.as_ref());
        })
    }
}

impl AsBigEndian<EcPublicKeyUncompressedBin<'static>> for PublicKey {
    /// # Errors
    ///
    /// [`Unspecified`] for an `EdDSA` key.
    fn as_be_bytes(&self) -> Result<EcPublicKeyUncompressedBin<'static>, Unspecified> {
        self.ec_coordinates().ok_or(Unspecified)?;
        EcPublicKeyUncompressedBin::from_writer(|w| {
            w.bytes(self.as_ref());
        })
    }
}

impl AsBigEndian<EcPublicKeyCompressedBin<'static>> for PublicKey {
    /// # Errors
    ///
    /// [`Unspecified`] for an `EdDSA` key.
    fn as_be_bytes(&self) -> Result<EcPublicKeyCompressedBin<'static>, Unspecified> {
        let (x, y) = self.ec_coordinates().ok_or(Unspecified)?;
        let parity = y.last().map_or(0, |b| b & 1);
        EcPublicKeyCompressedBin::from_writer(|w| {
            w.bytes(&[0x02 | parity]);
            w.bytes(x);
        })
    }
}

impl AsRef<[u8]> for PublicKey {
    fn as_ref(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or_default()
    }
}

impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.as_ref() == other.as_ref()
    }
}

impl Eq for PublicKey {}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("PublicKey")
            .field(&Hex(self.as_ref()))
            .finish()
    }
}

/// An unparsed, possibly malformed, public key.
#[derive(Clone, Copy)]
pub struct UnparsedPublicKey<B> {
    algorithm: &'static dyn VerificationAlgorithm,
    bytes: B,
}

impl<B> UnparsedPublicKey<B> {
    /// Wraps `bytes` as a public key for `algorithm`; it is validated during
    /// verification.
    pub const fn new(algorithm: &'static dyn VerificationAlgorithm, bytes: B) -> Self {
        Self { algorithm, bytes }
    }
}

impl<B: AsRef<[u8]>> UnparsedPublicKey<B> {
    /// Validates the key once, for [`ParsedPublicKey::verify_sig`]. As in
    /// `aws-lc-rs`.
    ///
    /// # Errors
    ///
    /// [`KeyRejected`] as [`ParsedPublicKey::new`].
    pub fn parse(&self) -> Result<ParsedPublicKey, KeyRejected> {
        ParsedPublicKey::new(self.algorithm, self.bytes.as_ref())
    }

    /// The algorithm this key is for.
    pub const fn algorithm(&self) -> &'static dyn VerificationAlgorithm {
        self.algorithm
    }

    /// Verifies `signature` over `msg`.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the key or signature is malformed or the signature
    /// is invalid.
    pub fn verify(&self, msg: &[u8], signature: &[u8]) -> Result<(), Unspecified> {
        self.algorithm
            .verify_sig(self.bytes.as_ref(), msg, signature)
    }

    /// Verifies `signature` over a precomputed `digest`. As in `aws-lc-rs`.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] as [`VerificationAlgorithm::verify_digest_sig`].
    pub fn verify_digest(&self, digest: &Digest, signature: &[u8]) -> Result<(), Unspecified> {
        self.algorithm
            .verify_digest_sig(self.bytes.as_ref(), digest, signature)
    }
}

impl<B: AsRef<[u8]>> AsRef<[u8]> for UnparsedPublicKey<B> {
    fn as_ref(&self) -> &[u8] {
        self.bytes.as_ref()
    }
}

impl<B: AsRef<[u8]>> fmt::Debug for UnparsedPublicKey<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnparsedPublicKey")
            .field("algorithm", &self.algorithm)
            .field("bytes", &Hex(self.bytes.as_ref()))
            .finish()
    }
}

/// A public key validated once, for any number of verifications. As in
/// `aws-lc-rs`; not in `ring`.
///
/// It takes the algorithm's raw encoding, as [`UnparsedPublicKey`] does, or
/// an X.509 `SubjectPublicKeyInfo` for the algorithm. `as_ref` gives the
/// bytes as passed, and [`AsDer`] the `SubjectPublicKeyInfo`.
///
/// # Example
///
/// ```
/// use tachyon_crypto::encoding::AsDer;
/// use tachyon_crypto::signature::{self, Ed25519KeyPair, KeyPair, ParsedPublicKey};
///
/// let pkcs8 = Ed25519KeyPair::generate_pkcs8(&tachyon_crypto::rand::SystemRandom::new())?;
/// let key_pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())?;
/// let spki = key_pair.public_key().as_der()?;
/// let peer = ParsedPublicKey::new(&signature::ED25519, spki.as_ref())?;
/// peer.verify_sig(b"hello", key_pair.sign(b"hello").as_ref())?;
/// # Ok::<(), Box<dyn core::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct ParsedPublicKey {
    algorithm: &'static dyn VerificationAlgorithm,
    bytes: [u8; MAX_SPKI_LEN],
    len: usize,
}

impl ParsedPublicKey {
    /// Validates `bytes` as a public key for `algorithm`.
    ///
    /// # Errors
    ///
    /// [`KeyRejected`] if `bytes` is malformed, for another algorithm, or
    /// (for RSA) of a size `algorithm` does not allow.
    pub fn new<B: AsRef<[u8]>>(
        algorithm: &'static dyn VerificationAlgorithm,
        bytes: B,
    ) -> Result<Self, KeyRejected> {
        let input = bytes.as_ref();
        algorithm.parse(input)?;
        let mut bytes = [0; MAX_SPKI_LEN];
        bytes
            .get_mut(..input.len())
            .ok_or_else(KeyRejected::too_large)?
            .iter_mut()
            .zip(input)
            .for_each(|(b, &i)| *b = i);
        Ok(Self {
            algorithm,
            bytes,
            len: input.len(),
        })
    }

    /// The algorithm this key is for.
    #[must_use]
    pub fn algorithm(&self) -> &'static dyn VerificationAlgorithm {
        self.algorithm
    }

    /// Verifies `signature` over `message`.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the signature is malformed or invalid.
    pub fn verify_sig(&self, message: &[u8], signature: &[u8]) -> Result<(), Unspecified> {
        self.algorithm
            .verify_sig(self.raw_key()?, message, signature)
    }

    /// Verifies `signature` over a precomputed `digest`.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] as [`VerificationAlgorithm::verify_digest_sig`].
    pub fn verify_digest_sig(&self, digest: &Digest, signature: &[u8]) -> Result<(), Unspecified> {
        self.algorithm
            .verify_digest_sig(self.raw_key()?, digest, signature)
    }

    /// The key in the algorithm's raw encoding; validated by `new`.
    fn raw_key(&self) -> Result<&[u8], Unspecified> {
        self.algorithm.parse(self.as_ref()).map_err(|_| Unspecified)
    }
}

impl crate::encoding::sealed::Sealed for ParsedPublicKey {}

impl AsDer<PublicKeyX509Der<'static>> for ParsedPublicKey {
    fn as_der(&self) -> Result<PublicKeyX509Der<'static>, Unspecified> {
        let key = self.raw_key()?;
        PublicKeyX509Der::from_writer(|w| {
            w.spki(self.algorithm.spki_algorithm(), key);
        })
    }
}

impl AsRef<[u8]> for ParsedPublicKey {
    fn as_ref(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or_default()
    }
}

impl fmt::Debug for ParsedPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ParsedPublicKey")
            .field(&self.algorithm)
            .field(&Hex(self.as_ref()))
            .finish()
    }
}

pub(crate) mod sealed {
    use crate::digest::Digest;
    use crate::error::KeyRejected;

    pub trait Sealed {
        /// The key in `public_key`, which is in the raw encoding `verify`
        /// takes or an X.509 `SubjectPublicKeyInfo` wrapping it, validated.
        fn parse<'a>(&self, public_key: &'a [u8]) -> Result<&'a [u8], KeyRejected>;

        /// The contents of the key's X.509 `AlgorithmIdentifier`, in two
        /// parts.
        fn spki_algorithm(&self) -> [&'static [u8]; 2];

        /// Whether `signature` over `msg` verifies under `public_key`, in
        /// the raw encoding. Variable time: every input is public.
        fn verify(&self, public_key: &[u8], msg: &[u8], signature: &[u8]) -> bool;

        /// As `verify`, for the hash of the message; false if `digest` is
        /// not of the algorithm's hash, or the algorithm signs no hash.
        fn verify_digest(&self, _public_key: &[u8], _digest: &Digest, _signature: &[u8]) -> bool {
            false
        }
    }
}

#[cfg(test)]
mod tests;
