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
    ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED,
    ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P256_SHA384_ASN1, ECDSA_P256K1_SHA256_ASN1,
    ECDSA_P256K1_SHA256_ASN1_SIGNING, ECDSA_P256K1_SHA256_FIXED, ECDSA_P256K1_SHA256_FIXED_SIGNING,
    ECDSA_P384_SHA256_ASN1, ECDSA_P384_SHA384_ASN1, ECDSA_P384_SHA384_ASN1_SIGNING,
    ECDSA_P384_SHA384_FIXED, ECDSA_P384_SHA384_FIXED_SIGNING, ECDSA_P521_SHA512_ASN1,
    ECDSA_P521_SHA512_ASN1_SIGNING, ECDSA_P521_SHA512_FIXED, ECDSA_P521_SHA512_FIXED_SIGNING,
    EcdsaKeyPair, EcdsaSigningAlgorithm, EcdsaVerificationAlgorithm,
};
pub use eddsa::{ED448, ED25519, Ed448KeyPair, Ed25519KeyPair, EdDSAParameters};

/// An RSA key pair, for signing.
pub type RsaKeyPair = crate::rsa::KeyPair;

use crate::error::Unspecified;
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
pub trait VerificationAlgorithm: fmt::Debug + Sync + sealed::Sealed {}

/// The longest signature: ASN.1 ECDSA on P-521.
const MAX_LEN: usize = 139;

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
#[derive(Clone, Copy)]
pub struct PublicKey {
    bytes: [u8; MAX_POINT_LEN],
    len: usize,
}

impl PublicKey {
    fn new(key: &[u8]) -> Self {
        let mut bytes = [0; MAX_POINT_LEN];
        bytes.iter_mut().zip(key).for_each(|(o, &b)| *o = b);
        Self {
            bytes,
            len: key.len().min(MAX_POINT_LEN),
        }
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

impl<B: AsRef<[u8]>> UnparsedPublicKey<B> {
    /// Wraps `bytes` as a public key for `algorithm`; it is validated during
    /// verification.
    pub const fn new(algorithm: &'static dyn VerificationAlgorithm, bytes: B) -> Self {
        Self { algorithm, bytes }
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
        if self.algorithm.verify(self.bytes.as_ref(), msg, signature) {
            Ok(())
        } else {
            Err(Unspecified)
        }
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

pub(crate) mod sealed {
    pub trait Sealed {
        /// Whether `signature` over `msg` verifies under `public_key`.
        /// Variable time: every input is public.
        fn verify(&self, public_key: &[u8], msg: &[u8], signature: &[u8]) -> bool;
    }
}

#[cfg(test)]
mod tests;
