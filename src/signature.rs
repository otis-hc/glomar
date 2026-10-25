//! Ed25519 signatures (RFC 8032), API-compatible with `ring::signature`.
//!
//! # Example
//!
//! ```
//! use tachyon_crypto::{rand, signature::{self, Ed25519KeyPair, KeyPair}};
//!
//! let rng = rand::SystemRandom::new();
//! let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)?;
//! let key_pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())?;
//!
//! let sig = key_pair.sign(b"hello");
//! let peer = signature::UnparsedPublicKey::new(&signature::ED25519, key_pair.public_key().as_ref());
//! peer.verify(b"hello", sig.as_ref())?;
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```

use crate::curve25519::ed25519;
use crate::error::{KeyRejected, Unspecified};
use crate::platform::hex::Hex;
use crate::platform::zeroize::Zeroize;
use crate::{pkcs8, rand::SecureRandom};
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

/// Parameters for `EdDSA` signing and verification.
#[derive(Debug)]
pub struct EdDSAParameters;

impl VerificationAlgorithm for EdDSAParameters {}
impl sealed::Sealed for EdDSAParameters {}

/// Ed25519 verification (RFC 8032), with `ring`'s cofactorless check.
pub static ED25519: EdDSAParameters = EdDSAParameters;

/// A signature.
#[derive(Clone, Copy)]
pub struct Signature {
    bytes: [u8; 64],
}

impl AsRef<[u8]> for Signature {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Signature").field(&Hex(&self.bytes)).finish()
    }
}

/// An Ed25519 public key.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PublicKey {
    bytes: [u8; 32],
}

impl AsRef<[u8]> for PublicKey {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("PublicKey").field(&Hex(&self.bytes)).finish()
    }
}

/// An Ed25519 key pair. Its secret half is wiped from memory on drop (best
/// effort).
pub struct Ed25519KeyPair {
    secret: ed25519::ExpandedSecret,
    public_key: PublicKey,
}

impl Ed25519KeyPair {
    /// Generates a key pair and returns it as a PKCS#8 v2 document.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `rng` fails.
    pub fn generate_pkcs8(rng: &dyn SecureRandom) -> Result<pkcs8::Document, Unspecified> {
        let mut seed = [0; 32];
        rng.fill(&mut seed)?;
        let key_pair = Self::from_seed(&seed);
        let doc = pkcs8::Document::v2(&seed, &key_pair.public_key.bytes);
        seed.zeroize();
        Ok(doc)
    }

    /// Parses a PKCS#8 v2 document, checking that its public key matches its
    /// private key.
    ///
    /// # Errors
    ///
    /// [`KeyRejected`] for v1 documents, malformed input, or a mismatched
    /// public key.
    pub fn from_pkcs8(pkcs8: &[u8]) -> Result<Self, KeyRejected> {
        Self::from_parsed(&pkcs8::parse(pkcs8, false)?)
    }

    /// Like [`Self::from_pkcs8`], but also accepts PKCS#8 v1 documents, which
    /// carry no public key to check.
    ///
    /// # Errors
    ///
    /// [`KeyRejected`] for malformed input or a mismatched public key.
    pub fn from_pkcs8_maybe_unchecked(pkcs8: &[u8]) -> Result<Self, KeyRejected> {
        Self::from_parsed(&pkcs8::parse(pkcs8, true)?)
    }

    /// Builds a key pair from a 32-byte seed and checks it against
    /// `public_key`.
    ///
    /// # Errors
    ///
    /// [`KeyRejected`] if either length is wrong or the keys do not match.
    pub fn from_seed_and_public_key(seed: &[u8], public_key: &[u8]) -> Result<Self, KeyRejected> {
        let key_pair = Self::from_seed_unchecked(seed)?;
        if public_key.len() != 32 {
            return Err(KeyRejected::invalid_encoding());
        }
        if key_pair.public_key.as_ref() != public_key {
            return Err(KeyRejected::inconsistent_components());
        }
        Ok(key_pair)
    }

    /// Builds a key pair from a 32-byte seed alone.
    ///
    /// # Errors
    ///
    /// [`KeyRejected`] if `seed` is not 32 bytes.
    pub fn from_seed_unchecked(seed: &[u8]) -> Result<Self, KeyRejected> {
        let seed: &[u8; 32] = seed
            .try_into()
            .map_err(|_| KeyRejected::invalid_component())?;
        Ok(Self::from_seed(seed))
    }

    /// Signs `msg`.
    ///
    /// The nonce is hedged with 32 fresh random bytes
    /// (draft-irtf-cfrg-det-sigs-with-noise), which defeats fault attacks on
    /// deterministic signing. The signature is a standard RFC 8032 one that
    /// `ring`, `aws-lc` and every other Ed25519 verifier accept; only signing
    /// the same message twice gives different signatures. If the system
    /// random number generator fails, the RFC 8032 deterministic nonce is
    /// used.
    #[must_use]
    pub fn sign(&self, msg: &[u8]) -> Signature {
        let _dit = crate::platform::dit::enable();
        let public_key = &self.public_key.bytes;
        let mut z = [0; 32];
        let bytes = if crate::rand::fill(&mut z).is_ok() {
            self.secret.sign_hedged(public_key, msg, &z)
        } else {
            self.secret.sign(public_key, msg)
        };
        z.zeroize();
        Signature { bytes }
    }

    fn from_seed(seed: &[u8; 32]) -> Self {
        let _dit = crate::platform::dit::enable();
        let secret = ed25519::ExpandedSecret::from_seed(seed);
        let bytes = secret.public_key();
        Self {
            secret,
            public_key: PublicKey { bytes },
        }
    }

    fn from_parsed(parsed: &pkcs8::Parsed) -> Result<Self, KeyRejected> {
        parsed.public_key.as_ref().map_or_else(
            || Ok(Self::from_seed(&parsed.seed)),
            |public_key| Self::from_seed_and_public_key(&parsed.seed, public_key),
        )
    }
}

impl KeyPair for Ed25519KeyPair {
    type PublicKey = PublicKey;

    fn public_key(&self) -> &PublicKey {
        &self.public_key
    }
}

impl fmt::Debug for Ed25519KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519KeyPair")
            .field("public_key", &self.public_key)
            .finish_non_exhaustive()
    }
}

/// An unparsed, possibly malformed, public key.
#[derive(Clone, Copy)]
pub struct UnparsedPublicKey<B> {
    algorithm: &'static EdDSAParameters,
    bytes: B,
}

impl<B: AsRef<[u8]>> UnparsedPublicKey<B> {
    /// Wraps `bytes` as a public key for `algorithm`; it is validated during
    /// verification.
    pub const fn new(algorithm: &'static EdDSAParameters, bytes: B) -> Self {
        Self { algorithm, bytes }
    }

    /// The algorithm this key is for.
    pub const fn algorithm(&self) -> &'static EdDSAParameters {
        self.algorithm
    }

    /// Verifies `signature` over `msg`.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the key or signature is malformed or the signature
    /// is invalid.
    pub fn verify(&self, msg: &[u8], signature: &[u8]) -> Result<(), Unspecified> {
        let public_key: &[u8; 32] = self.bytes.as_ref().try_into().map_err(|_| Unspecified)?;
        let signature: &[u8; 64] = signature.try_into().map_err(|_| Unspecified)?;
        if ed25519::verify(public_key, msg, signature) {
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
        f.debug_tuple("UnparsedPublicKey")
            .field(&Hex(self.bytes.as_ref()))
            .finish()
    }
}

mod sealed {
    pub trait Sealed {}
}
