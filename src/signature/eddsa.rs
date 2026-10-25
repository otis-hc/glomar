//! Ed25519 and Ed448 key pairs (RFC 8032) and their verification.

use super::{KeyPair, PublicKey, Signature, VerificationAlgorithm, sealed};
use crate::der;
use crate::error::{KeyRejected, Unspecified};
use crate::platform::zeroize::Zeroize;
use crate::rand::SecureRandom;
use crate::{curve448, curve25519, pkcs8};
use core::fmt;

/// Parameters for `EdDSA` verification.
#[derive(Debug)]
pub struct EdDSAParameters(Curve);

#[derive(Debug)]
enum Curve {
    Ed25519,
    Ed448,
}

/// Ed25519 verification (RFC 8032), with `ring`'s cofactorless check.
pub static ED25519: EdDSAParameters = EdDSAParameters(Curve::Ed25519);

/// Ed448 verification (RFC 8032, empty context), with the same cofactorless
/// check as [`ED25519`]. Not in `ring` or `aws-lc-rs`.
pub static ED448: EdDSAParameters = EdDSAParameters(Curve::Ed448);

impl VerificationAlgorithm for EdDSAParameters {}

impl EdDSAParameters {
    const fn key_len(&self) -> usize {
        match self.0 {
            Curve::Ed25519 => 32,
            Curve::Ed448 => 57,
        }
    }
}

impl sealed::Sealed for EdDSAParameters {
    /// The raw key, or an RFC 8410 SPKI. Only the length is checked, as in
    /// `aws-lc-rs`; the point is decoded when verifying.
    fn parse<'a>(&self, public_key: &'a [u8]) -> Result<&'a [u8], KeyRejected> {
        let key = if public_key.len() == self.key_len() {
            public_key
        } else {
            der::spki_key(public_key, self.spki_algorithm())?
        };
        if key.len() == self.key_len() {
            Ok(key)
        } else {
            Err(KeyRejected::invalid_encoding())
        }
    }

    /// RFC 8410 §3: the curve's OID, without parameters.
    fn spki_algorithm(&self) -> [&'static [u8]; 2] {
        match self.0 {
            Curve::Ed25519 => [&[0x06, 0x03, 0x2b, 0x65, 0x70], &[]],
            Curve::Ed448 => [&[0x06, 0x03, 0x2b, 0x65, 0x71], &[]],
        }
    }

    fn verify(&self, public_key: &[u8], msg: &[u8], signature: &[u8]) -> bool {
        match self.0 {
            Curve::Ed25519 => match (public_key.try_into(), signature.try_into()) {
                (Ok(key), Ok(sig)) => curve25519::ed25519::verify(key, msg, sig),
                _ => false,
            },
            Curve::Ed448 => match (public_key.try_into(), signature.try_into()) {
                (Ok(key), Ok(sig)) => curve448::ed448::verify(key, msg, sig),
                _ => false,
            },
        }
    }
}

/// An `EdDSA` key pair type: `$len`-byte seeds and public keys.
macro_rules! key_pair {
    (
        $(#[$doc:meta])*
        $name:ident, $secret:ty, $template:expr, $algorithm:expr, $len:literal
    ) => {
        $(#[$doc])*
        pub struct $name {
            secret: $secret,
            public_key: PublicKey,
        }

        impl $name {
            /// Generates a key pair and returns it as a PKCS#8 v2 document.
            ///
            /// # Errors
            ///
            /// [`Unspecified`] if `rng` fails.
            pub fn generate_pkcs8(rng: &dyn SecureRandom) -> Result<pkcs8::Document, Unspecified> {
                let mut seed = [0; $len];
                rng.fill(&mut seed)?;
                let key_pair = Self::from_seed(&seed);
                let doc = $template.document(&seed, key_pair.public_key.as_ref());
                seed.zeroize();
                Ok(doc)
            }

            /// Parses a PKCS#8 v2 document, checking that its public key
            /// matches its private key.
            ///
            /// # Errors
            ///
            /// [`KeyRejected`] for v1 documents, malformed input, or a
            /// mismatched public key.
            pub fn from_pkcs8(pkcs8: &[u8]) -> Result<Self, KeyRejected> {
                Self::from_parsed(&$template.parse(pkcs8, false)?)
            }

            /// Like [`Self::from_pkcs8`], but also accepts PKCS#8 v1
            /// documents, which carry no public key to check.
            ///
            /// # Errors
            ///
            /// [`KeyRejected`] for malformed input or a mismatched public key.
            pub fn from_pkcs8_maybe_unchecked(pkcs8: &[u8]) -> Result<Self, KeyRejected> {
                Self::from_parsed(&$template.parse(pkcs8, true)?)
            }

            #[doc = concat!("Builds a key pair from a ", stringify!($len), "-byte seed and checks it")]
            /// against `public_key`.
            ///
            /// # Errors
            ///
            /// [`KeyRejected`] if either length is wrong or the keys do not
            /// match.
            pub fn from_seed_and_public_key(
                seed: &[u8],
                public_key: &[u8],
            ) -> Result<Self, KeyRejected> {
                let key_pair = Self::from_seed_unchecked(seed)?;
                if public_key.len() != $len {
                    return Err(KeyRejected::invalid_encoding());
                }
                if key_pair.public_key.as_ref() != public_key {
                    return Err(KeyRejected::inconsistent_components());
                }
                Ok(key_pair)
            }

            #[doc = concat!("Builds a key pair from a ", stringify!($len), "-byte seed alone.")]
            ///
            /// # Errors
            ///
            /// [`KeyRejected`] if `seed` has the wrong length.
            pub fn from_seed_unchecked(seed: &[u8]) -> Result<Self, KeyRejected> {
                let seed: &[u8; $len] = seed
                    .try_into()
                    .map_err(|_| KeyRejected::invalid_component())?;
                Ok(Self::from_seed(seed))
            }

            #[doc = concat!("Signs `msg`, hedging the nonce with ", stringify!($len), " fresh random")]
            /// bytes (draft-irtf-cfrg-det-sigs-with-noise-05 §3), which
            /// defeats fault attacks on deterministic signing. If the
            /// system random number generator fails, the RFC 8032
            /// deterministic nonce is used.
            #[must_use]
            pub fn sign(&self, msg: &[u8]) -> Signature {
                let _dit = crate::platform::dit::enable();
                let public_key: &[u8; $len] = self
                    .public_key
                    .as_ref()
                    .try_into()
                    .unwrap_or(&[0; $len]);
                let mut z = [0; $len];
                let bytes = if crate::rand::fill(&mut z).is_ok() {
                    self.secret.sign_hedged(public_key, msg, &z)
                } else {
                    self.secret.sign(public_key, msg)
                };
                z.zeroize();
                Signature::new(|out| {
                    out.iter_mut().zip(bytes).for_each(|(o, b)| *o = b);
                    bytes.len()
                })
            }

            fn from_seed(seed: &[u8; $len]) -> Self {
                let _dit = crate::platform::dit::enable();
                let secret = <$secret>::from_seed(seed);
                let public_key = PublicKey::new($algorithm, &secret.public_key());
                Self { secret, public_key }
            }

            fn from_parsed(parsed: &pkcs8::EdParsed) -> Result<Self, KeyRejected> {
                parsed.public_key().map_or_else(
                    || Self::from_seed_unchecked(parsed.seed()),
                    |public_key| Self::from_seed_and_public_key(parsed.seed(), public_key),
                )
            }
        }

        impl KeyPair for $name {
            type PublicKey = PublicKey;

            fn public_key(&self) -> &PublicKey {
                &self.public_key
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($name))
                    .field("public_key", &self.public_key)
                    .finish_non_exhaustive()
            }
        }
    };
}

key_pair!(
    /// An Ed25519 key pair. Its secret half is wiped from memory on drop
    /// (best effort).
    Ed25519KeyPair,
    curve25519::ed25519::ExpandedSecret,
    pkcs8::ED25519,
    &ED25519,
    32
);

key_pair!(
    /// An Ed448 key pair (pure Ed448, empty context). Its secret half is
    /// wiped from memory on drop (best effort). Not in `ring` or
    /// `aws-lc-rs`.
    Ed448KeyPair,
    curve448::ed448::ExpandedSecret,
    pkcs8::ED448,
    &ED448,
    57
);
