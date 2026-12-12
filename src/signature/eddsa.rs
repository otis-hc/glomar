//! Ed25519 and Ed448 key pairs (RFC 8032) and their verification.

use super::{KeyPair, PublicKey, Signature, VerificationAlgorithm, sealed};
use crate::der;
use crate::encoding::{
    AsBigEndian, AsDer, Curve448SeedBin, Curve25519SeedBin, Pkcs8V1Der, Pkcs8V2Der,
};
use crate::error::{KeyRejected, Unspecified};
use crate::platform::array::ArrayBuf;
use crate::platform::stack::{self, scrubbed};
use crate::platform::zeroize::{Zeroize, Zeroizing};
use crate::rand::{SecureRandom, SystemRandom};
use crate::{curve448, curve25519, pkcs8};
use core::fmt;
use core::marker::PhantomData;

/// Parameters for `EdDSA` verification.
#[derive(Debug, PartialEq, Eq)]
pub struct EdDSAParameters(Curve);

#[derive(Debug, PartialEq, Eq)]
enum Curve {
    Ed25519,
    Ed448,
}

/// The length of an Ed25519 public key, in bytes.
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;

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
        #[derive(Clone)]
        pub struct $name {
            seed: Zeroizing<[u8; $len]>,
            secret: $secret,
            // Signing reads this, never `public_key`: no length check can fail.
            public_bytes: [u8; $len],
            public_key: PublicKey,
        }

        impl $name {
            /// Generates a key pair with the system random number generator.
            /// As in `aws-lc-rs`.
            ///
            /// # Errors
            ///
            /// [`Unspecified`] if the random number generator fails.
            pub fn generate() -> Result<Self, Unspecified> {
                scrubbed::<{ stack::KEY }, _>(|| {
                    Self::generate_with(&SystemRandom::new())
                })
            }

            /// Generates a key pair and returns it as a PKCS#8 v2 document.
            ///
            /// # Errors
            ///
            /// [`Unspecified`] if `rng` fails.
            pub fn generate_pkcs8(rng: &dyn SecureRandom) -> Result<pkcs8::Document, Unspecified> {
                scrubbed::<{ stack::KEY }, _>(|| {
                    Self::generate_with(rng)?.to_pkcs8()
                })
            }

            /// Generates a key pair and returns it as a PKCS#8 v1 document,
            /// without the public key, as OpenSSL writes. As in `aws-lc-rs`.
            ///
            /// # Errors
            ///
            /// [`Unspecified`] if `rng` fails.
            pub fn generate_pkcs8v1(rng: &dyn SecureRandom) -> Result<pkcs8::Document, Unspecified> {
                scrubbed::<{ stack::KEY }, _>(|| {
                    Self::generate_with(rng)?.to_pkcs8v1()
                })
            }

            /// Serializes the key pair as a PKCS#8 v2 document. As in
            /// `aws-lc-rs`.
            ///
            /// # Errors
            ///
            /// Never fails in practice; the `Result` matches `aws-lc-rs`.
            pub fn to_pkcs8(&self) -> Result<pkcs8::Document, Unspecified> {
                scrubbed::<{ stack::KEY }, _>(|| {
                    $template.document(&*self.seed, Some(self.public_key.as_ref()))
                })
            }

            /// Serializes the key pair as a PKCS#8 v1 document, without the
            /// public key. As in `aws-lc-rs`.
            ///
            /// # Errors
            ///
            /// Never fails in practice; the `Result` matches `aws-lc-rs`.
            pub fn to_pkcs8v1(&self) -> Result<pkcs8::Document, Unspecified> {
                scrubbed::<{ stack::KEY }, _>(|| {
                    $template.document(&*self.seed, None)
                })
            }

            /// Parses a PKCS#8 v2 document, checking that its public key
            /// matches its private key.
            ///
            /// # Errors
            ///
            /// [`KeyRejected`] for v1 documents, malformed input, or a
            /// mismatched public key.
            pub fn from_pkcs8(pkcs8: &[u8]) -> Result<Self, KeyRejected> {
                scrubbed::<{ stack::KEY }, _>(|| {
                    Self::from_parsed(&$template.parse(pkcs8, false)?)
                })
            }

            /// Like [`Self::from_pkcs8`], but also accepts PKCS#8 v1
            /// documents, which carry no public key to check.
            ///
            /// # Errors
            ///
            /// [`KeyRejected`] for malformed input or a mismatched public key.
            pub fn from_pkcs8_maybe_unchecked(pkcs8: &[u8]) -> Result<Self, KeyRejected> {
                scrubbed::<{ stack::KEY }, _>(|| {
                    Self::from_parsed(&$template.parse(pkcs8, true)?)
                })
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
                scrubbed::<{ stack::KEY }, _>(|| {
                    let key_pair = Self::from_seed_unchecked(seed)?;
                    if public_key.len() != $len {
                        return Err(KeyRejected::invalid_encoding());
                    }
                    if key_pair.public_key.as_ref() != public_key {
                        return Err(KeyRejected::inconsistent_components());
                    }
                    Ok(key_pair)
                })
            }

            #[doc = concat!("Builds a key pair from a ", stringify!($len), "-byte seed alone.")]
            ///
            /// # Errors
            ///
            /// [`KeyRejected`] if `seed` has the wrong length.
            pub fn from_seed_unchecked(seed: &[u8]) -> Result<Self, KeyRejected> {
                scrubbed::<{ stack::KEY }, _>(|| {
                    let seed: &[u8; $len] = seed
                        .try_into()
                        .map_err(|_| KeyRejected::invalid_component())?;
                    Ok(Self::from_seed(seed))
                })
            }

            #[doc = concat!("Signs `msg`, hedging the nonce with ", stringify!($len), " fresh random")]
            /// bytes (draft-irtf-cfrg-det-sigs-with-noise-05 §3), which
            /// defeats fault attacks on deterministic signing. If the
            /// system random number generator fails, the RFC 8032
            /// deterministic nonce is used.
            #[must_use]
            pub fn sign(&self, msg: &[u8]) -> Signature {
                scrubbed::<{ stack::PRIVATE_OP }, _>(|| {
                    let dit = crate::platform::dit::enable();
                    let public_key = &self.public_bytes;
                    let mut z = [0; $len];
                    let bytes = if crate::rand::fill(&mut z).is_ok() {
                        self.secret.sign_hedged(public_key, msg, &z, &dit)
                    } else {
                        self.secret.sign(public_key, msg, &dit)
                    };
                    z.zeroize();
                    Signature(ArrayBuf::from_array(bytes))
                })
            }

            /// [`Self::sign`], in `aws-lc-rs`'s fallible form.
            ///
            /// # Errors
            ///
            /// Never fails; the `Result` matches `aws-lc-rs`.
            pub fn try_sign(&self, msg: &[u8]) -> Result<Signature, Unspecified> {
                Ok(self.sign(msg))
            }

            fn generate_with(rng: &dyn SecureRandom) -> Result<Self, Unspecified> {
                let mut seed = [0; $len];
                let key_pair = rng.fill(&mut seed).map(|()| Self::from_seed(&seed));
                seed.zeroize();
                key_pair
            }

            fn from_seed(seed: &[u8; $len]) -> Self {
                let dit = crate::platform::dit::enable();
                let secret = <$secret>::from_seed(seed, &dit);
                let public_bytes = secret.public_key(&dit);
                Self {
                    seed: Zeroizing(*seed),
                    secret,
                    public_bytes,
                    public_key: PublicKey::new($algorithm, ArrayBuf::from_array(public_bytes)),
                }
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

        impl crate::encoding::sealed::Sealed for $name {}

        impl AsDer<Pkcs8V1Der<'static>> for $name {
            fn as_der(&self) -> Result<Pkcs8V1Der<'static>, Unspecified> {
                scrubbed::<{ stack::KEY }, _>(|| {
                    Pkcs8V1Der::from_writer(|w| $template.write(w, &*self.seed, None))
                })
            }
        }

        impl AsDer<Pkcs8V2Der<'static>> for $name {
            fn as_der(&self) -> Result<Pkcs8V2Der<'static>, Unspecified> {
                scrubbed::<{ stack::KEY }, _>(|| {
                    Pkcs8V2Der::from_writer(|w| {
                        $template.write(w, &*self.seed, Some(self.public_key.as_ref()));
                    })
                    })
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

impl Ed25519KeyPair {
    /// The 32-byte seed, the RFC 8032 private key. As in `aws-lc-rs`;
    /// prefer [`Self::to_pkcs8`] to store the key pair.
    ///
    /// # Errors
    ///
    /// Never fails; the `Result` matches `aws-lc-rs`.
    pub const fn seed(&self) -> Result<Ed25519Seed<'static>, Unspecified> {
        Ok(Ed25519Seed {
            bytes: Zeroizing(self.seed.0),
            lifetime: PhantomData,
        })
    }
}

impl Ed448KeyPair {
    /// The 57-byte seed, the RFC 8032 private key, for
    /// [`Self::from_seed_unchecked`].
    ///
    /// # Errors
    ///
    /// Never, in this implementation.
    pub fn seed_bytes(&self) -> Result<Curve448SeedBin<'static>, Unspecified> {
        scrubbed::<{ stack::SMALL_KEY }, _>(|| {
            Curve448SeedBin::from_writer(|w| w.bytes(&*self.seed))
        })
    }
}

/// The seed of an [`Ed25519KeyPair`]; [`AsBigEndian`] exports it. Wiped
/// from memory on drop (best effort). As in `aws-lc-rs`.
#[derive(Clone)]
pub struct Ed25519Seed<'a> {
    bytes: Zeroizing<[u8; 32]>,
    lifetime: PhantomData<&'a [u8]>,
}

impl crate::encoding::sealed::Sealed for Ed25519Seed<'_> {}

impl AsBigEndian<Curve25519SeedBin<'static>> for Ed25519Seed<'_> {
    fn as_be_bytes(&self) -> Result<Curve25519SeedBin<'static>, Unspecified> {
        scrubbed::<{ stack::SMALL_KEY }, _>(|| {
            Curve25519SeedBin::from_writer(|w| w.bytes(&*self.bytes))
        })
    }
}

impl fmt::Debug for Ed25519Seed<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519Seed").finish_non_exhaustive()
    }
}
