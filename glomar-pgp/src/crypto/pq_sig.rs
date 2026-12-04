//! The ML-DSA composites (RFC 9980 §5, draft-ietf-openpgp-nist-bp-comp-05
//! §6) and SLH-DSA (RFC 9980 §6): both halves sign the digest, and both
//! must verify.

use glomar::signature::{
    self, KeyPair as _, PqdsaKeyPair, PqdsaSigningAlgorithm, UnparsedPublicKey,
};
use glomar::zeroize::Zeroizing;

use crate::crypto::ec::{Edwards, Prime, ensure_digest_len};
use crate::crypto::hash::HashAlgorithm;
use crate::errors::{Error, Result};

/// The traditional half of an ML-DSA composite.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Classic {
    Edwards(Edwards),
    Prime(Prime),
}

impl Classic {
    pub(crate) const fn signature_len(self) -> usize {
        match self {
            Self::Edwards(Edwards::Ed25519) => 64,
            Self::Edwards(Edwards::Ed448) => 114,
            Self::Prime(p) => p.field_len().saturating_mul(2),
        }
    }

    pub(crate) fn generate<R: rand_core::RngCore + ?Sized>(
        self,
        rng: &mut R,
        len: usize,
    ) -> Result<Zeroizing<Vec<u8>>> {
        match self {
            Self::Edwards(_) => {
                let mut seed = Zeroizing::new(vec![0; len]);
                rng.fill_bytes(&mut seed);
                Ok(seed)
            }
            Self::Prime(p) => p.generate(rng),
        }
    }

    pub(crate) fn public(self, secret: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::Edwards(e) => e.public(secret),
            Self::Prime(p) => p.public_point(secret),
        }
    }

    fn sign(self, secret: &[u8], hash: HashAlgorithm, digest: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::Edwards(e) => e.sign(secret, digest),
            Self::Prime(p) => p.sign(secret, hash, digest),
        }
    }

    fn verify(self, public: &[u8], hash: HashAlgorithm, digest: &[u8], sig: &[u8]) -> Result<()> {
        match self {
            Self::Edwards(e) => e.verify(public, digest, sig),
            Self::Prime(p) => p.verify(public, hash, digest, sig),
        }
    }
}

/// An ML-DSA composite: the traditional half and the ML-DSA parameter set.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Composite {
    pub(crate) classic: Classic,
    pub(crate) ml_dsa: &'static PqdsaSigningAlgorithm,
}

const fn sig_err(source: glomar::error::Unspecified) -> Error {
    Error::SigningError { source }
}

impl Composite {
    pub(crate) fn ml_dsa_public(&self, seed: &[u8; 32]) -> Result<Vec<u8>> {
        let pair =
            PqdsaKeyPair::from_seed(self.ml_dsa, seed).map_err(|_| format_err!("ML-DSA seed"))?;
        Ok(pair.public_key().as_ref().to_vec())
    }

    /// The classic signature, then the ML-DSA one.
    pub(crate) fn sign(
        &self,
        classic: &[u8],
        seed: &[u8; 32],
        hash: HashAlgorithm,
        digest: &[u8],
    ) -> Result<Vec<u8>> {
        ensure_digest_len(hash, 32)?;
        let mut sig = self.classic.sign(classic, hash, digest)?;
        let pair =
            PqdsaKeyPair::from_seed(self.ml_dsa, seed).map_err(|_| format_err!("ML-DSA seed"))?;
        let start = sig.len();
        sig.resize(start.saturating_add(self.ml_dsa.signature_len()), 0);
        let written = pair
            .sign(digest, sig.get_mut(start..).unwrap_or_default())
            .map_err(sig_err)?;
        sig.truncate(start.saturating_add(written));
        Ok(sig)
    }

    /// Verifies both halves.
    pub(crate) fn verify(
        &self,
        classic: &[u8],
        ml_dsa: &[u8],
        verify: &'static dyn signature::VerificationAlgorithm,
        hash: HashAlgorithm,
        digest: &[u8],
        sig: &[u8],
    ) -> Result<()> {
        ensure_digest_len(hash, 32)?;
        let (classic_sig, ml_dsa_sig) = sig
            .split_at_checked(self.classic.signature_len())
            .ok_or_else(|| format_err!("composite signature too short"))?;
        self.classic.verify(classic, hash, digest, classic_sig)?;
        UnparsedPublicKey::new(verify, ml_dsa)
            .verify(digest, ml_dsa_sig)
            .map_err(|source| Error::SignatureError { source })
    }
}

/// Defines an ML-DSA composite module.
macro_rules! composite_sig {
    (
        composite: $composite:expr,
        verify: $verify:expr,
        classic_len: $classic_len:literal,
        public: $public:ident { $classic_field:ident, $ml_dsa_field:ident },
    ) => {
        use std::io::Write;

        use glomar::zeroize::Zeroizing;

        use crate::secret::Secret;

        use crate::crypto::Signer;
        use crate::crypto::hash::HashAlgorithm;
        use crate::crypto::pq_sig::Composite;
        use crate::errors::Result;
        use crate::ser::Serialize;
        use crate::types::{SignatureBytes, $public};

        const COMPOSITE: Composite = $composite;

        /// The length of the traditional secret key.
        pub const CLASSIC_KEY_LEN: usize = $classic_len;
        /// The length of the ML-DSA seed `ξ`.
        pub const ML_DSA_KEY_LEN: usize = 32;

        /// The traditional secret key and the ML-DSA seed `ξ`, with their
        /// public keys.
        #[derive(Clone, PartialEq, Eq)]
        pub struct SecretKey {
            classic: Secret<[u8; $classic_len]>,
            seed: Secret<[u8; 32]>,
            public: $public,
        }

        // Every secret field is `Zeroizing`.
        impl zeroize::ZeroizeOnDrop for SecretKey {}

        impl std::fmt::Debug for SecretKey {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(concat!(module_path!(), "::SecretKey(***)"))
            }
        }

        impl SecretKey {
            /// A fresh key from `rng`.
            ///
            /// # Errors
            ///
            /// If `rng` gives no valid traditional key.
            pub fn generate<R: rand_core::CryptoRng + rand_core::RngCore>(
                mut rng: R,
            ) -> Result<Self> {
                let classic = COMPOSITE.classic.generate(&mut rng, $classic_len)?;
                let classic: [u8; $classic_len] = classic
                    .as_slice()
                    .try_into()
                    .map_err(|_| format_err!("composite secret"))?;
                let classic = Zeroizing::new(classic);
                let mut seed = Zeroizing::new([0; 32]);
                rng.fill_bytes(seed.as_mut());
                Self::try_from_bytes(*classic, *seed)
            }

            /// The key from the traditional secret and the ML-DSA seed.
            ///
            /// # Errors
            ///
            /// For an invalid traditional secret.
            pub fn try_from_bytes(classic: [u8; $classic_len], seed: [u8; 32]) -> Result<Self> {
                let (classic, seed) = (Zeroizing::new(classic), Zeroizing::new(seed));
                let mut bytes = COMPOSITE.classic.public(classic.as_slice())?;
                bytes.extend_from_slice(&COMPOSITE.ml_dsa_public(&seed)?);
                let public = $public::parse(&mut crate::parsing::Reader::from_slice(&bytes))?;
                Ok(Self {
                    classic: classic.into(),
                    seed: seed.into(),
                    public,
                })
            }

            /// The traditional secret and the ML-DSA seed.
            #[must_use]
            pub fn as_bytes(&self) -> (&[u8; $classic_len], &[u8; 32]) {
                (&self.classic, &self.seed)
            }
        }

        impl From<&SecretKey> for $public {
            fn from(key: &SecretKey) -> Self {
                key.public.clone()
            }
        }

        impl Signer for SecretKey {
            fn sign(&self, hash: HashAlgorithm, digest: &[u8]) -> Result<SignatureBytes> {
                let sig = COMPOSITE.sign(self.classic.as_slice(), &self.seed, hash, digest)?;
                Ok(SignatureBytes::Native(sig.into()))
            }
        }

        impl Serialize for SecretKey {
            fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
                w.write_all(self.classic.as_slice())?;
                Ok(w.write_all(self.seed.as_slice())?)
            }

            fn write_len(&self) -> usize {
                $classic_len + 32
            }
        }

        /// Verifies the composite signature `sig` of `hashed`.
        ///
        /// # Errors
        ///
        /// [`crate::errors::Error::SignatureError`] unless both halves
        /// verify.
        pub fn verify(
            public: &$public,
            hash: HashAlgorithm,
            hashed: &[u8],
            sig: &[u8],
        ) -> Result<()> {
            COMPOSITE.verify(
                public.$classic_field.as_slice(),
                public.$ml_dsa_field.as_slice(),
                $verify,
                hash,
                hashed,
                sig,
            )
        }
    };
}

pub(crate) use composite_sig;

/// Defines an SLH-DSA module.
macro_rules! slh_dsa {
    ($signing:ident, $verify:ident, $public:ident, $key_len:literal) => {
        use std::io::Write;

        use glomar::encoding::AsRawBytes as _;
        use glomar::signature::{self, KeyPair as _, PqdsaKeyPair};
        use glomar::zeroize::Zeroizing;

        use crate::secret::Secret;

        use crate::crypto::Signer;
        use crate::crypto::ec::ensure_digest_len;
        use crate::crypto::hash::HashAlgorithm;
        use crate::errors::{Error, Result};
        use crate::ser::Serialize;
        use crate::types::{SignatureBytes, $public};

        /// The length of a secret key: `SK.seed || SK.prf || PK.seed || PK.root`.
        pub const KEY_LEN: usize = $key_len;

        /// An SLH-DSA secret key.
        #[derive(Clone)]
        pub struct SecretKey {
            // Boxed: glomar's key pair has room for ML-DSA-87's expanded key.
            pair: Box<PqdsaKeyPair>,
            raw: Secret<[u8; KEY_LEN]>,
        }

        impl PartialEq for SecretKey {
            fn eq(&self, other: &Self) -> bool {
                self.raw == other.raw
            }
        }

        impl Eq for SecretKey {}

        // Every secret field is `Zeroizing`.
        impl zeroize::ZeroizeOnDrop for SecretKey {}

        impl std::fmt::Debug for SecretKey {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(concat!(module_path!(), "::SecretKey(***)"))
            }
        }

        fn key_err(_: glomar::error::KeyRejected) -> Error {
            format_err!("invalid SLH-DSA secret key")
        }

        impl SecretKey {
            /// A fresh key from `rng`'s seeds.
            ///
            /// # Errors
            ///
            /// Never in practice; key generation is deterministic in the seeds.
            pub fn generate<R: rand_core::CryptoRng + rand_core::RngCore>(
                mut rng: R,
            ) -> Result<Self> {
                let mut seed = Zeroizing::new(vec![0; signature::$signing.seed_len()]);
                rng.fill_bytes(&mut seed);
                let pair = PqdsaKeyPair::from_seed(&signature::$signing, &seed).map_err(key_err)?;
                Self::from_pair(pair)
            }

            fn from_pair(pair: PqdsaKeyPair) -> Result<Self> {
                let raw: glomar::encoding::PqdsaPrivateKeyRaw<'_> = pair
                    .private_key()
                    .as_raw_bytes()
                    .map_err(|source| Error::SigningError { source })?;
                let raw: [u8; KEY_LEN] = raw
                    .as_ref()
                    .try_into()
                    .map_err(|_| format_err!("SLH-DSA key length"))?;
                Ok(Self {
                    pair: Box::new(pair),
                    raw: Secret::new(raw),
                })
            }

            /// The key `bytes`; checking its `PK.root` costs a key generation.
            ///
            /// # Errors
            ///
            /// If the root does not match the seeds.
            pub fn try_from_bytes(bytes: [u8; KEY_LEN]) -> Result<Self> {
                let pair = PqdsaKeyPair::from_raw_private_key(&signature::$signing, &bytes)
                    .map_err(key_err)?;
                Ok(Self {
                    pair: Box::new(pair),
                    raw: Secret::new(bytes),
                })
            }

            /// The secret key.
            #[must_use]
            pub fn to_bytes(&self) -> [u8; KEY_LEN] {
                *self.raw
            }
        }

        impl From<&SecretKey> for $public {
            fn from(key: &SecretKey) -> Self {
                let public = key.pair.public_key().as_ref();
                let mut out = Self {
                    key: [0; Self::LEN],
                };
                out.key.iter_mut().zip(public).for_each(|(o, p)| *o = *p);
                out
            }
        }

        impl Signer for SecretKey {
            fn sign(&self, hash: HashAlgorithm, digest: &[u8]) -> Result<SignatureBytes> {
                ensure_digest_len(hash, 32)?;
                let mut sig = vec![0; signature::$signing.signature_len()];
                let len = self
                    .pair
                    .sign(digest, &mut sig)
                    .map_err(|source| Error::SigningError { source })?;
                sig.truncate(len);
                Ok(SignatureBytes::Native(sig.into()))
            }
        }

        impl Serialize for SecretKey {
            fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
                Ok(w.write_all(self.raw.as_slice())?)
            }

            fn write_len(&self) -> usize {
                KEY_LEN
            }
        }

        /// Verifies the signature `sig` of `hashed`.
        ///
        /// # Errors
        ///
        /// [`Error::SignatureError`] unless it verifies.
        pub fn verify(
            public: &$public,
            hash: HashAlgorithm,
            hashed: &[u8],
            sig: &[u8],
        ) -> Result<()> {
            ensure_digest_len(hash, 32)?;
            signature::UnparsedPublicKey::new(&signature::$verify, public.key.as_slice())
                .verify(hashed, sig)
                .map_err(|source| Error::SignatureError { source })
        }
    };
}

pub(crate) use slh_dsa;
