//! Ed25519 (RFC 9580 §5.5.5.9) and its legacy encoding (§5.5.5.5).

use std::io::Write;

use glomar::zeroize::Zeroizing;

use crate::secret::Secret;

use crate::crypto::Signer;
use crate::crypto::ec::{Edwards, ensure_digest_len};
use crate::crypto::hash::HashAlgorithm;
use crate::errors::Result;
use crate::ser::Serialize;
use crate::types::{Ed25519PublicParams, EddsaLegacyPublicParams, Mpi, SignatureBytes};

/// The length of a seed and of a public key.
pub const KEY_LEN: usize = 32;

/// How a key and its signatures are encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Ed25519, algorithm 27: native octet strings.
    Ed25519,
    /// `EdDSALegacy`, algorithm 22: MPIs.
    EdDSALegacy,
}

/// An Ed25519 seed.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretKey {
    seed: Secret<[u8; KEY_LEN]>,
    mode: Mode,
    public: [u8; KEY_LEN],
}

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ed25519::SecretKey({:?}, ***)", self.mode)
    }
}

impl SecretKey {
    /// A fresh key from `rng`.
    pub fn generate<R: rand_core::CryptoRng + rand_core::RngCore>(mut rng: R, mode: Mode) -> Self {
        loop {
            let mut seed = Zeroizing::new([0; KEY_LEN]);
            rng.fill_bytes(seed.as_mut());
            // Every seed is valid; the loop only satisfies the types.
            if let Ok(key) = Self::try_from_bytes(*seed, mode) {
                return key;
            }
        }
    }

    /// The key with seed `bytes`.
    ///
    /// # Errors
    ///
    /// Never in practice: every seed is a key.
    pub fn try_from_bytes(bytes: [u8; KEY_LEN], mode: Mode) -> Result<Self> {
        let seed = Zeroizing::new(bytes);
        let public = Edwards::Ed25519
            .public(seed.as_slice())?
            .try_into()
            .map_err(|_| format_err!("Ed25519 public key"))?;
        Ok(Self {
            seed: seed.into(),
            mode,
            public,
        })
    }

    /// The seed.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.seed
    }

    /// The encoding.
    #[must_use]
    pub const fn mode(&self) -> Mode {
        self.mode
    }
}

impl From<&SecretKey> for Ed25519PublicParams {
    fn from(key: &SecretKey) -> Self {
        Self { key: key.public }
    }
}

impl From<&SecretKey> for EddsaLegacyPublicParams {
    fn from(key: &SecretKey) -> Self {
        Self::Ed25519 { key: key.public }
    }
}

impl Signer for SecretKey {
    fn sign(&self, hash: HashAlgorithm, digest: &[u8]) -> Result<SignatureBytes> {
        ensure_digest_len(hash, 32)?;
        let sig = Edwards::Ed25519.sign(self.seed.as_slice(), digest)?;
        Ok(match self.mode {
            Mode::Ed25519 => SignatureBytes::Native(sig.into()),
            Mode::EdDSALegacy => {
                let (r, s) = sig.split_at(32);
                SignatureBytes::Mpis(vec![Mpi::from_slice(r), Mpi::from_slice(s)])
            }
        })
    }
}

impl Serialize for SecretKey {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        match self.mode {
            Mode::Ed25519 => Ok(w.write_all(self.seed.as_slice())?),
            Mode::EdDSALegacy => Mpi::from_slice(self.seed.as_slice()).to_writer(w),
        }
    }

    fn write_len(&self) -> usize {
        match self.mode {
            Mode::Ed25519 => KEY_LEN,
            Mode::EdDSALegacy => Mpi::from_slice(self.seed.as_slice()).write_len(),
        }
    }
}

/// Verifies the signature `sig` of `hashed`, natively encoded.
///
/// # Errors
///
/// [`crate::errors::Error::SignatureError`] unless it verifies.
pub fn verify(key: &[u8; KEY_LEN], hash: HashAlgorithm, hashed: &[u8], sig: &[u8]) -> Result<()> {
    ensure_digest_len(hash, 32)?;
    Edwards::Ed25519.verify(key, hashed, sig)
}
