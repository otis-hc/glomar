//! Ed448 (RFC 9580 §5.5.5.10), pure, with an empty context.

use std::io::Write;

use glomar::zeroize::Zeroizing;

use crate::secret::Secret;

use crate::crypto::Signer;
use crate::crypto::ec::{Edwards, ensure_digest_len};
use crate::crypto::hash::HashAlgorithm;
use crate::errors::Result;
use crate::ser::Serialize;
use crate::types::{Ed448PublicParams, SignatureBytes};

/// The length of a seed and of a public key.
pub const KEY_LEN: usize = 57;

/// An Ed448 seed.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretKey {
    secret: Secret<[u8; KEY_LEN]>,
    public: [u8; KEY_LEN],
}

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ed448::SecretKey(***)")
    }
}

impl SecretKey {
    /// A fresh key from `rng`.
    pub fn generate<R: rand_core::CryptoRng + rand_core::RngCore>(mut rng: R) -> Self {
        loop {
            let mut secret = Zeroizing::new([0; KEY_LEN]);
            rng.fill_bytes(secret.as_mut());
            // Every octet string is a key; the loop only satisfies the types.
            if let Ok(key) = Self::try_from_bytes(*secret) {
                return key;
            }
        }
    }

    /// The key with seed `bytes`.
    ///
    /// # Errors
    ///
    /// Never in practice: every octet string is a key.
    pub fn try_from_bytes(bytes: [u8; KEY_LEN]) -> Result<Self> {
        let secret = Zeroizing::new(bytes);
        let public = Edwards::Ed448
            .public(secret.as_slice())?
            .try_into()
            .map_err(|_| format_err!("Ed448 public key"))?;
        Ok(Self {
            secret: secret.into(),
            public,
        })
    }

    /// The seed.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.secret
    }
}

impl From<&SecretKey> for Ed448PublicParams {
    fn from(key: &SecretKey) -> Self {
        Self { key: key.public }
    }
}

impl Signer for SecretKey {
    fn sign(&self, hash: HashAlgorithm, digest: &[u8]) -> Result<SignatureBytes> {
        ensure_digest_len(hash, 64)?;
        Ok(SignatureBytes::Native(
            Edwards::Ed448.sign(self.secret.as_slice(), digest)?.into(),
        ))
    }
}

impl Serialize for SecretKey {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        Ok(w.write_all(self.secret.as_slice())?)
    }

    fn write_len(&self) -> usize {
        KEY_LEN
    }
}

/// Verifies the signature `sig` of `hashed`.
///
/// # Errors
///
/// [`crate::errors::Error::SignatureError`] unless it verifies.
pub fn verify(key: &[u8; KEY_LEN], hash: HashAlgorithm, hashed: &[u8], sig: &[u8]) -> Result<()> {
    ensure_digest_len(hash, 64)?;
    Edwards::Ed448.verify(key, hashed, sig)
}
