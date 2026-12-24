//! DSA (FIPS 186-4, RFC 9580 §5.2.3.1). Keys of every FIPS 186-4 size
//! verify; glomar signs only with `p` of 2048 bits or more, and no key is
//! generated, as glomar does not generate domain parameters.
//!
//! # Security
//!
//! **Legacy.** RFC 9580 §9.1 deprecates DSA; keep it for old keys.

use std::io::Write;

use glomar::signature::{DsaKeyPair, DsaParameters, DsaPublicKey, DsaSignatureFormat};

use crate::secret::Secret;

use crate::crypto::Signer;
use crate::crypto::hash::HashAlgorithm;
use crate::errors::{Error, Result};
use crate::ser::Serialize;
use crate::types::{DsaPublicParams, Mpi, SignatureBytes};
use crate::util::left_pad;

/// A DSA secret key `x`, with its public key.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretKey {
    x: Secret<Vec<u8>>,
    public: DsaPublicParams,
}

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("dsa::SecretKey(***)")
    }
}

fn key_err(e: impl std::fmt::Display) -> Error {
    format_err!("DSA key: {e}")
}

fn parameters(public: &DsaPublicParams) -> Result<DsaParameters> {
    DsaParameters::new(
        public.p.as_bytes(),
        public.q.as_bytes(),
        public.g.as_bytes(),
    )
    .map_err(key_err)
}

impl zeroize::Zeroize for SecretKey {
    fn zeroize(&mut self) {
        self.x.zeroize();
    }
}

// `x` is `Zeroizing`.
impl zeroize::ZeroizeOnDrop for SecretKey {}

impl SecretKey {
    pub(crate) fn try_from_mpi(public: &DsaPublicParams, x: &Mpi) -> Self {
        Self {
            x: Secret::new(x.as_bytes().to_vec()),
            public: public.clone(),
        }
    }

    /// `x`, big-endian.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.x.to_vec()
    }
}

impl From<&SecretKey> for DsaPublicParams {
    fn from(key: &SecretKey) -> Self {
        key.public.clone()
    }
}

impl Serialize for SecretKey {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        Mpi::from_slice(&self.x).to_writer(w)
    }

    fn write_len(&self) -> usize {
        Mpi::from_slice(&self.x).write_len()
    }
}

impl Signer for SecretKey {
    /// Signs with a digest at least as long as `q` (RFC 9580 §5.2.3.1).
    fn sign(&self, hash: HashAlgorithm, digest: &[u8]) -> Result<SignatureBytes> {
        super::require_legacy("DSA signing")?;
        let q_len = self.public.q.as_bytes().len();
        ensure!(
            digest.len() >= q_len,
            "{hash} is too short for this DSA key"
        );
        let pair = DsaKeyPair::from_private_key(
            parameters(&self.public)?,
            &self.x,
            Some(self.public.y.as_bytes()),
        )
        .map_err(key_err)?;
        let sig = pair
            .sign_digest(&hash.glomar_digest(digest)?, DsaSignatureFormat::Fixed)
            .map_err(|source| Error::SigningError { source })?;
        let (r, s) = sig.as_ref().split_at(q_len);
        Ok(SignatureBytes::Mpis(vec![
            Mpi::from_slice(r),
            Mpi::from_slice(s),
        ]))
    }
}

/// Verifies the signature `(r, s)` of `hashed`.
///
/// # Errors
///
/// For invalid domain parameters, or [`Error::SignatureError`] unless it
/// verifies.
pub fn verify(
    params: &DsaPublicParams,
    hash: HashAlgorithm,
    hashed: &[u8],
    sig: &[Mpi],
) -> Result<()> {
    super::require_legacy("DSA verification")?;
    let [r, s] = sig else {
        bail!("a DSA signature has two MPIs, not {}", sig.len());
    };
    let key = DsaPublicKey::new(parameters(params)?, params.y.as_bytes()).map_err(key_err)?;
    let q_len = params.q.as_bytes().len();
    let pad = |m: &Mpi| {
        left_pad(m.as_bytes(), q_len).ok_or_else(|| format_err!("DSA signature value too long"))
    };
    let fixed = [pad(r)?, pad(s)?].concat();
    key.verify_digest(
        &hash.glomar_digest(hashed)?,
        DsaSignatureFormat::Fixed,
        &fixed,
    )
    .map_err(|source| Error::SignatureError { source })
}
