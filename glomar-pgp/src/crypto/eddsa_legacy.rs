//! `EdDSALegacy` (RFC 9580 §5.5.5.5) secret keys: Ed25519, and GnuPG's
//! Ed448.

use std::io::Write;

use bytes::BytesMut;

use crate::crypto::ecc_curve::ECCCurve;
use crate::crypto::hash::HashAlgorithm;
use crate::crypto::{Signer, ed448, ed25519};
use crate::errors::Result;
use crate::ser::Serialize;
use crate::types::{Ed448PublicParams, EddsaLegacyPublicParams, Mpi, SignatureBytes};

/// An `EdDSALegacy` secret key.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
pub enum SecretKey {
    Ed25519(ed25519::SecretKey),
    /// GnuPG's Ed448: the native seed in an MPI. Not in rPGP.
    Ed448(ed448::SecretKey),
    Unsupported {
        curve: ECCCurve,
        opaque: BytesMut,
    },
}

impl TryFrom<&SecretKey> for EddsaLegacyPublicParams {
    type Error = crate::errors::Error;

    fn try_from(key: &SecretKey) -> Result<Self> {
        match key {
            SecretKey::Ed25519(k) => Ok(Self::from(k)),
            SecretKey::Ed448(k) => Ok(Self::Ed448 {
                key: Ed448PublicParams::from(k).key,
            }),
            SecretKey::Unsupported { curve, .. } => Err(unsupported_err!("EdDSA on {curve}")),
        }
    }
}

impl Signer for SecretKey {
    fn sign(&self, hash: HashAlgorithm, digest: &[u8]) -> Result<SignatureBytes> {
        match self {
            Self::Ed25519(k) => k.sign(hash, digest),
            Self::Ed448(k) => {
                let SignatureBytes::Native(sig) = k.sign(hash, digest)? else {
                    bail!("Ed448 signature encoding");
                };
                let (r, s) = sig
                    .split_at_checked(ed448::KEY_LEN)
                    .ok_or_else(|| format_err!("Ed448 signature length"))?;
                Ok(SignatureBytes::Mpis(vec![
                    Mpi::from_slice(r),
                    Mpi::from_slice(s),
                ]))
            }
            Self::Unsupported { curve, .. } => Err(unsupported_err!("EdDSA on {curve}")),
        }
    }
}

impl Serialize for SecretKey {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        match self {
            Self::Ed25519(k) => k.to_writer(w),
            Self::Ed448(k) => Mpi::from_slice(k.as_bytes()).to_writer(w),
            Self::Unsupported { opaque, .. } => Ok(w.write_all(opaque)?),
        }
    }

    fn write_len(&self) -> usize {
        match self {
            Self::Ed25519(k) => k.write_len(),
            Self::Ed448(k) => Mpi::from_slice(k.as_bytes()).write_len(),
            Self::Unsupported { opaque, .. } => opaque.len(),
        }
    }
}
