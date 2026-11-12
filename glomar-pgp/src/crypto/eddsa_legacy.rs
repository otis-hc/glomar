//! `EdDSALegacy` (RFC 9580 §5.5.5.5) secret keys.

use std::io::Write;

use bytes::BytesMut;

use crate::crypto::ecc_curve::ECCCurve;
use crate::crypto::ed25519;
use crate::errors::Result;
use crate::ser::Serialize;
use crate::types::EddsaLegacyPublicParams;

/// An `EdDSALegacy` secret key.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
pub enum SecretKey {
    Ed25519(ed25519::SecretKey),
    Unsupported { curve: ECCCurve, opaque: BytesMut },
}

impl TryFrom<&SecretKey> for EddsaLegacyPublicParams {
    type Error = crate::errors::Error;

    fn try_from(key: &SecretKey) -> Result<Self> {
        match key {
            SecretKey::Ed25519(k) => Ok(Self::from(k)),
            SecretKey::Unsupported { curve, .. } => Err(unsupported_err!("EdDSA on {curve}")),
        }
    }
}

impl Serialize for SecretKey {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        match self {
            Self::Ed25519(k) => k.to_writer(w),
            Self::Unsupported { opaque, .. } => Ok(w.write_all(opaque)?),
        }
    }

    fn write_len(&self) -> usize {
        match self {
            Self::Ed25519(k) => k.write_len(),
            Self::Unsupported { opaque, .. } => opaque.len(),
        }
    }
}
