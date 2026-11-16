//! Elliptic curves by OID (RFC 9580 §9.2).

use std::fmt;

use crate::crypto::hash::HashAlgorithm;
use crate::crypto::public_key::PublicKeyAlgorithm;
use crate::crypto::sym::SymmetricKeyAlgorithm;
use crate::errors::Result;

/// An elliptic curve of the ECDH, ECDSA and `EdDSALegacy` algorithms.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum ECCCurve {
    /// Curve25519 in OpenPGP's legacy ECDH encoding.
    Curve25519Legacy,
    /// Ed25519 in the legacy `EdDSALegacy` encoding.
    Ed25519Legacy,
    /// Ed448 as GnuPG's `EdDSALegacy` keys use it: a native key and seed
    /// in MPIs, under the RFC 8410 OID.
    Ed448Legacy,
    /// X448 as GnuPG's ECDH keys use it: native keys in MPIs, under the
    /// RFC 8410 OID.
    Curve448Legacy,
    /// NIST P-256.
    P256,
    /// NIST P-384.
    P384,
    /// NIST P-521.
    P521,
    /// brainpoolP256r1 (RFC 5639).
    BrainpoolP256r1,
    /// brainpoolP384r1 (RFC 5639).
    BrainpoolP384r1,
    /// brainpoolP512r1 (RFC 5639).
    BrainpoolP512r1,
    /// secp256k1.
    Secp256k1,
    /// Any other curve, by the DER contents of its OID.
    Unknown(Vec<u8>),
}

/// Each known curve and the DER contents of its OID.
const CURVES: [(ECCCurve, &[u8]); 11] = [
    (
        ECCCurve::Curve25519Legacy,
        &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01],
    ),
    (
        ECCCurve::Ed25519Legacy,
        &[0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x0f, 0x01],
    ),
    (
        ECCCurve::P256,
        &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07],
    ),
    (ECCCurve::P384, &[0x2b, 0x81, 0x04, 0x00, 0x22]),
    (ECCCurve::P521, &[0x2b, 0x81, 0x04, 0x00, 0x23]),
    (
        ECCCurve::BrainpoolP256r1,
        &[0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07],
    ),
    (
        ECCCurve::BrainpoolP384r1,
        &[0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0b],
    ),
    (
        ECCCurve::BrainpoolP512r1,
        &[0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0d],
    ),
    (ECCCurve::Secp256k1, &[0x2b, 0x81, 0x04, 0x00, 0x0a]),
    (ECCCurve::Ed448Legacy, &[0x2b, 0x65, 0x71]),
    (ECCCurve::Curve448Legacy, &[0x2b, 0x65, 0x6f]),
];

impl ECCCurve {
    /// The curve's name.
    #[must_use]
    pub const fn name(&self) -> &str {
        match self {
            Self::Curve25519Legacy => "Curve25519Legacy",
            Self::Ed25519Legacy => "Ed25519Legacy",
            Self::Ed448Legacy => "Ed448Legacy",
            Self::Curve448Legacy => "Curve448Legacy",
            Self::P256 => "NIST P-256",
            Self::P384 => "NIST P-384",
            Self::P521 => "NIST P-521",
            Self::BrainpoolP256r1 => "brainpoolP256r1",
            Self::BrainpoolP384r1 => "brainpoolP384r1",
            Self::BrainpoolP512r1 => "brainpoolP512r1",
            Self::Secp256k1 => "secp256k1",
            Self::Unknown(_) => "unknown",
        }
    }

    /// The OID in dotted notation.
    #[must_use]
    pub fn oid_str(&self) -> String {
        let oid = self.oid();
        let mut arcs = Vec::new();
        let mut value = 0u64;
        for &b in &oid {
            value = (value << 7) | u64::from(b & 0x7f);
            if b & 0x80 == 0 {
                arcs.push(value);
                value = 0;
            }
        }
        let mut parts = Vec::with_capacity(arcs.len().saturating_add(1));
        if let Some((&first, rest)) = arcs.split_first() {
            let top = match first {
                0..40 => 0u64,
                40..80 => 1,
                _ => 2,
            };
            parts.push(top.to_string());
            parts.push(first.saturating_sub(top.saturating_mul(40)).to_string());
            parts.extend(rest.iter().map(u64::to_string));
        }
        parts.join(".")
    }

    /// The bits of the field.
    #[must_use]
    pub const fn nbits(&self) -> u16 {
        match self {
            Self::Curve25519Legacy | Self::Ed25519Legacy => 255,
            Self::P256 | Self::BrainpoolP256r1 | Self::Secp256k1 => 256,
            Self::P384 | Self::BrainpoolP384r1 => 384,
            Self::Ed448Legacy | Self::Curve448Legacy => 448,
            Self::BrainpoolP512r1 => 512,
            Self::P521 => 521,
            Self::Unknown(_) => 0,
        }
    }

    /// The length of a secret scalar.
    #[must_use]
    pub const fn secret_key_length(&self) -> usize {
        match self {
            Self::Curve25519Legacy
            | Self::Ed25519Legacy
            | Self::P256
            | Self::BrainpoolP256r1
            | Self::Secp256k1 => 32,
            Self::P384 | Self::BrainpoolP384r1 => 48,
            Self::Curve448Legacy => 56,
            Self::Ed448Legacy => 57,
            Self::BrainpoolP512r1 => 64,
            Self::P521 => 66,
            Self::Unknown(_) => 0,
        }
    }

    /// GnuPG's short name.
    #[must_use]
    pub const fn alias(&self) -> Option<&str> {
        match self {
            Self::Curve25519Legacy => Some("cv25519"),
            Self::Ed25519Legacy => Some("ed25519"),
            Self::P256 => Some("nistp256"),
            Self::P384 => Some("nistp384"),
            Self::P521 => Some("nistp521"),
            Self::Ed448Legacy => Some("ed448"),
            Self::Curve448Legacy => Some("cv448"),
            _ => None,
        }
    }

    /// The only algorithm a curve is used with, if it has just one.
    #[must_use]
    pub const fn pubkey_algo(&self) -> Option<PublicKeyAlgorithm> {
        match self {
            Self::Curve25519Legacy | Self::Curve448Legacy => Some(PublicKeyAlgorithm::ECDH),
            Self::Ed25519Legacy | Self::Ed448Legacy => Some(PublicKeyAlgorithm::EdDSALegacy),
            _ => None,
        }
    }

    /// The default KDF hash of ECDH on this curve (RFC 9580 §9.2).
    ///
    /// # Errors
    ///
    /// For an unknown curve.
    pub fn hash_algo(&self) -> Result<HashAlgorithm> {
        match self {
            Self::Curve25519Legacy
            | Self::Ed25519Legacy
            | Self::P256
            | Self::BrainpoolP256r1
            | Self::Secp256k1 => Ok(HashAlgorithm::Sha256),
            Self::P384 | Self::BrainpoolP384r1 => Ok(HashAlgorithm::Sha384),
            Self::P521 | Self::BrainpoolP512r1 | Self::Ed448Legacy | Self::Curve448Legacy => {
                Ok(HashAlgorithm::Sha512)
            }
            Self::Unknown(_) => Err(unsupported_err!("no default hash for curve {self}")),
        }
    }

    /// The default key wrap cipher of ECDH on this curve (RFC 9580 §9.2).
    ///
    /// # Errors
    ///
    /// For an unknown curve.
    pub fn sym_algo(&self) -> Result<SymmetricKeyAlgorithm> {
        match self {
            Self::Curve25519Legacy
            | Self::Ed25519Legacy
            | Self::P256
            | Self::BrainpoolP256r1
            | Self::Secp256k1 => Ok(SymmetricKeyAlgorithm::AES128),
            Self::P384 | Self::BrainpoolP384r1 => Ok(SymmetricKeyAlgorithm::AES192),
            Self::P521 | Self::BrainpoolP512r1 | Self::Ed448Legacy | Self::Curve448Legacy => {
                Ok(SymmetricKeyAlgorithm::AES256)
            }
            Self::Unknown(_) => Err(unsupported_err!("no default cipher for curve {self}")),
        }
    }

    /// The DER contents of the OID, as OpenPGP stores it.
    #[must_use]
    pub fn oid(&self) -> Vec<u8> {
        if let Self::Unknown(oid) = self {
            return oid.clone();
        }
        CURVES
            .iter()
            .find(|(curve, _)| curve == self)
            .map(|(_, oid)| oid.to_vec())
            .unwrap_or_default()
    }
}

impl fmt::Display for ECCCurve {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unknown(_) => write!(f, "unknown ({})", self.oid_str()),
            known => f.write_str(known.name()),
        }
    }
}

/// The curve with the DER OID contents `oid`, if known.
#[must_use]
pub fn ecc_curve_from_oid(oid: &[u8]) -> Option<ECCCurve> {
    CURVES
        .iter()
        .find(|(_, o)| *o == oid)
        .map(|(curve, _)| curve.clone())
}
