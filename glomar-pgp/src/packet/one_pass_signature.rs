//! The One-Pass Signature packet (RFC 9580 §5.4).

use std::io::{BufRead, Write};

use bytes::Bytes;

use super::signature::InnerSignature;
use super::simple::packet_trait;
use super::{PacketHeader, Signature, SignatureType, SignatureVersionSpecific, parse_body};
use crate::crypto::hash::HashAlgorithm;
use crate::crypto::public_key::PublicKeyAlgorithm;
use crate::errors::Result;
use crate::ser::Serialize;
use crate::types::{KeyId, Tag};
use crate::util::{u8_len, write_u8};

/// Announces a signature that follows the signed data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnePassSignature {
    packet_header: PacketHeader,
    typ: SignatureType,
    hash_algorithm: HashAlgorithm,
    pub_algorithm: PublicKeyAlgorithm,
    last: u8,
    version_specific: OpsVersionSpecific,
}

/// The fields of one One-Pass Signature version.
#[derive(Clone, PartialEq, Eq)]
pub enum OpsVersionSpecific {
    /// Version 3, for v4 (and LibrePGP v5) signatures.
    V3 {
        /// The signer.
        key_id: KeyId,
    },
    /// Version 6, for v6 signatures.
    V6 {
        /// The signature's salt.
        salt: Bytes,
        /// The signer's fingerprint.
        fingerprint: [u8; 32],
    },
    /// Any other version, raw.
    Unknown {
        /// The version.
        version: u8,
        /// The fields between the algorithms and the nesting flag.
        data: Bytes,
    },
}

impl std::fmt::Debug for OpsVersionSpecific {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::V3 { key_id } => f.debug_struct("V3").field("key_id", key_id).finish(),
            Self::V6 { salt, fingerprint } => f
                .debug_struct("V6")
                .field("salt", &crate::util::hex(salt))
                .field("fingerprint", &crate::util::hex(fingerprint))
                .finish(),
            Self::Unknown { version, data } => f
                .debug_struct("Unknown")
                .field("version", version)
                .field("data", &crate::util::hex(data))
                .finish(),
        }
    }
}

impl Serialize for OpsVersionSpecific {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        match self {
            Self::V3 { key_id } => w.write_all(key_id.as_ref())?,
            Self::V6 { salt, fingerprint } => {
                write_u8(w, u8_len(salt.len())?)?;
                w.write_all(salt)?;
                w.write_all(fingerprint)?;
            }
            Self::Unknown { data, .. } => w.write_all(data)?,
        }
        Ok(())
    }

    fn write_len(&self) -> usize {
        match self {
            Self::V3 { .. } => 8,
            Self::V6 { salt, .. } => salt.len().saturating_add(33),
            Self::Unknown { data, .. } => data.len(),
        }
    }
}

impl OnePassSignature {
    /// Reads the body.
    ///
    /// # Errors
    ///
    /// If it is malformed.
    pub fn try_from_reader<B: BufRead>(packet_header: PacketHeader, input: B) -> Result<Self> {
        parse_body(input, |r| {
            let version = r.u8("OPS version")?;
            let typ = SignatureType::from(r.u8("signature type")?);
            let hash_algorithm = HashAlgorithm::from(r.u8("hash")?);
            let pub_algorithm = PublicKeyAlgorithm::from(r.u8("algorithm")?);
            let version_specific = match version {
                3 => OpsVersionSpecific::V3 {
                    key_id: KeyId::new(r.array("key ID")?),
                },
                6 => {
                    let salt = r.u8_prefixed("salt")?;
                    ensure!(
                        hash_algorithm.salt_len() == Some(salt.len()),
                        "invalid v6 one-pass signature salt length"
                    );
                    OpsVersionSpecific::V6 {
                        salt,
                        fingerprint: r.array("fingerprint")?,
                    }
                }
                _ => {
                    let len = r
                        .len()
                        .checked_sub(1)
                        .ok_or_else(|| format_err!("missing last field"))?;
                    OpsVersionSpecific::Unknown {
                        version,
                        data: r.take(len, "OPS fields")?,
                    }
                }
            };
            let last = r.u8("nesting flag")?;
            Ok(Self {
                packet_header,
                typ,
                hash_algorithm,
                pub_algorithm,
                last,
                version_specific,
            })
        })
    }

    fn new(
        typ: SignatureType,
        hash_algorithm: HashAlgorithm,
        pub_algorithm: PublicKeyAlgorithm,
        version_specific: OpsVersionSpecific,
    ) -> Self {
        let len = version_specific.write_len().saturating_add(5);
        let packet_header = PacketHeader::new_fixed(
            Tag::OnePassSignature,
            u32::try_from(len).unwrap_or(u32::MAX),
        );
        Self {
            packet_header,
            typ,
            hash_algorithm,
            pub_algorithm,
            last: 1,
            version_specific,
        }
    }

    /// A v3 packet, for v4 signatures.
    #[must_use]
    pub fn v3(
        typ: SignatureType,
        hash_algorithm: HashAlgorithm,
        pub_algorithm: PublicKeyAlgorithm,
        key_id: KeyId,
    ) -> Self {
        Self::new(
            typ,
            hash_algorithm,
            pub_algorithm,
            OpsVersionSpecific::V3 { key_id },
        )
    }

    /// A v6 packet, for v6 signatures.
    #[must_use]
    pub fn v6(
        typ: SignatureType,
        hash_algorithm: HashAlgorithm,
        pub_algorithm: PublicKeyAlgorithm,
        salt: Vec<u8>,
        fingerprint: [u8; 32],
    ) -> Self {
        Self::new(
            typ,
            hash_algorithm,
            pub_algorithm,
            OpsVersionSpecific::V6 {
                salt: salt.into(),
                fingerprint,
            },
        )
    }

    /// The version.
    #[must_use]
    pub const fn version(&self) -> u8 {
        match self.version_specific {
            OpsVersionSpecific::V3 { .. } => 3,
            OpsVersionSpecific::V6 { .. } => 6,
            OpsVersionSpecific::Unknown { version, .. } => version,
        }
    }

    /// Whether `sig` is the signature this announces: the same type,
    /// algorithms, matching version and, for v6, salt.
    #[must_use]
    pub fn matches(&self, sig: &Signature) -> bool {
        let InnerSignature::Known { config, .. } = &sig.inner else {
            return false;
        };
        if (self.typ, self.hash_algorithm, self.pub_algorithm)
            != (config.typ, config.hash_alg, config.pub_alg)
        {
            return false;
        }
        match (&self.version_specific, &config.version_specific) {
            (
                OpsVersionSpecific::V3 { .. },
                SignatureVersionSpecific::V4 | SignatureVersionSpecific::V5,
            ) => true,
            (
                OpsVersionSpecific::V6 { salt, .. },
                SignatureVersionSpecific::V6 { salt: sig_salt },
            ) => salt.as_ref() == sig_salt.as_slice(),
            _ => false,
        }
    }

    /// Whether another One-Pass Signature follows for the same data.
    #[must_use]
    pub const fn is_nested(&self) -> bool {
        self.last == 0
    }

    /// Marks another One-Pass Signature as following.
    pub const fn set_is_nested(&mut self) {
        self.last = 0;
    }

    /// The hash.
    #[must_use]
    pub const fn hash_algorithm(&self) -> HashAlgorithm {
        self.hash_algorithm
    }

    /// The signing algorithm.
    #[must_use]
    pub const fn public_key_algorithm(&self) -> PublicKeyAlgorithm {
        self.pub_algorithm
    }

    /// The signature type.
    #[must_use]
    pub const fn typ(&self) -> SignatureType {
        self.typ
    }

    /// The version's fields.
    #[must_use]
    pub const fn version_specific(&self) -> &OpsVersionSpecific {
        &self.version_specific
    }
}

impl Serialize for OnePassSignature {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        w.write_all(&[
            self.version(),
            self.typ.into(),
            self.hash_algorithm.into(),
            self.pub_algorithm.into(),
        ])?;
        self.version_specific.to_writer(w)?;
        write_u8(w, self.last)
    }

    fn write_len(&self) -> usize {
        self.version_specific.write_len().saturating_add(5)
    }
}

packet_trait!(OnePassSignature);
