//! The Public-Key Encrypted Session Key packet (RFC 9580 §5.1).

use std::io::{BufRead, Write};

use bytes::Bytes;

use super::{PacketHeader, PacketTrait, parse_body};
use crate::composed::RawSessionKey;
use crate::crypto::public_key::PublicKeyAlgorithm;
use crate::crypto::sym::SymmetricKeyAlgorithm;
use crate::errors::Result;
use crate::ser::Serialize;
use crate::types::key_traits::prepare_session_key;
use crate::types::{
    EncryptionKey, EskType, Fingerprint, KeyDetails, KeyId, KeyVersion, PkeskBytes, PkeskVersion,
    Tag,
};
use crate::util::write_u8;

/// A session key encrypted to a public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicKeyEncryptedSessionKey {
    /// Version 3, to a key ID.
    V3 {
        /// The header.
        packet_header: PacketHeader,
        /// The recipient, or the wildcard.
        id: KeyId,
        /// The algorithm.
        pk_algo: PublicKeyAlgorithm,
        /// The encrypted session key.
        values: PkeskBytes,
    },
    /// Version 6, to a fingerprint.
    V6 {
        /// The header.
        packet_header: PacketHeader,
        /// The recipient, or none for anonymous.
        fingerprint: Option<Fingerprint>,
        /// The algorithm.
        pk_algo: PublicKeyAlgorithm,
        /// The encrypted session key.
        values: PkeskBytes,
    },
    /// Any other version, kept raw.
    Other {
        /// The header.
        packet_header: PacketHeader,
        /// The version.
        version: u8,
        /// The rest of the body.
        data: Bytes,
    },
}

impl PublicKeyEncryptedSessionKey {
    /// Reads the body.
    ///
    /// # Errors
    ///
    /// If it is malformed.
    pub fn try_from_reader<B: BufRead>(packet_header: PacketHeader, input: B) -> Result<Self> {
        ensure!(
            packet_header.tag() == Tag::PublicKeyEncryptedSessionKey,
            "invalid tag"
        );
        parse_body(input, |r| {
            let version = r.u8("PKESK version")?;
            Ok(match version {
                3 => {
                    let id = KeyId::new(r.array("key ID")?);
                    let pk_algo = PublicKeyAlgorithm::from(r.u8("algorithm")?);
                    let values = PkeskBytes::parse(pk_algo, version, r)?;
                    Self::V3 {
                        packet_header,
                        id,
                        pk_algo,
                        values,
                    }
                }
                6 => {
                    let mut fp = crate::parsing::Reader::new(r.u8_prefixed("recipient")?);
                    let fingerprint = if fp.is_empty() {
                        None
                    } else {
                        let v = KeyVersion::from(fp.u8("key version")?);
                        Some(Fingerprint::new(v, &fp.rest())?)
                    };
                    let pk_algo = PublicKeyAlgorithm::from(r.u8("algorithm")?);
                    let values = PkeskBytes::parse(pk_algo, version, r)?;
                    Self::V6 {
                        packet_header,
                        fingerprint,
                        pk_algo,
                        values,
                    }
                }
                _ => Self::Other {
                    packet_header,
                    version,
                    data: r.rest(),
                },
            })
        })
    }

    /// Encrypts `session_key` for `alg` to `enc` in a v3 packet.
    ///
    /// # Errors
    ///
    /// If encryption fails.
    pub fn from_session_key_v3<R, E>(
        rng: R,
        session_key: &RawSessionKey,
        alg: SymmetricKeyAlgorithm,
        enc: &E,
    ) -> Result<Self>
    where
        R: rand_core::CryptoRng + rand_core::RngCore,
        E: EncryptionKey,
    {
        alg.check_encryption()?;
        let data = prepare_session_key(Some(alg), session_key.as_ref(), enc.public_params());
        let values = enc.encrypt(rng, &data, EskType::V3_4)?;
        Self::V3 {
            packet_header: PacketHeader::new_fixed(Tag::PublicKeyEncryptedSessionKey, 0),
            id: enc.legacy_key_id(),
            pk_algo: enc.algorithm(),
            values,
        }
        .with_fixed_header()
    }

    /// Encrypts `session_key` to `enc` in a v6 packet.
    ///
    /// # Errors
    ///
    /// For ElGamal, or if encryption fails.
    pub fn from_session_key_v6<R, E>(rng: R, session_key: &RawSessionKey, enc: &E) -> Result<Self>
    where
        R: rand_core::CryptoRng + rand_core::RngCore,
        E: EncryptionKey,
    {
        ensure!(
            !matches!(
                enc.algorithm(),
                PublicKeyAlgorithm::Elgamal | PublicKeyAlgorithm::ElgamalEncrypt
            ),
            "ElGamal is not a legal encryption mechanism for v6 PKESK"
        );
        let data = prepare_session_key(None, session_key.as_ref(), enc.public_params());
        let values = enc.encrypt(rng, &data, EskType::V6)?;
        Self::V6 {
            packet_header: PacketHeader::new_fixed(Tag::PublicKeyEncryptedSessionKey, 0),
            fingerprint: Some(enc.fingerprint()),
            pk_algo: enc.algorithm(),
            values,
        }
        .with_fixed_header()
    }

    fn with_fixed_header(mut self) -> Result<Self> {
        let header = PacketHeader::new_fixed(
            Tag::PublicKeyEncryptedSessionKey,
            u32::try_from(self.write_len())?,
        );
        match &mut self {
            Self::V3 { packet_header, .. }
            | Self::V6 { packet_header, .. }
            | Self::Other { packet_header, .. } => {
                *packet_header = header;
            }
        }
        Ok(self)
    }

    /// Whether this is addressed to `pkey`, or to anyone.
    #[must_use]
    pub fn match_identity(&self, pkey: &impl KeyDetails) -> bool {
        match self {
            Self::V3 { id, .. } => id.is_wildcard() || *id == pkey.legacy_key_id(),
            Self::V6 { fingerprint, .. } => fingerprint
                .as_ref()
                .is_none_or(|fp| *fp == pkey.fingerprint()),
            Self::Other { .. } => false,
        }
    }

    /// The v3 recipient.
    ///
    /// # Errors
    ///
    /// For other versions.
    pub fn id(&self) -> Result<&KeyId> {
        match self {
            Self::V3 { id, .. } => Ok(id),
            _ => bail!("KeyID is only available for V3 PKESK"),
        }
    }

    /// The v6 recipient.
    ///
    /// # Errors
    ///
    /// For other versions.
    pub fn fingerprint(&self) -> Result<Option<&Fingerprint>> {
        match self {
            Self::V6 { fingerprint, .. } => Ok(fingerprint.as_ref()),
            _ => bail!("Fingerprint is only available for V6 PKESK"),
        }
    }

    /// The encrypted session key.
    ///
    /// # Errors
    ///
    /// For unknown versions.
    pub fn values(&self) -> Result<&PkeskBytes> {
        match self {
            Self::V3 { values, .. } | Self::V6 { values, .. } => Ok(values),
            Self::Other { version, .. } => bail!("Unsupported PKESK version {version}"),
        }
    }

    /// The algorithm.
    ///
    /// # Errors
    ///
    /// For unknown versions.
    pub fn algorithm(&self) -> Result<PublicKeyAlgorithm> {
        match self {
            Self::V3 { pk_algo, .. } | Self::V6 { pk_algo, .. } => Ok(*pk_algo),
            Self::Other { version, .. } => {
                bail!("PublicKeyAlgorithm unknown for PKESK version {version}")
            }
        }
    }

    /// The version.
    #[must_use]
    pub const fn version(&self) -> PkeskVersion {
        match self {
            Self::V3 { .. } => PkeskVersion::V3,
            Self::V6 { .. } => PkeskVersion::V6,
            Self::Other { version, .. } => PkeskVersion::Other(*version),
        }
    }

    /// Re-encrypts this to `forwardee` with the proxy's parameter
    /// (draft-wussler-openpgp-forwarding §5.2).
    ///
    /// # Errors
    ///
    /// Always for now (glomar): the unclamped Curve25519 scalar
    /// multiplication it needs is not exposed by glomar.
    #[cfg(feature = "draft-wussler-openpgp-forwarding")]
    #[cfg_attr(docsrs, doc(cfg(feature = "draft-wussler-openpgp-forwarding")))]
    pub fn forwarding_transform<K: KeyDetails>(
        &self,
        _forwardee: &K,
        _proxy_parameter: crate::types::ForwardingProxyParameter,
    ) -> Result<Self> {
        Err(unsupported_err!("forwarding transformation"))
    }
}

impl Serialize for PublicKeyEncryptedSessionKey {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        let (pk_algo, values) = match self {
            Self::V3 {
                id,
                pk_algo,
                values,
                ..
            } => {
                write_u8(w, 3)?;
                w.write_all(id.as_ref())?;
                (pk_algo, values)
            }
            Self::V6 {
                fingerprint,
                pk_algo,
                values,
                ..
            } => {
                write_u8(w, 6)?;
                match fingerprint {
                    Some(fp) => {
                        let version = fp.version().ok_or_else(|| {
                            format_err!("Fingerprint without version information {fp:?}")
                        })?;
                        write_u8(w, crate::util::u8_len(fp.len().saturating_add(1))?)?;
                        write_u8(w, version.into())?;
                        w.write_all(fp.as_bytes())?;
                    }
                    None => write_u8(w, 0)?,
                }
                (pk_algo, values)
            }
            Self::Other { version, data, .. } => {
                write_u8(w, *version)?;
                return Ok(w.write_all(data)?);
            }
        };
        write_u8(w, (*pk_algo).into())?;
        values.to_writer(w)
    }

    fn write_len(&self) -> usize {
        match self {
            Self::V3 { values, .. } => values.write_len().saturating_add(10),
            Self::V6 {
                fingerprint,
                values,
                ..
            } => {
                let fp = fingerprint
                    .as_ref()
                    .map_or(0, |fp| fp.len().saturating_add(1));
                values.write_len().saturating_add(fp).saturating_add(3)
            }
            Self::Other { data, .. } => data.len().saturating_add(1),
        }
    }
}

impl PacketTrait for PublicKeyEncryptedSessionKey {
    fn packet_header(&self) -> &PacketHeader {
        match self {
            Self::V3 { packet_header, .. }
            | Self::V6 { packet_header, .. }
            | Self::Other { packet_header, .. } => packet_header,
        }
    }
}
