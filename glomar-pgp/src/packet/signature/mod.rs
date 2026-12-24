//! The Signature packet (RFC 9580 §5.2).

mod config;
mod flags;
mod subpacket;

use std::cmp::Ordering;
use std::io::{BufRead, Read, Write};

use bytes::Bytes;

pub(crate) use config::{DataHasher, V5Literal};
pub use config::{SignatureConfig, SignatureHasher, SignatureVersionSpecific};
pub use flags::{
    Features, KeyFlags, KnownFeatures, KnownFeaturesBuilder, KnownKeyFlags, KnownKeyFlagsBuilder,
};
pub use subpacket::{
    Notation, RevocationCode, Subpacket, SubpacketData, SubpacketLength, SubpacketType,
};

use crate::crypto::aead::AeadAlgorithm;
use crate::crypto::hash::{HashAlgorithm, Hasher};
use crate::crypto::public_key::PublicKeyAlgorithm;
use crate::crypto::sym::SymmetricKeyAlgorithm;
use crate::errors::Result;
use crate::line_writer::LineBreak;
use crate::normalize_lines::NormalizedReader;
use crate::packet::{PacketHeader, PacketTrait, parse_body};
use crate::parsing::Reader;
use crate::ser::Serialize;
use crate::types::{
    CompressionAlgorithm, Duration, Fingerprint, KeyDetails, KeyId, KeyVersion, Mpi, Password,
    RevocationKey, SignatureBytes, SigningKey, Tag, Timestamp, VerifyingKey,
};
use crate::util::code_enum;

code_enum! {
    /// A signature version.
    #[derive(Default)]
    pub enum SignatureVersion {
        /// Version 2.
        V2 = 2,
        /// Version 3.
        V3 = 3,
        /// Version 4.
        #[default]
        V4 = 4,
        /// LibrePGP's version 5.
        V5 = 5,
        /// Version 6.
        V6 = 6,
        ;
        /// Any other version.
        Other(u8),
    }
}

code_enum! {
    /// A signature type (RFC 9580 §5.2.1).
    pub enum SignatureType {
        /// A binary document.
        Binary = 0x00,
        /// A text document, line endings normalized to CR LF.
        Text = 0x01,
        /// Over its own subpackets.
        Standalone = 0x02,
        /// A User ID certification, of no stated diligence.
        CertGeneric = 0x10,
        /// A certification without identity verification.
        CertPersona = 0x11,
        /// A casually verified certification.
        CertCasual = 0x12,
        /// A substantially verified certification.
        CertPositive = 0x13,
        /// Binds a subkey.
        SubkeyBinding = 0x18,
        /// Binds a signing subkey's primary ("back signature").
        KeyBinding = 0x19,
        /// Directly on a key.
        Key = 0x1f,
        /// Revokes a key.
        KeyRevocation = 0x20,
        /// Revokes a subkey.
        SubkeyRevocation = 0x28,
        /// Revokes a certification.
        CertRevocation = 0x30,
        /// A timestamp.
        Timestamp = 0x40,
        /// A third-party confirmation.
        ThirdParty = 0x50,
        ;
        /// Any other type.
        Other(u8),
    }
}

/// A Signature packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    packet_header: PacketHeader,
    pub(crate) inner: InnerSignature,
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) enum InnerSignature {
    Known {
        config: SignatureConfig,
        signed_hash_value: [u8; 2],
        signature: SignatureBytes,
    },
    Unknown {
        version: SignatureVersion,
        data: Bytes,
    },
}

impl std::fmt::Debug for InnerSignature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Known {
                config,
                signed_hash_value,
                signature,
            } => f
                .debug_struct("Known")
                .field("config", config)
                .field("signed_hash_value", &crate::util::hex(signed_hash_value))
                .field("signature", signature)
                .finish(),
            Self::Unknown { version, data } => f
                .debug_struct("Unknown")
                .field("version", version)
                .field("data", &crate::util::hex(data))
                .finish(),
        }
    }
}

impl Signature {
    const fn known(
        packet_header: PacketHeader,
        config: SignatureConfig,
        signed_hash_value: [u8; 2],
        signature: SignatureBytes,
    ) -> Self {
        Self {
            packet_header,
            inner: InnerSignature::Known {
                config,
                signed_hash_value,
                signature,
            },
        }
    }

    /// A v2 signature.
    #[must_use]
    #[allow(clippy::too_many_arguments, reason = "rPGP's signature")]
    pub const fn v2(
        packet_header: PacketHeader,
        typ: SignatureType,
        pub_alg: PublicKeyAlgorithm,
        hash_alg: HashAlgorithm,
        created: Timestamp,
        issuer_key_id: KeyId,
        signed_hash_value: [u8; 2],
        signature: SignatureBytes,
    ) -> Self {
        let config = SignatureConfig::v2(typ, pub_alg, hash_alg, created, issuer_key_id);
        Self::known(packet_header, config, signed_hash_value, signature)
    }

    /// A v3 signature.
    #[must_use]
    #[allow(clippy::too_many_arguments, reason = "rPGP's signature")]
    pub const fn v3(
        packet_header: PacketHeader,
        typ: SignatureType,
        pub_alg: PublicKeyAlgorithm,
        hash_alg: HashAlgorithm,
        created: Timestamp,
        issuer_key_id: KeyId,
        signed_hash_value: [u8; 2],
        signature: SignatureBytes,
    ) -> Self {
        let config = SignatureConfig::v3(typ, pub_alg, hash_alg, created, issuer_key_id);
        Self::known(packet_header, config, signed_hash_value, signature)
    }

    /// A v4 signature.
    #[must_use]
    #[allow(clippy::too_many_arguments, reason = "rPGP's signature")]
    pub fn v4(
        packet_header: PacketHeader,
        typ: SignatureType,
        pub_alg: PublicKeyAlgorithm,
        hash_alg: HashAlgorithm,
        signed_hash_value: [u8; 2],
        signature: SignatureBytes,
        hashed_subpackets: Vec<Subpacket>,
        unhashed_subpackets: Vec<Subpacket>,
    ) -> Self {
        let mut config = SignatureConfig::v4(typ, pub_alg, hash_alg);
        config.hashed_subpackets = hashed_subpackets;
        config.unhashed_subpackets = unhashed_subpackets;
        Self::known(packet_header, config, signed_hash_value, signature)
    }

    /// A v6 signature.
    #[must_use]
    #[allow(clippy::too_many_arguments, reason = "rPGP's signature")]
    pub fn v6(
        packet_header: PacketHeader,
        typ: SignatureType,
        pub_alg: PublicKeyAlgorithm,
        hash_alg: HashAlgorithm,
        signed_hash_value: [u8; 2],
        signature: SignatureBytes,
        hashed_subpackets: Vec<Subpacket>,
        unhashed_subpackets: Vec<Subpacket>,
        salt: Vec<u8>,
    ) -> Self {
        let mut config = SignatureConfig::v6_with_salt(typ, pub_alg, hash_alg, salt);
        config.hashed_subpackets = hashed_subpackets;
        config.unhashed_subpackets = unhashed_subpackets;
        Self::known(packet_header, config, signed_hash_value, signature)
    }

    /// A signature of an unknown version, kept raw.
    #[must_use]
    pub const fn unknown(
        packet_header: PacketHeader,
        version: SignatureVersion,
        data: Bytes,
    ) -> Self {
        Self {
            packet_header,
            inner: InnerSignature::Unknown { version, data },
        }
    }

    /// The signature of `config` with its value.
    ///
    /// # Errors
    ///
    /// For v5 and unknown versions, or if it is longer than 4 GiB.
    pub fn from_config(
        config: SignatureConfig,
        signed_hash_value: [u8; 2],
        signature: SignatureBytes,
    ) -> Result<Self> {
        let mut sig = Self::known(
            PacketHeader::new_fixed(Tag::Signature, 0),
            config,
            signed_hash_value,
            signature,
        );
        sig.packet_header =
            PacketHeader::new_fixed(Tag::Signature, u32::try_from(sig.write_len())?);
        Ok(sig)
    }

    /// Reads the body.
    ///
    /// # Errors
    ///
    /// If it is malformed.
    pub fn try_from_reader<B: BufRead>(packet_header: PacketHeader, input: B) -> Result<Self> {
        parse_body(input, |r| Self::parse(packet_header, r, false))
    }

    pub(crate) fn parse(
        packet_header: PacketHeader,
        r: &mut Reader,
        is_embedded: bool,
    ) -> Result<Self> {
        let version = SignatureVersion::from(r.u8("signature version")?);
        let hv = packet_header.version();
        Ok(match version {
            SignatureVersion::V2 | SignatureVersion::V3 => {
                r.expect(&[5], "v3 hashed length")?;
                let typ = SignatureType::from(r.u8("signature type")?);
                let created = Timestamp::from_secs(r.be_u32("creation time")?);
                let issuer = KeyId::new(r.array("issuer")?);
                let pub_alg = PublicKeyAlgorithm::from(r.u8("algorithm")?);
                let hash_alg = HashAlgorithm::from(r.u8("hash")?);
                let ls_hash = r.array("signed hash value")?;
                let sig = signature_value(pub_alg, version, r)?;
                let config = if version == SignatureVersion::V2 {
                    SignatureConfig::v2(typ, pub_alg, hash_alg, created, issuer)
                } else {
                    SignatureConfig::v3(typ, pub_alg, hash_alg, created, issuer)
                };
                Self::known(packet_header, config, ls_hash, sig)
            }
            SignatureVersion::V4 | SignatureVersion::V5 | SignatureVersion::V6 => {
                let typ = SignatureType::from(r.u8("signature type")?);
                if is_embedded {
                    ensure!(
                        typ == SignatureType::KeyBinding,
                        "Illegal signature type {typ:?} in embedded signature"
                    );
                }
                let pub_alg = PublicKeyAlgorithm::from(r.u8("algorithm")?);
                let hash_alg = HashAlgorithm::from(r.u8("hash")?);
                let area = |r: &mut Reader| -> Result<Vec<Subpacket>> {
                    let len = if version == SignatureVersion::V6 {
                        usize::try_from(r.be_u32("subpacket area length")?)?
                    } else {
                        usize::from(r.be_u16("subpacket area length")?)
                    };
                    subpacket::parse_area(
                        Reader::new(r.take(len, "subpacket area")?),
                        hv,
                        is_embedded,
                    )
                };
                let hashed = area(r)?;
                let unhashed = area(r)?;
                let ls_hash = r.array("signed hash value")?;
                let version_specific = match version {
                    SignatureVersion::V6 => {
                        let salt = r.u8_prefixed("salt")?;
                        ensure!(
                            hash_alg.salt_len() == Some(salt.len()),
                            "Illegal salt length {} found for {hash_alg:?}",
                            salt.len()
                        );
                        SignatureVersionSpecific::V6 {
                            salt: salt.to_vec(),
                        }
                    }
                    SignatureVersion::V5 => SignatureVersionSpecific::V5,
                    _ => SignatureVersionSpecific::V4,
                };
                let sig = signature_value(pub_alg, version, r)?;
                let config = SignatureConfig {
                    typ,
                    pub_alg,
                    hash_alg,
                    unhashed_subpackets: unhashed,
                    hashed_subpackets: hashed,
                    version_specific,
                };
                Self::known(packet_header, config, ls_hash, sig)
            }
            SignatureVersion::Other(_) => Self::unknown(packet_header, version, r.rest()),
        })
    }

    /// The config, unless the version is unknown.
    #[must_use]
    pub const fn config(&self) -> Option<&SignatureConfig> {
        match &self.inner {
            InnerSignature::Known { config, .. } => Some(config),
            InnerSignature::Unknown { .. } => None,
        }
    }

    /// Appends an unhashed subpacket.
    ///
    /// # Errors
    ///
    /// For unknown versions, or headers without a fixed length.
    pub fn unhashed_subpacket_push(&mut self, subpacket: Subpacket) -> Result<()> {
        let len = self.config().map_or(0, |c| c.unhashed_subpackets.len());
        self.unhashed_subpacket_insert(len, subpacket)
    }

    /// Inserts an unhashed subpacket at `index`.
    ///
    /// # Errors
    ///
    /// For unknown versions, headers without a fixed length, or an index
    /// out of range.
    pub fn unhashed_subpacket_insert(&mut self, index: usize, subpacket: Subpacket) -> Result<()> {
        self.edit_unhashed(|area| {
            ensure!(
                index <= area.len(),
                "Index {index} is larger than the unhashed subpacket area"
            );
            area.insert(index, subpacket);
            Ok(())
        })
    }

    /// Removes the unhashed subpacket at `index`.
    ///
    /// # Errors
    ///
    /// For unknown versions, headers without a fixed length, or an index
    /// out of range.
    pub fn unhashed_subpacket_remove(&mut self, index: usize) -> Result<Subpacket> {
        let mut removed = None;
        self.edit_unhashed(|area| {
            ensure!(
                index < area.len(),
                "Index {index} is not contained in the unhashed subpacket area"
            );
            removed = Some(area.remove(index));
            Ok(())
        })?;
        removed.ok_or_else(|| format_err!("no subpacket removed"))
    }

    fn edit_unhashed(
        &mut self,
        edit: impl FnOnce(&mut Vec<Subpacket>) -> Result<()>,
    ) -> Result<()> {
        let InnerSignature::Known { config, .. } = &mut self.inner else {
            bail!("Unknown Signature type, can't modify subpackets");
        };
        ensure!(
            matches!(
                self.packet_header.packet_length(),
                crate::types::PacketLength::Fixed(_)
            ),
            "Unexpected PacketLength encoding {:?}, can't modify the unhashed area",
            self.packet_header.packet_length()
        );
        edit(&mut config.unhashed_subpackets)?;
        self.packet_header = self.packet_header.with_len(self.write_len())?;
        Ok(())
    }

    /// Sorts the unhashed subpackets.
    pub fn unhashed_subpackets_sort_by<F: FnMut(&Subpacket, &Subpacket) -> Ordering>(
        &mut self,
        compare: F,
    ) {
        if let InnerSignature::Known { config, .. } = &mut self.inner {
            config.unhashed_subpackets.sort_by(compare);
        }
    }

    /// The version.
    #[must_use]
    pub fn version(&self) -> SignatureVersion {
        match &self.inner {
            InnerSignature::Known { config, .. } => config.version(),
            InnerSignature::Unknown { version, .. } => *version,
        }
    }

    /// The type.
    #[must_use]
    pub fn typ(&self) -> Option<SignatureType> {
        self.config().map(SignatureConfig::typ)
    }

    /// The hash.
    #[must_use]
    pub fn hash_alg(&self) -> Option<HashAlgorithm> {
        self.config().map(|c| c.hash_alg)
    }

    /// The signature value.
    #[must_use]
    pub const fn signature(&self) -> Option<&SignatureBytes> {
        match &self.inner {
            InnerSignature::Known { signature, .. } => Some(signature),
            InnerSignature::Unknown { .. } => None,
        }
    }

    /// The left 16 bits of the signed digest.
    #[must_use]
    pub const fn signed_hash_value(&self) -> Option<[u8; 2]> {
        match &self.inner {
            InnerSignature::Known {
                signed_hash_value, ..
            } => Some(*signed_hash_value),
            InnerSignature::Unknown { .. } => None,
        }
    }

    fn match_identity<K: KeyDetails + ?Sized>(&self, key: &K) -> bool {
        let ids = self.issuer_key_id();
        let fps = self.issuer_fingerprint();
        if ids.is_empty() && fps.is_empty() {
            return true;
        }
        ids.iter().any(|&id| *id == key.legacy_key_id())
            || fps.iter().any(|&fp| *fp == key.fingerprint())
    }

    pub(crate) fn check_signature_key_version_alignment<K: KeyDetails + ?Sized>(
        key: &K,
        config: &SignatureConfig,
    ) -> Result<()> {
        for (key_version, sig_version) in [
            (KeyVersion::V5, SignatureVersion::V5),
            (KeyVersion::V6, SignatureVersion::V6),
        ] {
            ensure!(
                (key.version() == key_version) == (config.version() == sig_version),
                "{:?} signature by a {:?} key is not allowed",
                config.version(),
                key.version()
            );
        }
        Ok(())
    }

    /// The least digest RFC 9580 §5.2.3.3 to §5.2.3.5 and RFC 9980 §5.3 and
    /// §6.1 allow.
    pub(crate) fn check_signature_hash_strength(config: &SignatureConfig) -> Result<()> {
        use PublicKeyAlgorithm as A;
        let least = match config.pub_alg {
            A::Ed448 => 64,
            A::Ed25519 | A::EdDSALegacy => 32,
            alg if alg.is_pqc() => 32,
            _ => return Ok(()),
        };
        ensure!(
            config.hash_alg.digest_size().is_some_and(|n| n >= least),
            "{:?} signatures must use hash algorithms with digest size >= {} bits, {} is insufficient",
            config.pub_alg,
            least.saturating_mul(8),
            config.hash_alg
        );
        Ok(())
    }

    fn known_parts(&self) -> Result<(&SignatureConfig, &[u8; 2], &SignatureBytes)> {
        match &self.inner {
            InnerSignature::Known {
                config,
                signed_hash_value,
                signature,
            } => Ok((config, signed_hash_value, signature)),
            InnerSignature::Unknown { version, .. } => {
                Err(unsupported_err!("signature version {version:?}"))
            }
        }
    }

    /// Starts verifying: the checks every type shares, then the salted
    /// hasher.
    fn begin<V: KeyDetails + ?Sized>(
        &self,
        signer: &V,
        issuer_check: bool,
    ) -> Result<(&SignatureConfig, Hasher)> {
        let (config, _, _) = self.known_parts()?;
        Self::check_signature_key_version_alignment(signer, config)?;
        Self::check_signature_hash_strength(config)?;
        if issuer_check {
            ensure!(
                self.match_identity(signer),
                "No matching issuer_key_id or issuer_fingerprint for Key ID: {:?}",
                signer.legacy_key_id()
            );
        }
        if let SignatureVersionSpecific::V6 { salt } = &config.version_specific {
            ensure!(
                config.hash_alg.salt_len() == Some(salt.len()),
                "Illegal salt length {} for a V6 Signature using {:?}",
                salt.len(),
                config.hash_alg
            );
        }
        Ok((config, config.salted_hasher()?))
    }

    fn finish(
        &self,
        signer: &impl VerifyingKey,
        mut hasher: Hasher,
        literal: V5Literal<'_>,
    ) -> Result<()> {
        let (config, signed_hash_value, signature) = self.known_parts()?;
        let len = config.hash_signature_data(&mut hasher)?;
        config.hash_v5_literal(&mut hasher, literal)?;
        hasher.update(&config.trailer(len)?);
        let hash = hasher.finish()?;
        ensure!(
            hash.get(..2) == Some(signed_hash_value.as_slice()),
            "invalid signed hash value"
        );
        signer.verify(config.hash_alg, &hash, signature)
    }

    /// Verifies this binary or text document signature over `data`.
    ///
    /// # Errors
    ///
    /// Unless it verifies.
    pub fn verify<R: Read>(&self, key: &impl VerifyingKey, data: R) -> Result<()> {
        self.verify_document(key, data, V5Literal::Detached)
    }

    pub(crate) fn verify_document<R: Read>(
        &self,
        key: &impl VerifyingKey,
        data: R,
        literal: V5Literal<'_>,
    ) -> Result<()> {
        let (config, mut hasher) = self.begin(key, true)?;
        ensure!(
            matches!(config.typ, SignatureType::Binary | SignatureType::Text),
            "verify: unacceptable signature type {:?}",
            config.typ
        );
        if config.typ == SignatureType::Text {
            config.hash_data_to_sign(&mut hasher, NormalizedReader::new(data, LineBreak::Crlf))?;
        } else {
            config.hash_data_to_sign(&mut hasher, data)?;
        }
        self.finish(key, hasher, literal)
    }

    /// Verifies this standalone or timestamp signature, which covers only
    /// its own subpackets. Not in rPGP.
    ///
    /// # Errors
    ///
    /// Unless it verifies.
    pub fn verify_standalone(&self, key: &impl VerifyingKey) -> Result<()> {
        let (config, hasher) = self.begin(key, true)?;
        config.check_standalone()?;
        self.finish(key, hasher, V5Literal::Detached)
    }

    /// Verifies this third-party confirmation of the signature `target`,
    /// whose own validity it does not check. Not in rPGP.
    ///
    /// # Errors
    ///
    /// Unless it verifies.
    pub fn verify_confirmation(&self, key: &impl VerifyingKey, target: &Self) -> Result<()> {
        let (config, mut hasher) = self.begin(key, true)?;
        ensure!(
            config.typ == SignatureType::ThirdParty,
            "signature type must be a third-party confirmation"
        );
        target.hash_as_target(&mut hasher)?;
        self.finish(key, hasher, V5Literal::Detached)
    }

    /// Hashes this signature for a confirmation (RFC 9580 §5.2.4), without
    /// its unhashed subpackets.
    fn hash_as_target(&self, hasher: &mut Hasher) -> Result<()> {
        self.known_parts()?;
        let mut target = self.clone();
        if let InnerSignature::Known { config, .. } = &mut target.inner {
            config.unhashed_subpackets.clear();
        }
        let body = target.to_bytes()?;
        hasher.update(&[0x88]);
        hasher.update(&u32::try_from(body.len())?.to_be_bytes());
        hasher.update(&body);
        Ok(())
    }

    /// Verifies this self-certification of `id` (tagged `tag`) on `key`.
    ///
    /// # Errors
    ///
    /// Unless it verifies.
    pub fn verify_certification<V>(&self, key: &V, tag: Tag, id: &impl Serialize) -> Result<()>
    where
        V: VerifyingKey + Serialize,
    {
        self.verify_third_party_certification(key, key, tag, id)
    }

    /// Verifies this certification by `signer` of `id` on `subject`.
    ///
    /// # Errors
    ///
    /// Unless it verifies.
    pub fn verify_third_party_certification<V, K>(
        &self,
        subject: &K,
        signer: &V,
        tag: Tag,
        id: &impl Serialize,
    ) -> Result<()>
    where
        V: VerifyingKey + Serialize,
        K: KeyDetails + Serialize,
    {
        let (config, mut hasher) = self.begin(signer, true)?;
        ensure!(
            config.is_certification(),
            "Expected certification signature or certificate revocation signature"
        );
        serialize_for_hashing(subject, &mut hasher)?;
        config::hash_id(&mut hasher, config.version(), tag, id)?;
        self.finish(signer, hasher, V5Literal::Detached)
    }

    /// Verifies this subkey binding or revocation by the primary `signer`
    /// of `subject`.
    ///
    /// # Errors
    ///
    /// Unless it verifies.
    pub fn verify_subkey_binding<V, K>(&self, signer: &V, subject: &K) -> Result<()>
    where
        V: VerifyingKey + Serialize,
        K: KeyDetails + Serialize,
    {
        let (config, mut hasher) = self.begin(signer, false)?;
        ensure!(
            matches!(
                config.typ,
                SignatureType::SubkeyBinding | SignatureType::SubkeyRevocation
            ),
            "Expected subkey binding or revocation signature"
        );
        serialize_for_hashing(signer, &mut hasher)?;
        serialize_for_hashing(subject, &mut hasher)?;
        self.finish(signer, hasher, V5Literal::Detached)
    }

    /// Verifies this primary key binding by the subkey `signer` of its
    /// primary `subject`.
    ///
    /// # Errors
    ///
    /// Unless it verifies.
    pub fn verify_primary_key_binding<V, K>(&self, signer: &V, subject: &K) -> Result<()>
    where
        V: VerifyingKey + Serialize,
        K: KeyDetails + Serialize,
    {
        let (config, mut hasher) = self.begin(signer, false)?;
        ensure!(
            config.typ == SignatureType::KeyBinding,
            "Expected primary key binding signature"
        );
        serialize_for_hashing(subject, &mut hasher)?;
        serialize_for_hashing(signer, &mut hasher)?;
        self.finish(signer, hasher, V5Literal::Detached)
    }

    /// Verifies this direct key signature or revocation by `key` on itself.
    ///
    /// # Errors
    ///
    /// Unless it verifies.
    pub fn verify_key<V: VerifyingKey + Serialize>(&self, key: &V) -> Result<()> {
        self.verify_key_third_party(key, key)
    }

    /// Verifies this direct key signature or revocation by `signer` on
    /// `subject`.
    ///
    /// # Errors
    ///
    /// Unless it verifies.
    pub fn verify_key_third_party<V, K>(&self, subject: &K, signer: &V) -> Result<()>
    where
        V: VerifyingKey + Serialize,
        K: KeyDetails + Serialize,
    {
        let (config, mut hasher) = self.begin(signer, true)?;
        ensure!(
            matches!(
                config.typ,
                SignatureType::Key | SignatureType::KeyRevocation
            ),
            "Expected direct key signature or key revocation signature"
        );
        serialize_for_hashing(subject, &mut hasher)?;
        self.finish(signer, hasher, V5Literal::Detached)
    }

    /// Whether this is a certification or its revocation.
    #[must_use]
    pub fn is_certification(&self) -> bool {
        self.config().is_some_and(SignatureConfig::is_certification)
    }

    fn hashed<'a, T>(&'a self, f: impl Fn(&'a SubpacketData) -> Option<T>) -> Option<T> {
        self.config()?.hashed_subpackets().find_map(|p| f(&p.data))
    }

    /// The key's validity period.
    #[must_use]
    pub fn key_expiration_time(&self) -> Option<Duration> {
        self.hashed(|d| match d {
            SubpacketData::KeyExpirationTime(t) => Some(*t),
            _ => None,
        })
    }

    pub(crate) fn current_at(&self, at: Timestamp) -> bool {
        self.created()
            .is_some_and(|start| start.valid_at(self.signature_expiration_time(), at))
    }

    /// The signature's validity period.
    #[must_use]
    pub fn signature_expiration_time(&self) -> Option<Duration> {
        self.hashed(|d| match d {
            SubpacketData::SignatureExpirationTime(t) => Some(*t),
            _ => None,
        })
    }

    /// The creation time.
    #[must_use]
    pub fn created(&self) -> Option<Timestamp> {
        self.config().and_then(SignatureConfig::created)
    }

    /// The issuer key IDs.
    #[must_use]
    pub fn issuer_key_id(&self) -> Vec<&KeyId> {
        self.config()
            .map(SignatureConfig::issuer_key_id)
            .unwrap_or_default()
    }

    /// The issuer fingerprints.
    #[must_use]
    pub fn issuer_fingerprint(&self) -> Vec<&Fingerprint> {
        self.config()
            .map(SignatureConfig::issuer_fingerprint)
            .unwrap_or_default()
    }

    /// The preferred ciphers.
    #[must_use]
    pub fn preferred_symmetric_algs(&self) -> &[SymmetricKeyAlgorithm] {
        self.hashed(|d| match d {
            SubpacketData::PreferredSymmetricAlgorithms(a) => Some(a.as_slice()),
            _ => None,
        })
        .unwrap_or_default()
    }

    /// The preferred AEAD ciphersuites.
    #[must_use]
    pub fn preferred_aead_algs(&self) -> &[(SymmetricKeyAlgorithm, AeadAlgorithm)] {
        self.hashed(|d| match d {
            SubpacketData::PreferredAeadAlgorithms(a) => Some(a.as_slice()),
            _ => None,
        })
        .unwrap_or_default()
    }

    /// The preferred hashes.
    #[must_use]
    pub fn preferred_hash_algs(&self) -> &[HashAlgorithm] {
        self.hashed(|d| match d {
            SubpacketData::PreferredHashAlgorithms(a) => Some(a.as_slice()),
            _ => None,
        })
        .unwrap_or_default()
    }

    /// The preferred compression algorithms.
    #[must_use]
    pub fn preferred_compression_algs(&self) -> &[CompressionAlgorithm] {
        self.hashed(|d| match d {
            SubpacketData::PreferredCompressionAlgorithms(a) => Some(a.as_slice()),
            _ => None,
        })
        .unwrap_or_default()
    }

    /// The key server preferences.
    #[must_use]
    pub fn key_server_prefs(&self) -> &[u8] {
        self.hashed(|d| match d {
            SubpacketData::KeyServerPreferences(p) => Some(p.as_slice()),
            _ => None,
        })
        .unwrap_or_default()
    }

    /// The key flags, or none set.
    #[must_use]
    pub fn key_flags(&self) -> KeyFlags {
        self.hashed(|d| match d {
            SubpacketData::KeyFlags(f) => Some(f.clone()),
            _ => None,
        })
        .unwrap_or_default()
    }

    /// The features.
    #[must_use]
    pub fn features(&self) -> Option<&Features> {
        self.hashed(|d| match d {
            SubpacketData::Features(f) => Some(f),
            _ => None,
        })
    }

    /// The revocation reason code.
    #[must_use]
    pub fn revocation_reason_code(&self) -> Option<&RevocationCode> {
        self.hashed(|d| match d {
            SubpacketData::RevocationReason(code, _) => Some(code),
            _ => None,
        })
    }

    /// The revocation reason text.
    #[must_use]
    pub fn revocation_reason_string(&self) -> Option<&Bytes> {
        self.hashed(|d| match d {
            SubpacketData::RevocationReason(_, reason) => Some(reason),
            _ => None,
        })
    }

    /// Whether the User ID is marked primary.
    #[must_use]
    pub fn is_primary(&self) -> bool {
        self.hashed(|d| match d {
            SubpacketData::IsPrimary(b) => Some(*b),
            _ => None,
        })
        .unwrap_or(false)
    }

    /// Whether the signature may be revoked.
    #[must_use]
    pub fn is_revocable(&self) -> bool {
        self.hashed(|d| match d {
            SubpacketData::Revocable(b) => Some(*b),
            _ => None,
        })
        .unwrap_or(true)
    }

    /// The embedded signature, hashed first.
    #[must_use]
    pub fn embedded_signature(&self) -> Option<&Self> {
        let config = self.config()?;
        config
            .hashed_subpackets()
            .chain(config.unhashed_subpackets())
            .find_map(|p| match &p.data {
                SubpacketData::EmbeddedSignature(sig) => Some(&**sig),
                _ => None,
            })
    }

    /// The preferred key server.
    #[must_use]
    pub fn preferred_key_server(&self) -> Option<&str> {
        self.hashed(|d| match d {
            SubpacketData::PreferredKeyServer(s) => Some(s.as_str()),
            _ => None,
        })
    }

    /// The notations.
    #[must_use]
    pub fn notations(&self) -> Vec<&Notation> {
        self.config()
            .map(|c| {
                c.hashed_subpackets()
                    .filter_map(|p| match &p.data {
                        SubpacketData::Notation(n) => Some(n),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The designated revoker.
    #[must_use]
    pub fn revocation_key(&self) -> Option<&RevocationKey> {
        self.hashed(|d| match d {
            SubpacketData::RevocationKey(k) => Some(k),
            _ => None,
        })
    }

    /// The signer's User ID.
    #[must_use]
    pub fn signers_userid(&self) -> Option<&Bytes> {
        self.hashed(|d| match d {
            SubpacketData::SignersUserID(id) => Some(id),
            _ => None,
        })
    }

    /// The policy URI.
    #[must_use]
    pub fn policy_uri(&self) -> Option<&str> {
        self.hashed(|d| match d {
            SubpacketData::PolicyURI(s) => Some(s.as_str()),
            _ => None,
        })
    }

    /// The trust depth and amount.
    #[must_use]
    pub fn trust_signature(&self) -> Option<(u8, u8)> {
        self.hashed(|d| match d {
            SubpacketData::TrustSignature(depth, amount) => Some((*depth, *amount)),
            _ => None,
        })
    }

    /// The regular expression.
    #[must_use]
    pub fn regular_expression(&self) -> Option<&Bytes> {
        self.hashed(|d| match d {
            SubpacketData::RegularExpression(r) => Some(r),
            _ => None,
        })
    }

    /// Whether the certification may be exported.
    #[must_use]
    pub fn exportable_certification(&self) -> bool {
        self.hashed(|d| match d {
            SubpacketData::ExportableCertification(b) => Some(*b),
            _ => None,
        })
        .unwrap_or(true)
    }
}

/// The signature value of `alg`.
fn signature_value(
    alg: PublicKeyAlgorithm,
    version: SignatureVersion,
    r: &mut Reader,
) -> Result<SignatureBytes> {
    use PublicKeyAlgorithm as A;
    Ok(match alg {
        A::RSA
        | A::RSASign
        | A::Private100
        | A::Private101
        | A::Private102
        | A::Private103
        | A::Private104
        | A::Private105
        | A::Private106
        | A::Private107
        | A::Private108
        | A::Private109
        | A::Private110 => SignatureBytes::Mpis(vec![Mpi::parse(r)?]),
        A::DSA | A::ECDSA | A::Elgamal => {
            SignatureBytes::Mpis(vec![Mpi::parse(r)?, Mpi::parse(r)?])
        }
        A::EdDSALegacy => {
            let sos = version == SignatureVersion::V5;
            SignatureBytes::Mpis(vec![
                Mpi::parse_with_sos(r, sos)?,
                Mpi::parse_with_sos(r, sos)?,
            ])
        }
        A::Ed25519 => SignatureBytes::Native(r.take(64, "Ed25519 signature")?),
        A::ElgamalEncrypt => bail!("invalid signature algorithm, encryption only elgamal"),
        a if a.can_encrypt() && !a.can_sign() => {
            bail!("invalid signature algorithm {a:?}, encryption only")
        }
        _ => SignatureBytes::Native(r.rest()),
    })
}

impl Serialize for Signature {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        w.write_all(&[self.version().into()])?;
        match &self.inner {
            InnerSignature::Known {
                config,
                signed_hash_value,
                signature,
            } => {
                if matches!(
                    config.version(),
                    SignatureVersion::V2 | SignatureVersion::V3
                ) {
                    config.to_writer_v3(w)?;
                } else {
                    config.to_writer_v4_v6(w)?;
                }
                w.write_all(signed_hash_value)?;
                if let SignatureVersionSpecific::V6 { salt } = &config.version_specific {
                    crate::util::write_u8_prefixed(w, salt)?;
                }
                signature.to_writer(w)
            }
            InnerSignature::Unknown { data, .. } => Ok(w.write_all(data)?),
        }
    }

    fn write_len(&self) -> usize {
        let body = match &self.inner {
            InnerSignature::Known {
                config, signature, ..
            } => {
                let fields = match &config.version_specific {
                    SignatureVersionSpecific::V2 { .. } | SignatureVersionSpecific::V3 { .. } => 19,
                    SignatureVersionSpecific::V6 { salt } => config
                        .write_len_v4_v6()
                        .saturating_add(salt.len())
                        .saturating_add(1),
                    _ => config.write_len_v4_v6(),
                };
                fields
                    .saturating_add(2)
                    .saturating_add(signature.write_len())
            }
            InnerSignature::Unknown { data, .. } => data.len(),
        };
        body.saturating_add(1)
    }
}

impl PacketTrait for Signature {
    fn packet_header(&self) -> &PacketHeader {
        &self.packet_header
    }
}

/// Hashes a key packet body behind its RFC 9580 §5.2.4 prefix.
pub(crate) fn serialize_for_hashing<K: KeyDetails + Serialize + ?Sized>(
    key: &K,
    hasher: &mut Hasher,
) -> Result<()> {
    let body = key.to_bytes()?;
    match key.version() {
        KeyVersion::V2 | KeyVersion::V3 | KeyVersion::V4 => {
            hasher.update(&[0x99]);
            hasher.update(&u16::try_from(body.len())?.to_be_bytes());
        }
        KeyVersion::V5 | KeyVersion::V6 => {
            hasher.update(&[if key.version() == KeyVersion::V5 {
                0x9a
            } else {
                0x9b
            }]);
            hasher.update(&u32::try_from(body.len())?.to_be_bytes());
        }
        KeyVersion::Other(v) => bail!("key version {v}"),
    }
    hasher.update(&body);
    Ok(())
}

/// A config by `signer` with the creation time and issuer subpackets
/// rPGP adds.
pub(crate) fn config_for<R, S>(rng: R, signer: &S, typ: SignatureType) -> Result<SignatureConfig>
where
    R: rand_core::CryptoRng + rand_core::RngCore,
    S: SigningKey + ?Sized,
{
    let mut config = SignatureConfig::matching(rng, signer, typ, signer.hash_alg())?;
    config.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now()))?,
        Subpacket::regular(SubpacketData::IssuerFingerprint(signer.fingerprint()))?,
    ];
    if signer.version() <= KeyVersion::V4 {
        config.unhashed_subpackets = vec![Subpacket::regular(SubpacketData::IssuerKeyId(
            signer.legacy_key_id(),
        ))?];
    }
    Ok(config)
}

/// A certification of `id` on `subject` by `signer`.
pub(crate) fn certify<R, S, K>(
    rng: R,
    signer: &S,
    signer_pw: &Password,
    subject: &K,
    typ: SignatureType,
    tag: Tag,
    id: &impl Serialize,
) -> Result<Signature>
where
    R: rand_core::CryptoRng + rand_core::RngCore,
    S: SigningKey,
    K: KeyDetails + Serialize,
{
    config_for(rng, signer, typ)?
        .sign_certification_third_party(signer, signer_pw, subject, tag, id)
}

/// A subkey binding of `subkey` by the primary `primary_sec`.
#[allow(clippy::too_many_arguments, reason = "the fields of one signature")]
pub(crate) fn bind_subkey<R, S, K, B>(
    rng: R,
    primary_sec: &S,
    primary_pub: &K,
    key_pw: &Password,
    keyflags: KeyFlags,
    expiration: Option<Duration>,
    embedded: Option<Signature>,
    subkey: &B,
) -> Result<Signature>
where
    R: rand_core::CryptoRng + rand_core::RngCore,
    S: SigningKey,
    K: KeyDetails + Serialize,
    B: KeyDetails + Serialize,
{
    let mut config = config_for(rng, primary_sec, SignatureType::SubkeyBinding)?;
    config
        .hashed_subpackets
        .insert(1, Subpacket::regular(SubpacketData::KeyFlags(keyflags))?);
    if let Some(expiration) = expiration {
        config
            .hashed_subpackets
            .push(Subpacket::regular(SubpacketData::KeyExpirationTime(
                expiration,
            ))?);
    }
    if let Some(embedded) = embedded {
        config
            .hashed_subpackets
            .push(Subpacket::regular(SubpacketData::EmbeddedSignature(
                Box::new(embedded),
            ))?);
    }
    config.sign_subkey_binding(primary_sec, primary_pub, key_pw, subkey)
}

/// The primary key binding of `primary_pub` by `subkey_sec`, the secret
/// half of `subkey_pub`.
pub(crate) fn bind_primary<R, S, P, K>(
    rng: R,
    subkey_sec: &S,
    subkey_pub: &P,
    key_pw: &Password,
    primary_pub: &K,
) -> Result<Signature>
where
    R: rand_core::CryptoRng + rand_core::RngCore,
    S: SigningKey,
    P: KeyDetails + Serialize,
    K: KeyDetails + Serialize,
{
    config_for(rng, subkey_sec, SignatureType::KeyBinding)?.sign_primary_key_binding(
        subkey_sec,
        subkey_pub,
        key_pw,
        primary_pub,
    )
}
