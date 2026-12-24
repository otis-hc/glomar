//! What a signature commits to, and how it is hashed (RFC 9580 §5.2.4).

use std::io::{Read, Write};

use glomar::zeroize::Zeroizing;

use super::{
    Signature, SignatureType, SignatureVersion, Subpacket, SubpacketData, SubpacketType,
    serialize_for_hashing,
};
use crate::crypto::hash::{HashAlgorithm, Hasher};
use crate::crypto::public_key::PublicKeyAlgorithm;
use crate::errors::Result;
use crate::packet::LiteralDataHeader;
use crate::ser::Serialize;
use crate::types::{
    Fingerprint, KeyDetails, KeyId, KeyVersion, Password, SigningKey, Tag, Timestamp,
};
use crate::util::{write_be_u16, write_be_u32, write_u8};

/// A signature's parameters and subpackets: everything but the value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureConfig {
    /// The type.
    pub typ: SignatureType,
    /// The signing algorithm.
    pub pub_alg: PublicKeyAlgorithm,
    /// The hash.
    pub hash_alg: HashAlgorithm,
    /// The unhashed subpackets.
    pub unhashed_subpackets: Vec<Subpacket>,
    /// The hashed subpackets.
    pub hashed_subpackets: Vec<Subpacket>,
    /// The version and its own fields.
    pub version_specific: SignatureVersionSpecific,
}

/// The fields of one signature version.
#[derive(Clone, PartialEq, Eq)]
pub enum SignatureVersionSpecific {
    /// Version 2.
    V2 {
        /// The creation time.
        created: Timestamp,
        /// The issuer.
        issuer_key_id: KeyId,
    },
    /// Version 3.
    V3 {
        /// The creation time.
        created: Timestamp,
        /// The issuer.
        issuer_key_id: KeyId,
    },
    /// Version 4.
    V4,
    /// LibrePGP's version 5 (draft-koch-librepgp-05 §5.2.3).
    V5,
    /// Version 6.
    V6 {
        /// The salt.
        salt: Vec<u8>,
    },
}

impl std::fmt::Debug for SignatureVersionSpecific {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::V2 {
                created,
                issuer_key_id,
            } => f
                .debug_struct("V2")
                .field("created", created)
                .field("issuer_key_id", issuer_key_id)
                .finish(),
            Self::V3 {
                created,
                issuer_key_id,
            } => f
                .debug_struct("V3")
                .field("created", created)
                .field("issuer_key_id", issuer_key_id)
                .finish(),
            Self::V4 => f.write_str("V4"),
            Self::V5 => f.write_str("V5"),
            Self::V6 { salt } => f
                .debug_struct("V6")
                .field("salt", &crate::util::hex(salt))
                .finish(),
        }
    }
}

impl From<&SignatureVersionSpecific> for SignatureVersion {
    fn from(value: &SignatureVersionSpecific) -> Self {
        match value {
            SignatureVersionSpecific::V2 { .. } => Self::V2,
            SignatureVersionSpecific::V3 { .. } => Self::V3,
            SignatureVersionSpecific::V4 => Self::V4,
            SignatureVersionSpecific::V5 => Self::V5,
            SignatureVersionSpecific::V6 { .. } => Self::V6,
        }
    }
}

/// The literal metadata a v5 document signature hashes; a detached or
/// cleartext signature hashes zeros in its place (draft-koch-librepgp-05
/// §5.2.4).
#[derive(Debug, Clone, Copy)]
pub(crate) enum V5Literal<'a> {
    Detached,
    Cleartext,
    Header(&'a LiteralDataHeader),
}

impl SignatureConfig {
    /// A config of the signature version matching `key`'s version, with
    /// `key`'s default hash; v6 configs get a salt from `rng`.
    ///
    /// # Errors
    ///
    /// For v2 and v3 keys.
    pub fn from_key<R: rand_core::CryptoRng + rand_core::RngCore, S: SigningKey>(
        rng: R,
        key: &S,
        typ: SignatureType,
    ) -> Result<Self> {
        Self::matching(rng, key, typ, key.hash_alg())
    }

    /// A config of the signature version matching `key`'s version.
    pub(crate) fn matching<R, S>(
        rng: R,
        key: &S,
        typ: SignatureType,
        hash_alg: HashAlgorithm,
    ) -> Result<Self>
    where
        R: rand_core::CryptoRng + rand_core::RngCore,
        S: SigningKey + ?Sized,
    {
        match key.version() {
            KeyVersion::V4 => Ok(Self::v4(typ, key.algorithm(), hash_alg)),
            KeyVersion::V5 => Ok(Self::v5(typ, key.algorithm(), hash_alg)),
            KeyVersion::V6 => Self::v6(rng, typ, key.algorithm(), hash_alg),
            v => Err(unsupported_err!("unsupported key version: {v:?}")),
        }
    }

    /// A v2 config.
    #[must_use]
    pub const fn v2(
        typ: SignatureType,
        pub_alg: PublicKeyAlgorithm,
        hash_alg: HashAlgorithm,
        created: Timestamp,
        issuer_key_id: KeyId,
    ) -> Self {
        Self::with(
            typ,
            pub_alg,
            hash_alg,
            SignatureVersionSpecific::V2 {
                created,
                issuer_key_id,
            },
        )
    }

    /// A v3 config.
    #[must_use]
    pub const fn v3(
        typ: SignatureType,
        pub_alg: PublicKeyAlgorithm,
        hash_alg: HashAlgorithm,
        created: Timestamp,
        issuer_key_id: KeyId,
    ) -> Self {
        Self::with(
            typ,
            pub_alg,
            hash_alg,
            SignatureVersionSpecific::V3 {
                created,
                issuer_key_id,
            },
        )
    }

    /// A v4 config without subpackets.
    #[must_use]
    pub const fn v4(
        typ: SignatureType,
        pub_alg: PublicKeyAlgorithm,
        hash_alg: HashAlgorithm,
    ) -> Self {
        Self::with(typ, pub_alg, hash_alg, SignatureVersionSpecific::V4)
    }

    /// A v5 config without subpackets, for GnuPG's v5 keys.
    #[must_use]
    pub const fn v5(
        typ: SignatureType,
        pub_alg: PublicKeyAlgorithm,
        hash_alg: HashAlgorithm,
    ) -> Self {
        Self::with(typ, pub_alg, hash_alg, SignatureVersionSpecific::V5)
    }

    /// A v6 config with a fresh salt from `rng`.
    ///
    /// # Errors
    ///
    /// If `hash_alg` has no v6 salt length.
    pub fn v6<R: rand_core::CryptoRng + rand_core::RngCore>(
        mut rng: R,
        typ: SignatureType,
        pub_alg: PublicKeyAlgorithm,
        hash_alg: HashAlgorithm,
    ) -> Result<Self> {
        let len = hash_alg.salt_len().ok_or_else(|| {
            format_err!("Unknown v6 signature salt length for hash algorithm {hash_alg:?}")
        })?;
        let mut salt = vec![0; len];
        rng.fill_bytes(&mut salt);
        Ok(Self::v6_with_salt(typ, pub_alg, hash_alg, salt))
    }

    /// A v6 config with `salt`.
    #[must_use]
    pub const fn v6_with_salt(
        typ: SignatureType,
        pub_alg: PublicKeyAlgorithm,
        hash_alg: HashAlgorithm,
        salt: Vec<u8>,
    ) -> Self {
        Self::with(
            typ,
            pub_alg,
            hash_alg,
            SignatureVersionSpecific::V6 { salt },
        )
    }

    const fn with(
        typ: SignatureType,
        pub_alg: PublicKeyAlgorithm,
        hash_alg: HashAlgorithm,
        version_specific: SignatureVersionSpecific,
    ) -> Self {
        Self {
            typ,
            pub_alg,
            hash_alg,
            unhashed_subpackets: Vec::new(),
            hashed_subpackets: Vec::new(),
            version_specific,
        }
    }

    /// The version.
    #[must_use]
    pub fn version(&self) -> SignatureVersion {
        (&self.version_specific).into()
    }

    /// The type.
    #[must_use]
    pub const fn typ(&self) -> SignatureType {
        self.typ
    }

    /// Signs `data` with `key`.
    ///
    /// # Errors
    ///
    /// If reading or signing fails.
    pub fn sign<R: Read>(
        self,
        key: &impl SigningKey,
        key_pw: &Password,
        mut data: R,
    ) -> Result<Signature> {
        let mut hasher = self.into_hasher()?;
        std::io::copy(&mut data, &mut hasher)?;
        hasher.sign(key, key_pw)
    }

    /// A hasher to write the signed data into.
    ///
    /// # Errors
    ///
    /// For an unsupported hash.
    pub fn into_hasher(self) -> Result<SignatureHasher> {
        // Before any data is read, not at its end.
        Signature::check_signature_hash_strength(&self)?;
        let salt = match &self.version_specific {
            SignatureVersionSpecific::V6 { salt } => Some(salt.as_slice()),
            _ => None,
        };
        let hasher = DataHasher::new(self.hash_alg, salt, self.typ == SignatureType::Text)?;
        Ok(SignatureHasher {
            hasher,
            config: self,
        })
    }

    pub(crate) fn salted_hasher(&self) -> Result<Hasher> {
        let mut hasher = self.hash_alg.new_hasher()?;
        if let SignatureVersionSpecific::V6 { salt } = &self.version_specific {
            hasher.update(salt);
        }
        Ok(hasher)
    }

    /// A certification by `key`, the secret half of `pub_key`, of `id` on
    /// `pub_key`.
    ///
    /// # Errors
    ///
    /// If the config is not a certification, or signing fails.
    pub fn sign_certification<S, K>(
        self,
        key: &S,
        pub_key: &K,
        key_pw: &Password,
        tag: Tag,
        id: &impl Serialize,
    ) -> Result<Signature>
    where
        S: SigningKey,
        K: KeyDetails + Serialize,
    {
        self.sign_certification_third_party(key, key_pw, pub_key, tag, id)
    }

    /// A certification by `signer` of `id` on `subject`.
    ///
    /// # Errors
    ///
    /// If the config is not a certification, or signing fails.
    pub fn sign_certification_third_party<K>(
        self,
        signer: &impl SigningKey,
        signer_pw: &Password,
        subject: &K,
        tag: Tag,
        id: &impl Serialize,
    ) -> Result<Signature>
    where
        K: KeyDetails + Serialize,
    {
        ensure!(
            self.is_certification(),
            "can not sign non certification as certification"
        );
        let mut hasher = self.prepare(signer)?;
        serialize_for_hashing(subject, &mut hasher)?;
        hash_id(&mut hasher, self.version(), tag, id)?;
        self.finish_sign(hasher, signer, signer_pw)
    }

    /// A subkey binding or revocation by `signer`, the secret half of the
    /// primary `signer_pub`, over `subject`.
    ///
    /// # Errors
    ///
    /// For other types, or if signing fails.
    pub fn sign_subkey_binding<S, K1, K2>(
        self,
        signer: &S,
        signer_pub: &K1,
        signer_pw: &Password,
        subject: &K2,
    ) -> Result<Signature>
    where
        S: SigningKey,
        K1: KeyDetails + Serialize,
        K2: KeyDetails + Serialize,
    {
        ensure!(
            matches!(
                self.typ,
                SignatureType::SubkeyBinding | SignatureType::SubkeyRevocation
            ),
            "signature type must be a subkey binding or revocation"
        );
        let mut hasher = self.prepare(signer)?;
        serialize_for_hashing(signer_pub, &mut hasher)?;
        serialize_for_hashing(subject, &mut hasher)?;
        self.finish_sign(hasher, signer, signer_pw)
    }

    /// A primary key binding by the subkey `signer`, the secret half of
    /// `signer_pub`, over its primary `subject`.
    ///
    /// # Errors
    ///
    /// For other types, or if signing fails.
    pub fn sign_primary_key_binding<S, K1, K2>(
        self,
        signer: &S,
        signer_pub: &K1,
        signer_pw: &Password,
        subject: &K2,
    ) -> Result<Signature>
    where
        S: SigningKey,
        K1: KeyDetails + Serialize,
        K2: KeyDetails + Serialize,
    {
        ensure!(
            self.typ == SignatureType::KeyBinding,
            "signature type must be a primary key binding"
        );
        let mut hasher = self.prepare(signer)?;
        serialize_for_hashing(subject, &mut hasher)?;
        serialize_for_hashing(signer_pub, &mut hasher)?;
        self.finish_sign(hasher, signer, signer_pw)
    }

    /// A direct key signature or key revocation by `signing_key` over
    /// `key`.
    ///
    /// # Errors
    ///
    /// For other types, or if signing fails.
    pub fn sign_key<S, K>(self, signing_key: &S, key_pw: &Password, key: &K) -> Result<Signature>
    where
        S: SigningKey,
        K: KeyDetails + Serialize,
    {
        ensure!(
            matches!(self.typ, SignatureType::Key | SignatureType::KeyRevocation),
            "signature type must be suitable for direct signatures"
        );
        let mut hasher = self.prepare(signing_key)?;
        serialize_for_hashing(key, &mut hasher)?;
        self.finish_sign(hasher, signing_key, key_pw)
    }

    /// A standalone or timestamp signature by `key`, over the hashed
    /// subpackets alone. Not in rPGP.
    ///
    /// # Errors
    ///
    /// For other types, or if signing fails.
    pub fn sign_standalone(self, key: &impl SigningKey, key_pw: &Password) -> Result<Signature> {
        self.check_standalone()?;
        let hasher = self.prepare(key)?;
        self.finish_sign(hasher, key, key_pw)
    }

    /// A third-party confirmation by `key` of the signature `target`: a
    /// notary's seal on it. Not in rPGP.
    ///
    /// # Errors
    ///
    /// For other types, a `target` of an unknown version, or if signing
    /// fails.
    pub fn sign_confirmation(
        self,
        key: &impl SigningKey,
        key_pw: &Password,
        target: &Signature,
    ) -> Result<Signature> {
        ensure!(
            self.typ == SignatureType::ThirdParty,
            "signature type must be a third-party confirmation"
        );
        let mut hasher = self.prepare(key)?;
        target.hash_as_target(&mut hasher)?;
        self.finish_sign(hasher, key, key_pw)
    }

    /// RFC 9580 §5.2.1.3: v3 standalone signatures must be ignored.
    pub(super) fn check_standalone(&self) -> Result<()> {
        ensure!(
            matches!(
                self.typ,
                SignatureType::Standalone | SignatureType::Timestamp
            ) && !matches!(self.version(), SignatureVersion::V2 | SignatureVersion::V3),
            "signature must be a v4 or later standalone or timestamp signature"
        );
        Ok(())
    }

    fn prepare<S: SigningKey + ?Sized>(&self, signer: &S) -> Result<Hasher> {
        self.check_signer(signer)?;
        self.salted_hasher()
    }

    fn check_signer<S: SigningKey + ?Sized>(&self, signer: &S) -> Result<()> {
        ensure!(
            matches!(
                (self.version(), signer.version()),
                (SignatureVersion::V4, KeyVersion::V4)
                    | (SignatureVersion::V5, KeyVersion::V5)
                    | (SignatureVersion::V6, KeyVersion::V6)
            ),
            "signature version {:?} not allowed for signer key version {:?}",
            self.version(),
            signer.version()
        );
        Signature::check_signature_hash_strength(self)
    }

    fn finish_sign<S: SigningKey + ?Sized>(
        self,
        mut hasher: Hasher,
        signer: &S,
        pw: &Password,
    ) -> Result<Signature> {
        let len = self.hash_signature_data(&mut hasher)?;
        hasher.update(&self.trailer(len)?);
        let hash = hasher.finish()?;
        let signed_hash_value = *hash
            .first_chunk::<2>()
            .ok_or_else(|| format_err!("digest is shorter than two bytes"))?;
        let signature = signer.sign(pw, self.hash_alg, &hash)?;
        Signature::from_config(self, signed_hash_value, signature)
    }

    /// Hashes the signature's own fields (glomar: into a [`Hasher`], not a
    /// `DynDigest`), returning their length for the trailer.
    ///
    /// # Errors
    ///
    /// For an unknown critical hashed subpacket, or an issuer fingerprint
    /// of another key version than the signature.
    pub fn hash_signature_data(&self, hasher: &mut Hasher) -> Result<usize> {
        match &self.version_specific {
            SignatureVersionSpecific::V2 { created, .. }
            | SignatureVersionSpecific::V3 { created, .. } => {
                hasher.update(&[u8::from(self.typ)]);
                hasher.update(&created.as_secs().to_be_bytes());
                Ok(0)
            }
            _ => {
                let version = self.version();
                let mut out = vec![
                    version.into(),
                    self.typ.into(),
                    self.pub_alg.into(),
                    self.hash_alg.into(),
                ];
                let mut area = Vec::new();
                for packet in &self.hashed_subpackets {
                    ensure!(
                        !(packet.is_critical
                            && matches!(
                                packet.typ(),
                                SubpacketType::Other(_) | SubpacketType::Experimental(_)
                            )),
                        "unknown critical subpacket {:?}",
                        packet.typ()
                    );
                    if let SubpacketData::IssuerFingerprint(fp) = &packet.data {
                        ensure!(
                            matches!(
                                (version, fp.version()),
                                (SignatureVersion::V4, Some(KeyVersion::V4))
                                    | (SignatureVersion::V5, Some(KeyVersion::V5))
                                    | (SignatureVersion::V6, Some(KeyVersion::V6))
                            ),
                            "issuer fingerprint {fp:?} doesn't match signature version {version:?}"
                        );
                    }
                    packet.to_writer(&mut area)?;
                }
                if version == SignatureVersion::V6 {
                    write_be_u32(&mut out, u32::try_from(area.len())?)?;
                } else {
                    write_be_u16(&mut out, u16::try_from(area.len())?)?;
                }
                out.extend_from_slice(&area);
                hasher.update(&out);
                Ok(out.len())
            }
        }
    }

    /// Hashes the signed `data`: all of it for documents, none for
    /// standalone and timestamp signatures (glomar: into a [`Hasher`]).
    ///
    /// # Errors
    ///
    /// For key signature types, which hash keys rather than data.
    pub fn hash_data_to_sign<R: Read>(&self, hasher: &mut Hasher, mut data: R) -> Result<usize> {
        match self.typ {
            SignatureType::Text | SignatureType::Binary => {
                Ok(usize::try_from(std::io::copy(&mut data, hasher)?)?)
            }
            // RFC 9580 §5.2.1.3: as a zero-length document.
            SignatureType::Timestamp | SignatureType::Standalone => Ok(0),
            other => Err(unimplemented_err!("{other:?}")),
        }
    }

    /// The trailer after `len` octets of signature fields.
    ///
    /// # Errors
    ///
    /// For unknown versions.
    pub fn trailer(&self, len: usize) -> Result<Vec<u8>> {
        Ok(match self.version() {
            SignatureVersion::V2 | SignatureVersion::V3 => Vec::new(),
            SignatureVersion::V4 | SignatureVersion::V6 => {
                let mut out = vec![self.version().into(), 0xff];
                out.extend_from_slice(&u32::try_from(len)?.to_be_bytes());
                out
            }
            SignatureVersion::V5 => {
                let mut out = vec![5, 0xff];
                out.extend_from_slice(&u64::try_from(len)?.to_be_bytes());
                out
            }
            SignatureVersion::Other(v) => bail!("unsupported signature version {v}"),
        })
    }

    /// Hashes a v5 document signature's literal metadata, before the
    /// trailer.
    pub(crate) fn hash_v5_literal(
        &self,
        hasher: &mut Hasher,
        literal: V5Literal<'_>,
    ) -> Result<()> {
        if self.version() != SignatureVersion::V5
            || !matches!(self.typ, SignatureType::Binary | SignatureType::Text)
        {
            return Ok(());
        }
        match literal {
            V5Literal::Detached => hasher.update(&[0; 6]),
            V5Literal::Cleartext => hasher.update(&[b't', 0, 0, 0, 0, 0]),
            V5Literal::Header(header) => {
                let mut out = Vec::new();
                header.to_writer(&mut out)?;
                hasher.update(&out);
            }
        }
        Ok(())
    }

    /// Every subpacket, hashed first.
    #[deprecated(
        note = "Usually only hashed_subpackets should be used. unhashed_subpackets are only safe and useful to access in rare circumstances. When they are needed, unhashed_subpackets should be explicitly called."
    )]
    pub fn subpackets(&self) -> impl Iterator<Item = &Subpacket> {
        self.hashed_subpackets().chain(self.unhashed_subpackets())
    }

    /// The hashed subpackets.
    pub fn hashed_subpackets(&self) -> impl Iterator<Item = &Subpacket> {
        self.hashed_subpackets.iter()
    }

    /// The unhashed subpackets.
    pub fn unhashed_subpackets(&self) -> impl Iterator<Item = &Subpacket> {
        self.unhashed_subpackets.iter()
    }

    /// Whether the type is a certification or its revocation.
    #[must_use]
    pub const fn is_certification(&self) -> bool {
        matches!(
            self.typ,
            SignatureType::CertGeneric
                | SignatureType::CertPersona
                | SignatureType::CertCasual
                | SignatureType::CertPositive
                | SignatureType::CertRevocation
        )
    }

    /// The creation time.
    #[must_use]
    pub fn created(&self) -> Option<Timestamp> {
        if let SignatureVersionSpecific::V2 { created, .. }
        | SignatureVersionSpecific::V3 { created, .. } = &self.version_specific
        {
            return Some(*created);
        }
        self.hashed_subpackets().find_map(|p| match p.data {
            SubpacketData::SignatureCreationTime(t) => Some(t),
            _ => None,
        })
    }

    /// The issuer key IDs, from either area.
    #[must_use]
    pub fn issuer_key_id(&self) -> Vec<&KeyId> {
        if let SignatureVersionSpecific::V2 { issuer_key_id, .. }
        | SignatureVersionSpecific::V3 { issuer_key_id, .. } = &self.version_specific
        {
            return vec![issuer_key_id];
        }
        self.hashed_subpackets()
            .chain(self.unhashed_subpackets())
            .filter_map(|p| match &p.data {
                SubpacketData::IssuerKeyId(id) => Some(id),
                _ => None,
            })
            .collect()
    }

    /// The issuer fingerprints, from either area.
    #[must_use]
    pub fn issuer_fingerprint(&self) -> Vec<&Fingerprint> {
        self.hashed_subpackets()
            .chain(self.unhashed_subpackets())
            .filter_map(|p| match &p.data {
                SubpacketData::IssuerFingerprint(fp) => Some(fp),
                _ => None,
            })
            .collect()
    }

    pub(super) fn to_writer_v3(&self, w: &mut impl Write) -> Result<()> {
        let (SignatureVersionSpecific::V2 {
            created,
            issuer_key_id,
        }
        | SignatureVersionSpecific::V3 {
            created,
            issuer_key_id,
        }) = &self.version_specific
        else {
            bail!("expecting SignatureVersionSpecific::V3 for a v2/v3 signature")
        };
        w.write_all(&[5, self.typ.into()])?;
        created.to_writer(w)?;
        w.write_all(issuer_key_id.as_ref())?;
        Ok(w.write_all(&[self.pub_alg.into(), self.hash_alg.into()])?)
    }

    pub(super) fn to_writer_v4_v6(&self, w: &mut impl Write) -> Result<()> {
        write_u8(w, self.typ.into())?;
        w.write_all(&[self.pub_alg.into(), self.hash_alg.into()])?;
        for area in [&self.hashed_subpackets, &self.unhashed_subpackets] {
            let len = area.write_len();
            if self.version() == SignatureVersion::V6 {
                write_be_u32(w, u32::try_from(len)?)?;
            } else {
                write_be_u16(w, u16::try_from(len)?)?;
            }
            area.to_writer(w)?;
        }
        Ok(())
    }

    pub(super) fn write_len_v4_v6(&self) -> usize {
        let counts = if self.version() == SignatureVersion::V6 {
            8
        } else {
            4
        };
        self.hashed_subpackets
            .write_len()
            .saturating_add(self.unhashed_subpackets.write_len())
            .saturating_add(counts)
            .saturating_add(3)
    }
}

/// Hashes a User ID or attribute for a certification (RFC 9580 §5.2.4).
pub(super) fn hash_id(
    hasher: &mut Hasher,
    version: SignatureVersion,
    tag: Tag,
    id: &impl Serialize,
) -> Result<()> {
    let body = id.to_bytes()?;
    if !matches!(version, SignatureVersion::V2 | SignatureVersion::V3) {
        let prefix = match tag {
            Tag::UserId => 0xb4,
            Tag::UserAttribute => 0xd1,
            _ => bail!("invalid tag for certification: {tag:?}"),
        };
        hasher.update(&[prefix]);
        hasher.update(&u32::try_from(body.len())?.to_be_bytes());
    }
    hasher.update(&body);
    Ok(())
}

/// Hashes signed data, normalizing text line endings, until the
/// signature's fields close the hash.
pub(crate) struct DataHasher {
    hasher: Hasher,
    /// For text signatures: whether a CR is pending.
    text: Option<bool>,
    normalized: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for DataHasher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DataHasher")
            .field("hasher", &self.hasher)
            .finish_non_exhaustive()
    }
}

impl DataHasher {
    pub(crate) fn new(hash_alg: HashAlgorithm, salt: Option<&[u8]>, text: bool) -> Result<Self> {
        let mut hasher = hash_alg.new_hasher()?;
        if let Some(salt) = salt {
            ensure!(
                hash_alg.salt_len() == Some(salt.len()),
                "Illegal salt length {} for a V6 Signature using {hash_alg:?}",
                salt.len()
            );
            hasher.update(salt);
        }
        Ok(Self {
            hasher,
            text: text.then_some(false),
            normalized: Zeroizing::new(Vec::new()),
        })
    }

    pub(crate) fn update(&mut self, buf: &[u8]) {
        match &mut self.text {
            None => self.hasher.update(buf),
            Some(pending_cr) => {
                for part in buf.chunks(8192) {
                    self.normalized.clear();
                    // Each LF can expand to CR LF.
                    crate::util::reserve_wiped(&mut self.normalized, part.len().saturating_mul(2));
                    crate::normalize_lines::normalize_into(
                        part,
                        crate::line_writer::LineBreak::Crlf,
                        pending_cr,
                        &mut self.normalized,
                    );
                    self.hasher.update(&self.normalized);
                }
            }
        }
    }

    /// The data hash, closed by `config`'s fields and trailer.
    pub(crate) fn finish(
        mut self,
        config: &SignatureConfig,
        literal: V5Literal<'_>,
    ) -> Result<Vec<u8>> {
        if self.text == Some(true) {
            self.hasher.update(b"\r");
        }
        let len = config.hash_signature_data(&mut self.hasher)?;
        config.hash_v5_literal(&mut self.hasher, literal)?;
        self.hasher.update(&config.trailer(len)?);
        Ok(self.hasher.finish()?)
    }
}

/// Hashes the data a [`SignatureConfig`] signs.
#[derive(Debug)]
pub struct SignatureHasher {
    hasher: DataHasher,
    config: SignatureConfig,
}

impl SignatureHasher {
    /// Signs what was written with `key`.
    ///
    /// # Errors
    ///
    /// If the versions disagree, the type is not a document, or signing
    /// fails.
    pub fn sign<S: SigningKey + ?Sized>(self, key: &S, key_pw: &Password) -> Result<Signature> {
        self.sign_document(key, key_pw, V5Literal::Detached)
    }

    pub(crate) fn sign_document<S: SigningKey + ?Sized>(
        self,
        key: &S,
        key_pw: &Password,
        literal: V5Literal<'_>,
    ) -> Result<Signature> {
        ensure!(
            matches!(self.config.typ, SignatureType::Binary | SignatureType::Text),
            "incompatible signature type {:?}",
            self.config.typ
        );
        self.config.check_signer(key)?;
        let hash = self.hasher.finish(&self.config, literal)?;
        let signed_hash_value = *hash
            .first_chunk::<2>()
            .ok_or_else(|| format_err!("digest is shorter than two bytes"))?;
        let signature = key.sign(key_pw, self.config.hash_alg, &hash)?;
        Signature::from_config(self.config, signed_hash_value, signature)
    }

    pub(crate) fn update(&mut self, buf: &[u8]) {
        self.hasher.update(buf);
    }
}

impl Write for SignatureHasher {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
