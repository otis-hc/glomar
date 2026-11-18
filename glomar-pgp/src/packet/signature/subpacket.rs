//! Signature subpackets (RFC 9580 §5.2.3.7).

use std::io::Write;

use bytes::Bytes;

use super::{Features, KeyFlags, Signature};
use crate::crypto::aead::AeadAlgorithm;
use crate::crypto::hash::HashAlgorithm;
use crate::crypto::public_key::PublicKeyAlgorithm;
use crate::crypto::sym::SymmetricKeyAlgorithm;
use crate::errors::Result;
use crate::packet::PacketHeader;
use crate::parsing::Reader;
use crate::ser::Serialize;
use crate::types::{
    CompressionAlgorithm, Duration, Fingerprint, KeyId, KeyVersion, PacketHeaderVersion,
    PacketLength, RevocationKey, RevocationKeyClass, Tag, Timestamp,
};
use crate::util::{code_enum, write_be_u16, write_be_u32, write_u8};

/// A subpacket type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
pub enum SubpacketType {
    SignatureCreationTime,
    SignatureExpirationTime,
    ExportableCertification,
    TrustSignature,
    RegularExpression,
    Revocable,
    KeyExpirationTime,
    PreferredSymmetricAlgorithms,
    RevocationKey,
    IssuerKeyId,
    Notation,
    PreferredHashAlgorithms,
    PreferredCompressionAlgorithms,
    KeyServerPreferences,
    PreferredKeyServer,
    PrimaryUserId,
    PolicyURI,
    KeyFlags,
    SignersUserID,
    RevocationReason,
    Features,
    SignatureTarget,
    EmbeddedSignature,
    IssuerFingerprint,
    /// LibrePGP's Preferred AEAD Algorithms (34).
    PreferredEncryptionModes,
    IntendedRecipientFingerprint,
    /// RFC 9580's Preferred AEAD Ciphersuites (39).
    PreferredAead,
    /// 100 to 110.
    Experimental(u8),
    /// Any other type.
    Other(u8),
}

/// The type codes, but for the two catch-alls.
const TYPES: [(SubpacketType, u8); 27] = [
    (SubpacketType::SignatureCreationTime, 2),
    (SubpacketType::SignatureExpirationTime, 3),
    (SubpacketType::ExportableCertification, 4),
    (SubpacketType::TrustSignature, 5),
    (SubpacketType::RegularExpression, 6),
    (SubpacketType::Revocable, 7),
    (SubpacketType::KeyExpirationTime, 9),
    (SubpacketType::PreferredSymmetricAlgorithms, 11),
    (SubpacketType::RevocationKey, 12),
    (SubpacketType::IssuerKeyId, 16),
    (SubpacketType::Notation, 20),
    (SubpacketType::PreferredHashAlgorithms, 21),
    (SubpacketType::PreferredCompressionAlgorithms, 22),
    (SubpacketType::KeyServerPreferences, 23),
    (SubpacketType::PreferredKeyServer, 24),
    (SubpacketType::PrimaryUserId, 25),
    (SubpacketType::PolicyURI, 26),
    (SubpacketType::KeyFlags, 27),
    (SubpacketType::SignersUserID, 28),
    (SubpacketType::RevocationReason, 29),
    (SubpacketType::Features, 30),
    (SubpacketType::SignatureTarget, 31),
    (SubpacketType::EmbeddedSignature, 32),
    (SubpacketType::IssuerFingerprint, 33),
    (SubpacketType::PreferredEncryptionModes, 34),
    (SubpacketType::IntendedRecipientFingerprint, 35),
    (SubpacketType::PreferredAead, 39),
];

impl SubpacketType {
    /// The type octet, with the critical bit if `is_critical`.
    #[must_use]
    pub fn as_u8(&self, is_critical: bool) -> u8 {
        let raw = match self {
            Self::Experimental(n) | Self::Other(n) => *n,
            known => TYPES
                .iter()
                .find(|(t, _)| t == known)
                .map_or(0, |&(_, n)| n),
        };
        if is_critical { raw | 0x80 } else { raw }
    }

    /// The type of the type octet `n`, and whether it is critical.
    #[must_use]
    pub fn from_u8(n: u8) -> (Self, bool) {
        let code = n & 0x7f;
        let typ = match TYPES.iter().find(|&&(_, c)| c == code) {
            Some(&(t, _)) => t,
            None if (100..=110).contains(&code) => Self::Experimental(code),
            None => Self::Other(code),
        };
        (typ, n & 0x80 != 0)
    }
}

/// A subpacket length as encoded: one, two or five octets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubpacketLength {
    /// Below 192.
    One(u8),
    /// 192 to 16319.
    Two(u16),
    /// Up to 2^32 - 1.
    Five(u32),
}

impl SubpacketLength {
    pub(crate) fn parse(r: &mut Reader) -> Result<Self> {
        let first = r.u8("subpacket length")?;
        Ok(match first {
            0..=191 => Self::One(first),
            192..=254 => {
                let second = r.u8("subpacket length")?;
                let hi = u16::from(first.wrapping_sub(192));
                Self::Two(
                    hi.wrapping_shl(8)
                        .wrapping_add(u16::from(second))
                        .wrapping_add(192),
                )
            }
            255 => Self::Five(r.be_u32("subpacket length")?),
        })
    }

    pub(crate) fn encode(len: u32) -> Self {
        match (u8::try_from(len), u16::try_from(len)) {
            (Ok(l), _) if l < 192 => Self::One(l),
            (_, Ok(l)) if l <= 16319 => Self::Two(l),
            _ => Self::Five(len),
        }
    }

    /// The length.
    #[must_use]
    pub fn len(&self) -> usize {
        match self {
            Self::One(l) => usize::from(*l),
            Self::Two(l) => usize::from(*l),
            Self::Five(l) => usize::try_from(*l).unwrap_or(usize::MAX),
        }
    }

    /// Whether the length is zero.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Serialize for SubpacketLength {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        match self {
            Self::One(l) => write_u8(w, *l),
            Self::Two(l) => {
                let v = l
                    .checked_sub(192)
                    .ok_or_else(|| format_err!("inconsistent two-octet length"))?;
                let [hi, lo] = v.to_be_bytes();
                Ok(w.write_all(&[hi.saturating_add(192), lo])?)
            }
            Self::Five(l) => {
                write_u8(w, 0xff)?;
                write_be_u32(w, *l)
            }
        }
    }

    fn write_len(&self) -> usize {
        match self {
            Self::One(_) => 1,
            Self::Two(_) => 2,
            Self::Five(_) => 5,
        }
    }
}

code_enum! {
    /// A Reason for Revocation code (RFC 9580 §5.2.3.31).
    pub enum RevocationCode {
        /// No reason given.
        NoReason = 0,
        /// Superseded.
        KeySuperseded = 1,
        /// Compromised.
        KeyCompromised = 2,
        /// Retired.
        KeyRetired = 3,
        /// The User ID is no longer valid.
        CertUserIdInvalid = 32,
        /// Private.
        Private100 = 100,
        /// Private.
        Private101 = 101,
        /// Private.
        Private102 = 102,
        /// Private.
        Private103 = 103,
        /// Private.
        Private104 = 104,
        /// Private.
        Private105 = 105,
        /// Private.
        Private106 = 106,
        /// Private.
        Private107 = 107,
        /// Private.
        Private108 = 108,
        /// Private.
        Private109 = 109,
        /// Private.
        Private110 = 110,
        ;
        /// Any other code.
        Other(u8),
    }
}

/// A Notation Data subpacket (RFC 9580 §5.2.3.24).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notation {
    /// The human-readable flag.
    pub readable: bool,
    /// The name.
    pub name: Bytes,
    /// The value.
    pub value: Bytes,
}

/// A signature subpacket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subpacket {
    /// The critical bit.
    pub is_critical: bool,
    /// The content.
    pub data: SubpacketData,
    /// The length as encoded, type octet included.
    pub len: SubpacketLength,
}

impl Subpacket {
    /// A non-critical subpacket.
    ///
    /// # Errors
    ///
    /// If it is longer than 4 GiB.
    pub fn regular(data: SubpacketData) -> Result<Self> {
        Self::new(data, false)
    }

    /// A critical subpacket.
    ///
    /// # Errors
    ///
    /// If it is longer than 4 GiB.
    pub fn critical(data: SubpacketData) -> Result<Self> {
        Self::new(data, true)
    }

    fn new(data: SubpacketData, is_critical: bool) -> Result<Self> {
        let len = SubpacketLength::encode(u32::try_from(data.write_len().saturating_add(1))?);
        Ok(Self {
            is_critical,
            data,
            len,
        })
    }

    /// The type.
    #[must_use]
    pub const fn typ(&self) -> SubpacketType {
        use SubpacketData as D;
        use SubpacketType as T;
        match &self.data {
            D::SignatureCreationTime(_) => T::SignatureCreationTime,
            D::SignatureExpirationTime(_) => T::SignatureExpirationTime,
            D::KeyExpirationTime(_) => T::KeyExpirationTime,
            D::IssuerKeyId(_) => T::IssuerKeyId,
            D::PreferredSymmetricAlgorithms(_) => T::PreferredSymmetricAlgorithms,
            D::PreferredHashAlgorithms(_) => T::PreferredHashAlgorithms,
            D::PreferredCompressionAlgorithms(_) => T::PreferredCompressionAlgorithms,
            D::KeyServerPreferences(_) => T::KeyServerPreferences,
            D::KeyFlags(_) => T::KeyFlags,
            D::Features(_) => T::Features,
            D::RevocationReason(..) => T::RevocationReason,
            D::IsPrimary(_) => T::PrimaryUserId,
            D::Revocable(_) => T::Revocable,
            D::EmbeddedSignature(_) => T::EmbeddedSignature,
            D::PreferredKeyServer(_) => T::PreferredKeyServer,
            D::Notation(_) => T::Notation,
            D::RevocationKey(_) => T::RevocationKey,
            D::SignersUserID(_) => T::SignersUserID,
            D::PolicyURI(_) => T::PolicyURI,
            D::TrustSignature(..) => T::TrustSignature,
            D::RegularExpression(_) => T::RegularExpression,
            D::ExportableCertification(_) => T::ExportableCertification,
            D::IssuerFingerprint(_) => T::IssuerFingerprint,
            D::PreferredEncryptionModes(_) => T::PreferredEncryptionModes,
            D::IntendedRecipientFingerprint(_) => T::IntendedRecipientFingerprint,
            D::PreferredAeadAlgorithms(_) => T::PreferredAead,
            D::Experimental(n, _) => T::Experimental(*n),
            D::Other(n, _) => T::Other(*n),
            D::SignatureTarget(..) => T::SignatureTarget,
        }
    }
}

/// A subpacket's content (glomar: lists are `Vec`s, not `SmallVec`s).
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
pub enum SubpacketData {
    SignatureCreationTime(Timestamp),
    SignatureExpirationTime(Duration),
    KeyExpirationTime(Duration),
    IssuerKeyId(KeyId),
    PreferredSymmetricAlgorithms(Vec<SymmetricKeyAlgorithm>),
    PreferredHashAlgorithms(Vec<HashAlgorithm>),
    PreferredCompressionAlgorithms(Vec<CompressionAlgorithm>),
    KeyServerPreferences(Vec<u8>),
    KeyFlags(KeyFlags),
    Features(Features),
    RevocationReason(RevocationCode, Bytes),
    IsPrimary(bool),
    Revocable(bool),
    EmbeddedSignature(Box<Signature>),
    PreferredKeyServer(String),
    Notation(Notation),
    RevocationKey(RevocationKey),
    SignersUserID(Bytes),
    PolicyURI(String),
    TrustSignature(u8, u8),
    RegularExpression(Bytes),
    ExportableCertification(bool),
    IssuerFingerprint(Fingerprint),
    PreferredEncryptionModes(Vec<AeadAlgorithm>),
    IntendedRecipientFingerprint(Fingerprint),
    PreferredAeadAlgorithms(Vec<(SymmetricKeyAlgorithm, AeadAlgorithm)>),
    /// A private or experimental type, raw.
    Experimental(u8, Bytes),
    /// An unknown type, or a known non-critical one that did not parse,
    /// raw.
    Other(u8, Bytes),
    SignatureTarget(PublicKeyAlgorithm, HashAlgorithm, Bytes),
}

/// Parses a subpacket area.
/// The most subpackets in one area. Each costs far more memory parsed than
/// its two octets on the wire, and legitimate areas hold a few dozen.
const MAX_SUBPACKETS: usize = 1024;

pub(super) fn parse_area(
    mut r: Reader,
    packet_version: PacketHeaderVersion,
    is_embedded: bool,
) -> Result<Vec<Subpacket>> {
    let mut out = Vec::new();
    while !r.is_empty() {
        ensure!(
            out.len() < MAX_SUBPACKETS,
            "more than {MAX_SUBPACKETS} subpackets in one area"
        );
        let len = SubpacketLength::parse(&mut r)?;
        ensure!(!len.is_empty(), "empty subpacket is not allowed");
        let mut body = Reader::new(r.take(len.len(), "subpacket")?);
        let (typ, is_critical) = SubpacketType::from_u8(body.u8("subpacket type")?);
        let raw = body.snapshot();
        let data = match parse_data(typ, &mut body, packet_version, is_embedded) {
            Ok(data) if body.is_empty() => data,
            _ if is_critical => bail!("invalid critical subpacket {typ:?}"),
            _ => SubpacketData::Other(typ.as_u8(false), raw),
        };
        out.push(Subpacket {
            is_critical,
            data,
            len,
        });
    }
    Ok(out)
}

fn list<T: From<u8>>(r: &mut Reader) -> Vec<T> {
    r.rest().iter().copied().map(T::from).collect()
}

fn fingerprint(r: &mut Reader) -> Result<Fingerprint> {
    let version = KeyVersion::from(r.u8("fingerprint version")?);
    let len = version
        .fingerprint_len()
        .filter(|_| matches!(version, KeyVersion::V4 | KeyVersion::V5 | KeyVersion::V6))
        .ok_or_else(|| unsupported_err!("fingerprint of key version {version:?}"))?;
    Fingerprint::new(version, &r.take(len, "fingerprint")?)
}

fn utf8(r: &mut Reader) -> Result<String> {
    Ok(String::from_utf8(r.rest().to_vec()).map_err(|e| e.utf8_error())?)
}

fn parse_data(
    typ: SubpacketType,
    r: &mut Reader,
    packet_version: PacketHeaderVersion,
    is_embedded: bool,
) -> Result<SubpacketData> {
    use SubpacketData as D;
    use SubpacketType as T;
    Ok(match typ {
        T::SignatureCreationTime => {
            D::SignatureCreationTime(Timestamp::from_secs(r.be_u32("time")?))
        }
        T::SignatureExpirationTime => {
            D::SignatureExpirationTime(Duration::from_secs(r.be_u32("duration")?))
        }
        T::KeyExpirationTime => D::KeyExpirationTime(Duration::from_secs(r.be_u32("duration")?)),
        T::ExportableCertification => D::ExportableCertification(r.u8("flag")? == 1),
        T::Revocable => D::Revocable(r.u8("flag")? == 1),
        T::PrimaryUserId => D::IsPrimary(r.u8("flag")? == 1),
        T::TrustSignature => D::TrustSignature(r.u8("trust depth")?, r.u8("trust amount")?),
        T::RegularExpression => D::RegularExpression(r.rest()),
        T::PreferredSymmetricAlgorithms => D::PreferredSymmetricAlgorithms(list(r)),
        T::PreferredHashAlgorithms => D::PreferredHashAlgorithms(list(r)),
        T::PreferredCompressionAlgorithms => D::PreferredCompressionAlgorithms(list(r)),
        T::PreferredEncryptionModes => D::PreferredEncryptionModes(list(r)),
        T::PreferredAead => {
            let raw = r.rest();
            ensure!(raw.len().is_multiple_of(2), "odd AEAD ciphersuite list");
            D::PreferredAeadAlgorithms(
                raw.as_chunks::<2>()
                    .0
                    .iter()
                    .map(|p| {
                        (
                            SymmetricKeyAlgorithm::from(p.first().copied().unwrap_or(0)),
                            AeadAlgorithm::from(p.get(1).copied().unwrap_or(0)),
                        )
                    })
                    .collect(),
            )
        }
        T::RevocationKey => {
            let class = RevocationKeyClass::try_from(r.u8("revocation class")?)
                .map_err(|c| format_err!("invalid revocation class {c:#x}"))?;
            let algorithm = PublicKeyAlgorithm::from(r.u8("algorithm")?);
            D::RevocationKey(RevocationKey::new(
                class,
                algorithm,
                &r.array::<20>("fingerprint")?,
            ))
        }
        T::IssuerKeyId => D::IssuerKeyId(KeyId::new(r.array("issuer")?)),
        T::Notation => {
            let flags = r.array::<4>("notation flags")?;
            let name_len = usize::from(r.be_u16("notation name length")?);
            let value_len = usize::from(r.be_u16("notation value length")?);
            D::Notation(Notation {
                readable: flags == [0x80, 0, 0, 0],
                name: r.take(name_len, "notation name")?,
                value: r.take(value_len, "notation value")?,
            })
        }
        T::KeyServerPreferences => D::KeyServerPreferences(r.rest().to_vec()),
        T::PreferredKeyServer => D::PreferredKeyServer(utf8(r)?),
        T::PolicyURI => D::PolicyURI(utf8(r)?),
        T::KeyFlags => D::KeyFlags(KeyFlags::from_slice(&r.rest())),
        T::SignersUserID => D::SignersUserID(r.rest()),
        T::RevocationReason => {
            D::RevocationReason(RevocationCode::from(r.u8("revocation code")?), r.rest())
        }
        T::Features => D::Features(Features::from(r.rest().as_ref())),
        T::SignatureTarget => D::SignatureTarget(
            PublicKeyAlgorithm::from(r.u8("algorithm")?),
            HashAlgorithm::from(r.u8("hash")?),
            r.rest(),
        ),
        T::EmbeddedSignature => {
            ensure!(!is_embedded, "nested embedded signature");
            let body = r.rest();
            let header = PacketHeader::from_parts(
                packet_version,
                Tag::Signature,
                PacketLength::Fixed(u32::try_from(body.len())?),
            )?;
            let sig = Signature::parse(header, &mut Reader::new(body.clone()), true)?;
            ensure!(
                sig.write_len() == body.len(),
                "embedded signature does not round-trip"
            );
            D::EmbeddedSignature(Box::new(sig))
        }
        T::IssuerFingerprint => D::IssuerFingerprint(fingerprint(r)?),
        T::IntendedRecipientFingerprint => D::IntendedRecipientFingerprint(fingerprint(r)?),
        T::Experimental(n) => D::Experimental(n, r.rest()),
        T::Other(n) => D::Other(n, r.rest()),
    })
}

fn write_fingerprint(w: &mut impl Write, fp: &Fingerprint) -> Result<()> {
    let version = fp
        .version()
        .ok_or_else(|| format_err!("fingerprint without a version"))?;
    write_u8(w, version.into())?;
    Ok(w.write_all(fp.as_bytes())?)
}

impl Serialize for SubpacketData {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        match self {
            Self::SignatureCreationTime(t) => t.to_writer(w)?,
            Self::SignatureExpirationTime(d) | Self::KeyExpirationTime(d) => d.to_writer(w)?,
            Self::IssuerKeyId(id) => w.write_all(id.as_ref())?,
            Self::PreferredSymmetricAlgorithms(algs) => {
                w.write_all(&algs.iter().map(|&a| u8::from(a)).collect::<Vec<_>>())?;
            }
            Self::PreferredHashAlgorithms(algs) => {
                w.write_all(&algs.iter().map(|&a| u8::from(a)).collect::<Vec<_>>())?;
            }
            Self::PreferredCompressionAlgorithms(algs) => {
                w.write_all(&algs.iter().map(|&a| u8::from(a)).collect::<Vec<_>>())?;
            }
            Self::PreferredEncryptionModes(algs) => {
                w.write_all(&algs.iter().map(|&a| u8::from(a)).collect::<Vec<_>>())?;
            }
            Self::PreferredAeadAlgorithms(algs) => {
                w.write_all(
                    &algs
                        .iter()
                        .flat_map(|&(s, a)| [u8::from(s), u8::from(a)])
                        .collect::<Vec<_>>(),
                )?;
            }
            Self::KeyServerPreferences(prefs) => w.write_all(prefs)?,
            Self::KeyFlags(flags) => flags.to_writer(w)?,
            Self::Features(features) => features.to_writer(w)?,
            Self::RevocationReason(code, reason) => {
                write_u8(w, u8::from(*code))?;
                w.write_all(reason)?;
            }
            Self::IsPrimary(b) | Self::Revocable(b) | Self::ExportableCertification(b) => {
                write_u8(w, u8::from(*b))?;
            }
            Self::EmbeddedSignature(sig) => sig.to_writer(w)?,
            Self::PreferredKeyServer(s) | Self::PolicyURI(s) => w.write_all(s.as_bytes())?,
            Self::Notation(n) => {
                w.write_all(&[if n.readable { 0x80 } else { 0 }, 0, 0, 0])?;
                write_be_u16(w, u16::try_from(n.name.len())?)?;
                write_be_u16(w, u16::try_from(n.value.len())?)?;
                w.write_all(&n.name)?;
                w.write_all(&n.value)?;
            }
            Self::RevocationKey(key) => {
                write_u8(w, u8::from(key.class))?;
                write_u8(w, u8::from(key.algorithm))?;
                w.write_all(&key.fingerprint)?;
            }
            Self::SignersUserID(b)
            | Self::RegularExpression(b)
            | Self::Experimental(_, b)
            | Self::Other(_, b) => w.write_all(b)?,
            Self::TrustSignature(depth, amount) => w.write_all(&[*depth, *amount])?,
            Self::IssuerFingerprint(fp) | Self::IntendedRecipientFingerprint(fp) => {
                write_fingerprint(w, fp)?;
            }
            Self::SignatureTarget(pub_alg, hash_alg, hash) => {
                w.write_all(&[u8::from(*pub_alg), u8::from(*hash_alg)])?;
                w.write_all(hash)?;
            }
        }
        Ok(())
    }

    fn write_len(&self) -> usize {
        match self {
            Self::SignatureCreationTime(_)
            | Self::SignatureExpirationTime(_)
            | Self::KeyExpirationTime(_) => 4,
            Self::IssuerKeyId(_) => 8,
            Self::PreferredSymmetricAlgorithms(a) => a.len(),
            Self::PreferredHashAlgorithms(a) => a.len(),
            Self::PreferredCompressionAlgorithms(a) => a.len(),
            Self::PreferredEncryptionModes(a) => a.len(),
            Self::PreferredAeadAlgorithms(a) => a.len().saturating_mul(2),
            Self::KeyServerPreferences(p) => p.len(),
            Self::KeyFlags(f) => f.write_len(),
            Self::Features(f) => f.write_len(),
            Self::RevocationReason(_, r) => r.len().saturating_add(1),
            Self::IsPrimary(_) | Self::Revocable(_) | Self::ExportableCertification(_) => 1,
            Self::EmbeddedSignature(sig) => sig.write_len(),
            Self::PreferredKeyServer(s) | Self::PolicyURI(s) => s.len(),
            Self::Notation(n) => n.name.len().saturating_add(n.value.len()).saturating_add(8),
            Self::RevocationKey(k) => k.fingerprint.len().saturating_add(2),
            Self::SignersUserID(b)
            | Self::RegularExpression(b)
            | Self::Experimental(_, b)
            | Self::Other(_, b) => b.len(),
            Self::TrustSignature(..) => 2,
            Self::IssuerFingerprint(fp) | Self::IntendedRecipientFingerprint(fp) => {
                fp.len().saturating_add(1)
            }
            Self::SignatureTarget(_, _, h) => h.len().saturating_add(2),
        }
    }
}

impl Serialize for Subpacket {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        ensure!(
            self.len.len() == self.data.write_len().saturating_add(1),
            "inconsistent subpacket length {} for {} octets of data",
            self.len.len(),
            self.data.write_len()
        );
        self.len.to_writer(w)?;
        write_u8(w, self.typ().as_u8(self.is_critical))?;
        self.data.to_writer(w)
    }

    fn write_len(&self) -> usize {
        self.len.len().saturating_add(self.len.write_len())
    }
}
