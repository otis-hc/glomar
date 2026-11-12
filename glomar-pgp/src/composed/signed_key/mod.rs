//! Transferable keys (RFC 9580 §10.1).

mod parser;
mod public;
mod secret;

use std::io::{self, BufRead, BufReader, Read};
use std::iter::Peekable;

pub use public::{SignedPublicKey, SignedPublicKeyParser, SignedPublicSubKey};
pub use secret::{SignedSecretKey, SignedSecretKeyParser, SignedSecretSubKey};

use super::ArmorOptions;
use super::key::KeyDetails;
use super::shared::{Many, filter_parsed_packet_results, is_binary};
use crate::armor::{self, BlockType, DearmorOptions};
use crate::errors::Result;
use crate::packet::{
    Features, KeyFlags, Packet, PacketParser, PacketTrait, Signature, SignatureVersion,
};
use crate::ser::Serialize;
use crate::types::{SignedUser, SignedUserAttribute, Tag, VerifyingKey};

/// A primary key's signatures and identities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedKeyDetails {
    /// Key revocations.
    pub revocation_signatures: Vec<Signature>,
    /// Direct key signatures.
    pub direct_signatures: Vec<Signature>,
    /// The User IDs.
    pub users: Vec<SignedUser>,
    /// The User Attributes.
    pub user_attributes: Vec<SignedUserAttribute>,
}

impl SignedKeyDetails {
    /// The details, dropping identities without certifications.
    #[must_use]
    pub fn new(
        revocation_signatures: Vec<Signature>,
        direct_signatures: Vec<Signature>,
        mut users: Vec<SignedUser>,
        mut user_attributes: Vec<SignedUserAttribute>,
    ) -> Self {
        users.retain(|u| !u.signatures.is_empty());
        user_attributes.retain(|a| !a.signatures.is_empty());
        Self {
            revocation_signatures,
            direct_signatures,
            users,
            user_attributes,
        }
    }

    /// Verifies every signature as by `key`.
    ///
    /// # Errors
    ///
    /// If any fails.
    pub fn verify_bindings<V: VerifyingKey + Serialize>(&self, key: &V) -> Result<()> {
        self.users.iter().try_for_each(|u| u.verify_bindings(key))?;
        self.user_attributes
            .iter()
            .try_for_each(|a| a.verify_bindings(key))?;
        self.revocation_signatures
            .iter()
            .chain(&self.direct_signatures)
            .try_for_each(|s| s.verify_key(key))
    }

    /// The unsigned details: preferences from the first direct key
    /// signature of a v6 key, else from the primary User ID's first
    /// certification.
    #[must_use]
    pub fn as_unsigned(&self) -> KeyDetails {
        let primary_user = self
            .users
            .iter()
            .find(|u| u.is_primary())
            .or_else(|| self.users.first());
        let others = self
            .users
            .iter()
            .filter(|u| primary_user.is_none_or(|p| p.id != u.id))
            .map(|u| u.id.clone())
            .collect();
        let attributes = self
            .user_attributes
            .iter()
            .map(|a| a.attr.clone())
            .collect();
        let source = self
            .direct_signatures
            .first()
            .filter(|s| s.version() == SignatureVersion::V6)
            .or_else(|| primary_user.and_then(|u| u.signatures.first()));
        let Some(sig) = source else {
            let mut features = Features::new();
            features.set_seipd_v1(true);
            return KeyDetails::new(
                None,
                others,
                attributes,
                KeyFlags::default(),
                features,
                [],
                [],
                [],
                [],
            );
        };
        KeyDetails::new(
            primary_user.map(|u| u.id.clone()),
            others,
            attributes,
            sig.key_flags(),
            sig.features().cloned().unwrap_or_default(),
            sig.preferred_symmetric_algs().iter().copied(),
            sig.preferred_hash_algs().iter().copied(),
            sig.preferred_compression_algs().iter().copied(),
            sig.preferred_aead_algs().iter().copied(),
        )
    }
}

impl Serialize for SignedKeyDetails {
    fn to_writer<W: io::Write>(&self, w: &mut W) -> Result<()> {
        for sig in self
            .revocation_signatures
            .iter()
            .chain(&self.direct_signatures)
        {
            sig.to_writer_with_header(w)?;
        }
        self.users.iter().try_for_each(|u| u.to_writer(w))?;
        self.user_attributes.iter().try_for_each(|a| a.to_writer(w))
    }

    fn write_len(&self) -> usize {
        let sigs = self
            .revocation_signatures
            .iter()
            .chain(&self.direct_signatures)
            .map(PacketTrait::write_len_with_header);
        let users = self.users.iter().map(Serialize::write_len);
        let attrs = self.user_attributes.iter().map(Serialize::write_len);
        sigs.chain(users)
            .chain(attrs)
            .fold(0, usize::saturating_add)
    }
}

/// A public or a secret key.
#[allow(clippy::large_enum_variant, reason = "rPGP's layout")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicOrSecret {
    /// A public key.
    Public(SignedPublicKey),
    /// A secret key.
    Secret(SignedSecretKey),
}

/// A [`PublicOrSecret`] of the other kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TryFromPublicOrSecretError;

impl std::fmt::Display for TryFromPublicOrSecretError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Attempt to convert PublicOrSecret key to the wrong type")
    }
}

impl std::error::Error for TryFromPublicOrSecretError {}

impl TryFrom<PublicOrSecret> for SignedPublicKey {
    type Error = TryFromPublicOrSecretError;

    fn try_from(key: PublicOrSecret) -> Result<Self, Self::Error> {
        match key {
            PublicOrSecret::Public(k) => Ok(k),
            PublicOrSecret::Secret(_) => Err(TryFromPublicOrSecretError),
        }
    }
}

impl TryFrom<PublicOrSecret> for SignedSecretKey {
    type Error = TryFromPublicOrSecretError;

    fn try_from(key: PublicOrSecret) -> Result<Self, Self::Error> {
        match key {
            PublicOrSecret::Secret(k) => Ok(k),
            PublicOrSecret::Public(_) => Err(TryFromPublicOrSecretError),
        }
    }
}

impl PublicOrSecret {
    /// Verifies the key's bindings.
    ///
    /// # Errors
    ///
    /// If any fails.
    pub fn verify_bindings(&self) -> Result<()> {
        match self {
            Self::Public(k) => k.verify_bindings(),
            Self::Secret(k) => k.verify_bindings(),
        }
    }

    /// Writes the key armored.
    ///
    /// # Errors
    ///
    /// If writing fails.
    pub fn to_armored_writer(
        &self,
        writer: &mut impl io::Write,
        opts: ArmorOptions<'_>,
    ) -> Result<()> {
        match self {
            Self::Public(k) => k.to_armored_writer(writer, opts),
            Self::Secret(k) => k.to_armored_writer(writer, opts),
        }
    }

    /// The key armored.
    ///
    /// # Errors
    ///
    /// If serializing fails.
    pub fn to_armored_bytes(&self, opts: ArmorOptions<'_>) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.to_armored_writer(&mut out, opts)?;
        Ok(out)
    }

    /// The key armored.
    ///
    /// # Errors
    ///
    /// If serializing fails.
    pub fn to_armored_string(&self, opts: ArmorOptions<'_>) -> Result<String> {
        Ok(String::from_utf8(self.to_armored_bytes(opts)?).map_err(|e| e.utf8_error())?)
    }

    /// The secret key.
    ///
    /// # Errors
    ///
    /// A [`TryFromPublicOrSecretError`] for a public key (glomar: an error,
    /// where rPGP panics).
    #[deprecated(note = "Users should use the TryFrom trait instead.")]
    pub fn into_secret(self) -> Result<SignedSecretKey, TryFromPublicOrSecretError> {
        self.try_into()
    }

    /// The public key.
    ///
    /// # Errors
    ///
    /// A [`TryFromPublicOrSecretError`] for a secret key (glomar: an error,
    /// where rPGP panics).
    #[deprecated(note = "Users should use the TryFrom trait instead.")]
    pub fn into_public(self) -> Result<SignedPublicKey, TryFromPublicOrSecretError> {
        self.try_into()
    }

    /// Whether it is public.
    #[must_use]
    pub const fn is_public(&self) -> bool {
        matches!(self, Self::Public(_))
    }

    /// Whether it is secret.
    #[must_use]
    pub const fn is_secret(&self) -> bool {
        matches!(self, Self::Secret(_))
    }

    /// The keys of `input`, armored or not.
    ///
    /// # Errors
    ///
    /// If the armor is invalid.
    pub fn from_reader_many<'a, R: Read + 'a>(
        input: R,
    ) -> Result<(Many<'a, Self>, Option<armor::Headers>)> {
        Self::from_reader_many_buf(BufReader::new(input))
    }

    /// The keys of `input`, armored or not.
    ///
    /// # Errors
    ///
    /// If the armor is invalid.
    pub fn from_reader_many_buf<'a, R: BufRead + 'a>(
        mut input: R,
    ) -> Result<(Many<'a, Self>, Option<armor::Headers>)> {
        if is_binary(&mut input)? {
            Ok((Self::from_bytes_many(input)?, None))
        } else {
            let (keys, headers) = Self::from_armor_many_buf(input)?;
            Ok((keys, Some(headers)))
        }
    }

    /// The keys of armored `input`.
    ///
    /// # Errors
    ///
    /// If the armor is invalid.
    pub fn from_armor_many<'a, R: Read + 'a>(input: R) -> Result<(Many<'a, Self>, armor::Headers)> {
        Self::from_armor_many_buf(BufReader::new(input))
    }

    /// The keys of armored `input`.
    ///
    /// # Errors
    ///
    /// If the armor is invalid.
    pub fn from_armor_many_buf<'a, R: BufRead + 'a>(
        input: R,
    ) -> Result<(Many<'a, Self>, armor::Headers)> {
        Self::from_armor_many_buf_with_options(input, DearmorOptions::default())
    }

    /// The keys of armored `input`, dearmored with `opt`.
    ///
    /// # Errors
    ///
    /// If the armor is invalid or holds no keys.
    pub fn from_armor_many_buf_with_options<'a, R: BufRead + 'a>(
        input: R,
        opt: DearmorOptions,
    ) -> Result<(Many<'a, Self>, armor::Headers)> {
        let mut dearmor = armor::Dearmor::with_options(input, opt);
        dearmor.read_header()?;
        let typ = dearmor
            .typ
            .ok_or_else(|| format_err!("dearmor failed to retrieve armor type"))?;
        match typ {
            BlockType::PublicKey | BlockType::PrivateKey | BlockType::File => {
                let headers = dearmor.headers.clone();
                Ok((Self::from_bytes_many(BufReader::new(dearmor))?, headers))
            }
            BlockType::Message
            | BlockType::MultiPartMessage(..)
            | BlockType::Signature
            | BlockType::CleartextMessage => {
                bail!("unexpected block type: {typ}")
            }
            _ => Err(unimplemented_err!("key format {typ}")),
        }
    }

    /// The keys of binary `bytes`.
    ///
    /// # Errors
    ///
    /// Never; errors come from the iterator.
    pub fn from_bytes_many<'a>(bytes: impl BufRead + 'a) -> Result<Many<'a, Self>> {
        let packets = PacketParser::new(bytes)
            .filter_map(filter_parsed_packet_results)
            .peekable();
        Ok(Box::new(PubPrivIterator {
            inner: Some(packets),
        }))
    }
}

impl Serialize for PublicOrSecret {
    fn to_writer<W: io::Write>(&self, w: &mut W) -> Result<()> {
        match self {
            Self::Public(k) => k.to_writer(w),
            Self::Secret(k) => k.to_writer(w),
        }
    }

    fn write_len(&self) -> usize {
        match self {
            Self::Public(k) => k.write_len(),
            Self::Secret(k) => k.write_len(),
        }
    }
}

/// The public and secret keys of a packet stream, in order.
pub struct PubPrivIterator<I: Iterator<Item = Result<Packet>>> {
    inner: Option<Peekable<I>>,
}

opaque_debug!(PubPrivIterator<I: Iterator<Item = Result<Packet>>>);

impl<I: Iterator<Item = Result<Packet>>> Iterator for PubPrivIterator<I> {
    type Item = Result<PublicOrSecret>;

    fn next(&mut self) -> Option<Self::Item> {
        let mut packets = self.inner.take()?;
        let tag = if let Ok(p) = packets.peek()? {
            p.tag()
        } else {
            let e = packets.next()?.err()?;
            self.inner = Some(packets);
            return Some(Err(e));
        };
        let (key, packets) = match tag {
            Tag::SecretKey => {
                let mut parser = SignedSecretKeyParser::from_packets(packets);
                (
                    parser.next().map(|k| k.map(PublicOrSecret::Secret)),
                    parser.into_inner(),
                )
            }
            Tag::PublicKey => {
                let mut parser = SignedPublicKeyParser::from_packets(packets);
                (
                    parser.next().map(|k| k.map(PublicOrSecret::Public)),
                    parser.into_inner(),
                )
            }
            _ => (None, packets),
        };
        self.inner = Some(packets);
        key
    }
}
