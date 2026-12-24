//! Transferable secret keys.

use std::io;
use std::iter::Peekable;
use std::ops::Deref;

use super::parser::next;
use super::public::verify_subkey_bindings;
use super::{SignedKeyDetails, SignedPublicKey, SignedPublicSubKey};
use crate::armor::{self, BlockType};
use crate::composed::{ArmorOptions, Deserializable, shared::Many};
use crate::errors::Result;
use crate::packet::{self, Packet, PacketTrait, Signature, SignatureType};
use crate::ser::Serialize;
use crate::types::{Imprint, KeyDetails, Tag, VerifyingKey};

/// A secret key with its identities, signatures and subkeys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedSecretKey {
    /// The primary key.
    pub primary_key: packet::SecretKey,
    /// Its signatures and identities.
    pub details: SignedKeyDetails,
    /// Subkeys held public only.
    pub public_subkeys: Vec<SignedPublicSubKey>,
    /// The secret subkeys.
    pub secret_subkeys: Vec<SignedSecretSubKey>,
}

/// The secret keys of a packet stream.
pub struct SignedSecretKeyParser<I: Iterator<Item = Result<Packet>>> {
    inner: Peekable<I>,
}

opaque_debug!(SignedSecretKeyParser<I: Iterator<Item = Result<Packet>>>);

impl<I: Iterator<Item = Result<Packet>>> SignedSecretKeyParser<I> {
    /// Parses `packets`.
    pub const fn from_packets(packets: Peekable<I>) -> Self {
        Self { inner: packets }
    }

    /// The packets not parsed yet.
    pub fn into_inner(self) -> Peekable<I> {
        self.inner
    }
}

impl<I: Iterator<Item = Result<Packet>>> Iterator for SignedSecretKeyParser<I> {
    type Item = Result<SignedSecretKey>;

    fn next(&mut self) -> Option<Self::Item> {
        let parts = next::<_, packet::SecretKey>(&mut self.inner, Tag::SecretKey, true)?;
        Some(parts.map(|(key, details, public, secret)| {
            SignedSecretKey::new(key, details, public, secret)
        }))
    }
}

impl Deserializable for SignedSecretKey {
    fn from_packets<'a, I: Iterator<Item = Result<Packet>> + 'a>(
        packets: Peekable<I>,
    ) -> Many<'a, Self> {
        Box::new(SignedSecretKeyParser::from_packets(packets))
    }

    fn matches_block_type(typ: BlockType) -> bool {
        matches!(typ, BlockType::PrivateKey | BlockType::File)
    }
}

impl SignedSecretKey {
    /// The key, dropping subkeys without binding signatures.
    #[must_use]
    pub fn new(
        primary_key: packet::SecretKey,
        details: SignedKeyDetails,
        mut public_subkeys: Vec<SignedPublicSubKey>,
        mut secret_subkeys: Vec<SignedSecretSubKey>,
    ) -> Self {
        public_subkeys.retain(|k| !k.signatures.is_empty());
        secret_subkeys.retain(|k| !k.signatures.is_empty());
        Self {
            primary_key,
            details,
            public_subkeys,
            secret_subkeys,
        }
    }

    /// Verifies every self-signature and subkey binding.
    ///
    /// # Errors
    ///
    /// If any fails.
    pub fn verify_bindings(&self) -> Result<()> {
        let primary = self.primary_key.public_key();
        self.details.verify_bindings(primary)?;
        self.public_subkeys
            .iter()
            .try_for_each(|k| k.verify_bindings(primary))?;
        self.secret_subkeys
            .iter()
            .try_for_each(|k| k.verify_bindings(primary))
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
        armor::write(
            self,
            BlockType::PrivateKey,
            writer,
            opts.headers,
            opts.include_checksum && self.primary_key.version() != crate::types::KeyVersion::V6,
        )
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

    /// The public key, every subkey public.
    #[must_use]
    pub fn to_public_key(&self) -> SignedPublicKey {
        self.clone().into()
    }
}

impl Serialize for SignedSecretKey {
    fn to_writer<W: io::Write>(&self, w: &mut W) -> Result<()> {
        self.primary_key.to_writer_with_header(w)?;
        self.details.to_writer(w)?;
        self.public_subkeys
            .iter()
            .try_for_each(|k| k.to_writer(w))?;
        self.secret_subkeys.iter().try_for_each(|k| k.to_writer(w))
    }

    fn write_len(&self) -> usize {
        let subkeys = self
            .public_subkeys
            .iter()
            .map(Serialize::write_len)
            .chain(self.secret_subkeys.iter().map(Serialize::write_len));
        subkeys.fold(
            self.primary_key
                .write_len_with_header()
                .saturating_add(self.details.write_len()),
            usize::saturating_add,
        )
    }
}

impl Deref for SignedSecretKey {
    type Target = packet::SecretKey;

    fn deref(&self) -> &Self::Target {
        &self.primary_key
    }
}

impl Imprint for SignedSecretKey {
    fn imprint(&self, hash: crate::crypto::hash::HashAlgorithm) -> Result<Vec<u8>> {
        self.primary_key.imprint(hash)
    }
}

impl From<SignedSecretKey> for SignedPublicKey {
    fn from(value: SignedSecretKey) -> Self {
        let mut subkeys = value.public_subkeys;
        subkeys.extend(
            value
                .secret_subkeys
                .into_iter()
                .map(SignedPublicSubKey::from),
        );
        Self::new(
            value.primary_key.public_key().clone(),
            value.details,
            subkeys,
        )
    }
}

/// A secret subkey with its binding signatures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedSecretSubKey {
    /// The subkey.
    pub key: packet::SecretSubkey,
    /// Its bindings and revocations.
    pub signatures: Vec<Signature>,
}

impl SignedSecretSubKey {
    /// The subkey, keeping only bindings and revocations.
    #[must_use]
    pub fn new(key: packet::SecretSubkey, mut signatures: Vec<Signature>) -> Self {
        signatures.retain(|s| {
            matches!(
                s.typ(),
                Some(SignatureType::SubkeyBinding | SignatureType::SubkeyRevocation)
            )
        });
        Self { key, signatures }
    }

    /// Verifies every binding by the primary `key`, and for signing
    /// subkeys the embedded primary key binding.
    ///
    /// # Errors
    ///
    /// If there is none, or any fails.
    pub fn verify_bindings<V: VerifyingKey + Serialize>(&self, key: &V) -> Result<()> {
        verify_subkey_bindings(&self.signatures, key, self.key.public_key())
    }

    /// The public half.
    #[must_use]
    pub fn signed_public_key(&self) -> SignedPublicSubKey {
        SignedPublicSubKey::new(self.key.public_key().clone(), self.signatures.clone())
    }
}

impl Deref for SignedSecretSubKey {
    type Target = packet::SecretSubkey;

    fn deref(&self) -> &Self::Target {
        &self.key
    }
}

impl Imprint for SignedSecretSubKey {
    fn imprint(&self, hash: crate::crypto::hash::HashAlgorithm) -> Result<Vec<u8>> {
        self.key.imprint(hash)
    }
}

impl Serialize for SignedSecretSubKey {
    fn to_writer<W: io::Write>(&self, w: &mut W) -> Result<()> {
        self.key.to_writer_with_header(w)?;
        self.signatures
            .iter()
            .try_for_each(|s| s.to_writer_with_header(w))
    }

    fn write_len(&self) -> usize {
        self.signatures
            .iter()
            .map(PacketTrait::write_len_with_header)
            .fold(self.key.write_len_with_header(), usize::saturating_add)
    }
}

impl From<SignedSecretSubKey> for SignedPublicSubKey {
    fn from(value: SignedSecretSubKey) -> Self {
        Self::new(value.key.public_key().clone(), value.signatures)
    }
}
