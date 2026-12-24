//! Transferable public keys.

use std::io;
use std::iter::Peekable;

use super::SignedKeyDetails;
use super::parser::next;
use crate::armor::{self, BlockType};
use crate::composed::{
    ArmorOptions, Deserializable, key::KeyDetails as UnsignedDetails, shared::Many,
};
use crate::crypto::hash::HashAlgorithm;
use crate::errors::Result;
use crate::packet::{self, Packet, PacketTrait, Signature, SignatureType, delegate_key_details};
use crate::ser::Serialize;
use crate::types::{
    EncryptionKey, EskType, KeyDetails, Password, PkeskBytes, SignatureBytes, SigningKey, Tag,
    VerifyingKey,
};

/// A public key with its identities, signatures and subkeys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedPublicKey {
    /// The primary key.
    pub primary_key: packet::PublicKey,
    /// Its signatures and identities.
    pub details: SignedKeyDetails,
    /// The subkeys.
    pub public_subkeys: Vec<SignedPublicSubKey>,
}

/// The public keys of a packet stream.
pub struct SignedPublicKeyParser<I: Iterator<Item = Result<Packet>>> {
    inner: Peekable<I>,
}

opaque_debug!(SignedPublicKeyParser<I: Iterator<Item = Result<Packet>>>);

impl<I: Iterator<Item = Result<Packet>>> SignedPublicKeyParser<I> {
    /// Parses `packets`.
    pub const fn from_packets(packets: Peekable<I>) -> Self {
        Self { inner: packets }
    }

    /// The packets not parsed yet.
    pub fn into_inner(self) -> Peekable<I> {
        self.inner
    }
}

impl<I: Iterator<Item = Result<Packet>>> Iterator for SignedPublicKeyParser<I> {
    type Item = Result<SignedPublicKey>;

    fn next(&mut self) -> Option<Self::Item> {
        let parts = next::<_, packet::PublicKey>(&mut self.inner, Tag::PublicKey, false)?;
        Some(parts.map(|(key, details, subkeys, _)| SignedPublicKey::new(key, details, subkeys)))
    }
}

impl Deserializable for SignedPublicKey {
    fn from_packets<'a, I: Iterator<Item = Result<Packet>> + 'a>(
        packets: Peekable<I>,
    ) -> Many<'a, Self> {
        Box::new(SignedPublicKeyParser::from_packets(packets))
    }

    fn matches_block_type(typ: BlockType) -> bool {
        matches!(typ, BlockType::PublicKey | BlockType::File)
    }
}

impl SignedPublicKey {
    /// The key, dropping subkeys without binding signatures.
    #[must_use]
    pub fn new(
        primary_key: packet::PublicKey,
        details: SignedKeyDetails,
        mut public_subkeys: Vec<SignedPublicSubKey>,
    ) -> Self {
        public_subkeys.retain(|k| !k.signatures.is_empty());
        Self {
            primary_key,
            details,
            public_subkeys,
        }
    }

    /// Verifies every self-signature and subkey binding.
    ///
    /// A correctly signed revocation passes this check. Use
    /// [`Self::validate_at`] to select a key for an operation.
    ///
    /// # Errors
    ///
    /// If any fails.
    pub fn verify_bindings(&self) -> Result<()> {
        self.details.verify_bindings(&self.primary_key)?;
        self.public_subkeys
            .iter()
            .try_for_each(|k| k.verify_bindings(&self.primary_key))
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
            BlockType::PublicKey,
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

    /// Signs `details` with `primary_signer`, the secret half of
    /// `primary_key`.
    ///
    /// # Errors
    ///
    /// If the signer is another key, or signing fails.
    pub fn bind_with_signing_key<R, K>(
        rng: R,
        primary_signer: &K,
        primary_key: packet::PublicKey,
        details: UnsignedDetails,
        key_pw: &Password,
        public_subkeys: Vec<SignedPublicSubKey>,
    ) -> Result<Self>
    where
        R: rand_core::CryptoRng + rand_core::RngCore,
        K: SigningKey,
    {
        ensure!(
            primary_signer.fingerprint() == primary_key.fingerprint(),
            "Signing key fingerprint must match primary public key fingerprint"
        );
        let details = details.sign(rng, primary_signer, &primary_key, key_pw)?;
        Ok(Self {
            primary_key,
            details,
            public_subkeys,
        })
    }
}

impl EncryptionKey for SignedPublicKey {
    fn encrypt<R: rand_core::CryptoRng + rand_core::RngCore>(
        &self,
        rng: R,
        plain: &[u8],
        typ: EskType,
    ) -> Result<PkeskBytes> {
        self.primary_key.encrypt(rng, plain, typ)
    }
}

impl VerifyingKey for SignedPublicKey {
    fn verify(&self, hash: HashAlgorithm, data: &[u8], sig: &SignatureBytes) -> Result<()> {
        self.primary_key.verify(hash, data, sig)
    }
}

impl Serialize for SignedPublicKey {
    fn to_writer<W: io::Write>(&self, w: &mut W) -> Result<()> {
        self.primary_key.to_writer_with_header(w)?;
        self.details.to_writer(w)?;
        self.public_subkeys.iter().try_for_each(|k| k.to_writer(w))
    }

    fn write_len(&self) -> usize {
        self.public_subkeys.iter().map(Serialize::write_len).fold(
            self.primary_key
                .write_len_with_header()
                .saturating_add(self.details.write_len()),
            usize::saturating_add,
        )
    }
}

delegate_key_details!(SignedPublicKey, primary_key);

/// A public subkey with its binding signatures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedPublicSubKey {
    /// The subkey.
    pub key: packet::PublicSubkey,
    /// Its bindings and revocations.
    pub signatures: Vec<Signature>,
}

impl SignedPublicSubKey {
    /// The subkey, keeping only bindings and revocations.
    #[must_use]
    pub fn new(key: packet::PublicSubkey, mut signatures: Vec<Signature>) -> Self {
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
        verify_subkey_bindings(&self.signatures, key, &self.key)
    }
}

/// RFC 9580 §10.1.5: each binding verifies, and a signing subkey's carries
/// a valid back signature.
pub(super) fn verify_subkey_bindings<V, S>(
    signatures: &[Signature],
    primary: &V,
    subkey: &S,
) -> Result<()>
where
    V: VerifyingKey + Serialize,
    S: VerifyingKey + Serialize,
{
    ensure!(!signatures.is_empty(), "missing subkey bindings");
    for sig in signatures {
        sig.verify_subkey_binding(primary, subkey)?;
        if sig.key_flags().sign() {
            let backsig = sig.embedded_signature().ok_or_else(|| {
                format_err!("missing embedded signature for signing capable subkey")
            })?;
            backsig.verify_primary_key_binding(subkey, primary)?;
        }
    }
    Ok(())
}

impl EncryptionKey for SignedPublicSubKey {
    fn encrypt<R: rand_core::CryptoRng + rand_core::RngCore>(
        &self,
        rng: R,
        plain: &[u8],
        typ: EskType,
    ) -> Result<PkeskBytes> {
        self.key.encrypt(rng, plain, typ)
    }
}

impl VerifyingKey for SignedPublicSubKey {
    fn verify(&self, hash: HashAlgorithm, data: &[u8], sig: &SignatureBytes) -> Result<()> {
        self.key.verify(hash, data, sig)
    }
}

impl Serialize for SignedPublicSubKey {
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

delegate_key_details!(SignedPublicSubKey, key);
