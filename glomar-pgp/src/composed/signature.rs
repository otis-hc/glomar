//! Detached signatures, and the subpackets signing adds.

use std::io::{Read, Write};
use std::iter::Peekable;

use super::shared::Many;
use super::{ArmorOptions, Deserializable};
use crate::armor::{self, BlockType};
use crate::crypto::hash::HashAlgorithm;
use crate::errors::Result;
use crate::packet::{
    Packet, PacketTrait, Signature, SignatureConfig, SignatureType, Subpacket, SubpacketData,
};
use crate::ser::Serialize;
use crate::types::{KeyVersion, Password, SigningKey, Tag, Timestamp, VerifyingKey};

/// The subpackets of a new signature.
#[derive(Debug, Default)]
pub enum SubpacketConfig {
    /// The issuer fingerprint and creation time, hashed, and for v4 keys
    /// the issuer key ID, unhashed.
    #[default]
    Default,
    /// Exactly these.
    UserDefined {
        /// The hashed subpackets.
        hashed: Vec<Subpacket>,
        /// The unhashed subpackets.
        unhashed: Vec<Subpacket>,
    },
}

impl SubpacketConfig {
    pub(crate) fn to_subpackets(
        &self,
        signer: &dyn SigningKey,
    ) -> Result<(Vec<Subpacket>, Vec<Subpacket>)> {
        match self {
            Self::Default => {
                let hashed = vec![
                    Subpacket::regular(SubpacketData::IssuerFingerprint(signer.fingerprint()))?,
                    Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now()))?,
                ];
                let mut unhashed = Vec::new();
                if signer.version() <= KeyVersion::V4 {
                    unhashed.push(Subpacket::regular(SubpacketData::IssuerKeyId(
                        signer.legacy_key_id(),
                    ))?);
                }
                Ok((hashed, unhashed))
            }
            Self::UserDefined { hashed, unhashed } => Ok((hashed.clone(), unhashed.clone())),
        }
    }
}

/// A config for `key` of type `typ`, with `subpackets`.
pub(crate) fn document_config<R: rand_core::CryptoRng + rand_core::RngCore>(
    rng: R,
    typ: SignatureType,
    key: &dyn SigningKey,
    hash_algorithm: HashAlgorithm,
    subpackets: &SubpacketConfig,
) -> Result<SignatureConfig> {
    let mut config = match key.version() {
        KeyVersion::V4 => SignatureConfig::v4(typ, key.algorithm(), hash_algorithm),
        KeyVersion::V6 => SignatureConfig::v6(rng, typ, key.algorithm(), hash_algorithm)?,
        v => bail!("unsupported key version: {v:?}"),
    };
    (config.hashed_subpackets, config.unhashed_subpackets) = subpackets.to_subpackets(key)?;
    Ok(config)
}

/// A signature over data kept elsewhere.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetachedSignature {
    /// The signature.
    pub signature: Signature,
}

macro_rules! sign_fns {
    ($($(#[$meta:meta])* $name:ident, $with:ident, $typ:ident;)+) => {$(
        $(#[$meta])*
        ///
        /// # Errors
        ///
        /// If reading or signing fails.
        pub fn $name<RNG: rand_core::CryptoRng + rand_core::RngCore, R: Read>(
            rng: RNG,
            key: &impl SigningKey,
            key_pw: &Password,
            hash_algorithm: HashAlgorithm,
            data: R,
        ) -> Result<Self> {
            Self::$with(rng, key, key_pw, hash_algorithm, data, SubpacketConfig::Default)
        }

        $(#[$meta])*
        /// With `subpackets`.
        ///
        /// # Errors
        ///
        /// If reading or signing fails.
        pub fn $with<RNG: rand_core::CryptoRng + rand_core::RngCore, R: Read>(
            rng: RNG,
            key: &impl SigningKey,
            key_pw: &Password,
            hash_algorithm: HashAlgorithm,
            data: R,
            subpackets: SubpacketConfig,
        ) -> Result<Self> {
            let config = document_config(rng, SignatureType::$typ, key, hash_algorithm, &subpackets)?;
            Ok(Self::new(config.sign(key, key_pw, data)?))
        }
    )+};
}

impl DetachedSignature {
    /// Wraps `signature`.
    #[must_use]
    pub const fn new(signature: Signature) -> Self {
        Self { signature }
    }

    sign_fns! {
        /// Signs binary `data`.
        sign_binary_data, sign_binary_data_with_subpackets, Binary;
        /// Signs text `data`, its line endings hashed as CR LF.
        sign_text_data, sign_text_data_with_subpackets, Text;
    }

    /// Writes the signature armored.
    ///
    /// # Errors
    ///
    /// If writing fails.
    pub fn to_armored_writer(&self, writer: &mut impl Write, opts: ArmorOptions<'_>) -> Result<()> {
        armor::write(
            self,
            BlockType::Signature,
            writer,
            opts.headers,
            opts.include_checksum,
        )
    }

    /// The signature armored.
    ///
    /// # Errors
    ///
    /// If serializing fails.
    pub fn to_armored_bytes(&self, opts: ArmorOptions<'_>) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.to_armored_writer(&mut out, opts)?;
        Ok(out)
    }

    /// The signature armored.
    ///
    /// # Errors
    ///
    /// If serializing fails.
    pub fn to_armored_string(&self, opts: ArmorOptions<'_>) -> Result<String> {
        Ok(String::from_utf8(self.to_armored_bytes(opts)?).map_err(|e| e.utf8_error())?)
    }

    /// Verifies the signature over `content` with `key`.
    ///
    /// # Errors
    ///
    /// Unless it verifies.
    pub fn verify(&self, key: &impl VerifyingKey, content: &[u8]) -> Result<()> {
        self.signature.verify(key, content)
    }
}

impl Serialize for DetachedSignature {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        self.signature.to_writer_with_header(w)
    }

    fn write_len(&self) -> usize {
        self.signature.write_len_with_header()
    }
}

impl Deserializable for DetachedSignature {
    fn from_packets<'a, I: Iterator<Item = Result<Packet>> + 'a>(
        packets: Peekable<I>,
    ) -> Many<'a, Self> {
        Box::new(SignatureParser { source: packets })
    }

    fn matches_block_type(typ: BlockType) -> bool {
        matches!(typ, BlockType::Signature)
    }
}

/// The signatures of a packet stream.
pub struct SignatureParser<I: Iterator<Item = Result<Packet>>> {
    source: Peekable<I>,
}

opaque_debug!(SignatureParser<I: Iterator<Item = Result<Packet>>>);

impl<I: Iterator<Item = Result<Packet>>> Iterator for SignatureParser<I> {
    type Item = Result<DetachedSignature>;

    fn next(&mut self) -> Option<Self::Item> {
        Some(self.source.next()?.and_then(|packet| match packet.tag() {
            Tag::Signature => Signature::try_from(packet).map(DetachedSignature::new),
            tag => Err(format_err!("unexpected packet {tag:?}")),
        }))
    }
}
