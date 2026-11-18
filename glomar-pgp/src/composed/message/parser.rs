//! Parsing a message's structure (RFC 9580 §10.3).

use std::io::{self, BufRead, BufReader};
use std::path::Path;

use super::reader::{
    CompressedDataReader, LiteralDataReader, PacketBodyReader, SignatureManyReader, SignaturePacket,
};
use super::types::{Edata, Esk, Message, MessageReader};
use crate::armor::{self, BlockType, DearmorOptions};
use crate::composed::shared::is_binary;
use crate::errors::Result;
use crate::packet::{
    OnePassSignature, PacketParser, ProtectedDataConfig, Signature, SymEncryptedProtectedDataConfig,
};
use crate::types::{PkeskVersion, SkeskVersion, Tag};

/// Whether a packet of `tag` may be skipped wherever it appears.
const fn is_skippable(tag: Tag) -> bool {
    matches!(
        tag,
        Tag::Marker | Tag::Padding | Tag::UnassignedNonCritical(_) | Tag::Experimental(_)
    )
}

fn drain(packet: &mut PacketBodyReader<MessageReader<'_>>) -> io::Result<()> {
    io::copy(packet, &mut io::sink()).map(|_| ())
}

/// Parses the next message of `source`.
fn parse(source: MessageReader<'_>, is_nested: bool) -> Result<Option<Message<'_>>> {
    let mut signatures = Vec::new();
    let mut is_first = !is_nested;
    let mut parser = PacketParser::new(source);
    loop {
        let Some(packet) = parser.next_owned() else {
            return Ok(None);
        };
        let mut packet = packet?;
        let tag = packet.packet_header().tag();
        let is_nested_now = if is_first { is_nested } else { true };
        if !is_skippable(tag) {
            is_first = false;
        }
        let message = match tag {
            Tag::SymKeyEncryptedSessionKey
            | Tag::PublicKeyEncryptedSessionKey
            | Tag::SymEncryptedData
            | Tag::SymEncryptedProtectedData
            | Tag::GnupgAeadData => encrypted(tag, packet, is_nested_now)?,
            Tag::Signature | Tag::OnePassSignature if signatures.len() >= MAX_SIGNATURES => {
                bail!("more than {MAX_SIGNATURES} signatures on one message")
            }
            Tag::Signature => {
                let header = packet.packet_header();
                signatures.push(SignaturePacket::Signature {
                    signature: Signature::try_from_reader(header, &mut packet)?,
                });
                parser = PacketParser::new(packet.into_inner());
                continue;
            }
            Tag::OnePassSignature => {
                let header = packet.packet_header();
                signatures.push(SignaturePacket::Ops {
                    signature: OnePassSignature::try_from_reader(header, &mut packet)?,
                });
                parser = PacketParser::new(packet.into_inner());
                continue;
            }
            Tag::CompressedData => Message::Compressed {
                reader: CompressedDataReader::new(packet, false)?,
                is_nested: is_nested_now,
            },
            Tag::LiteralData => Message::Literal {
                reader: LiteralDataReader::new(packet)?,
                is_nested: is_nested_now,
            },
            tag if is_skippable(tag) => {
                drain(&mut packet)?;
                parser = PacketParser::new(packet.into_inner());
                continue;
            }
            tag => bail!("unexpected packet type: {tag:?}"),
        };
        if signatures.is_empty() {
            return Ok(Some(message));
        }
        let reader = SignatureManyReader::new(signatures, Box::new(message));
        return Ok(Some(Message::Signed { reader, is_nested }));
    }
}

/// The session keys and encrypted data starting with `packet`, keeping
/// only the session key versions the data's version pairs with.
fn encrypted(
    tag: Tag,
    mut packet: PacketBodyReader<MessageReader<'_>>,
    is_nested: bool,
) -> Result<Message<'_>> {
    let mut esks = Vec::new();
    if !matches!(
        tag,
        Tag::SymKeyEncryptedSessionKey | Tag::PublicKeyEncryptedSessionKey
    ) {
        return Ok(Message::Encrypted {
            esk: esks,
            edata: Edata::try_from_reader(packet)?,
            is_nested,
        });
    }
    esks.push(Esk::try_from_reader(&mut packet)?);
    let mut parser = PacketParser::new(packet.into_inner());
    loop {
        let mut packet = parser
            .next_owned()
            .ok_or_else(|| format_err!("missing encrypted data packet"))??;
        match packet.packet_header().tag() {
            Tag::SymKeyEncryptedSessionKey | Tag::PublicKeyEncryptedSessionKey => {
                ensure!(
                    esks.len() < MAX_ESKS,
                    "more than {MAX_ESKS} session key packets"
                );
                esks.push(Esk::try_from_reader(&mut packet)?);
            }
            Tag::SymEncryptedData | Tag::SymEncryptedProtectedData | Tag::GnupgAeadData => {
                let edata = Edata::try_from_reader(packet)?;
                let (pkesk, skesk): (PkeskVersion, &[SkeskVersion]) = match &edata {
                    Edata::SymEncryptedData { .. } => (PkeskVersion::V3, &[SkeskVersion::V4]),
                    Edata::SymEncryptedProtectedData { reader } => match reader.config() {
                        ProtectedDataConfig::Seipd(SymEncryptedProtectedDataConfig::V1) => {
                            (PkeskVersion::V3, &[SkeskVersion::V4])
                        }
                        ProtectedDataConfig::Seipd(SymEncryptedProtectedDataConfig::V2 {
                            ..
                        }) => (PkeskVersion::V6, &[SkeskVersion::V6]),
                        ProtectedDataConfig::GnupgAead(_) => {
                            bail!("GnupgAead config not allowed in SymEncryptedProtectedData")
                        }
                    },
                    Edata::GnupgAeadData { reader } => match reader.config() {
                        ProtectedDataConfig::GnupgAead(_) => {
                            (PkeskVersion::V3, &[SkeskVersion::V4, SkeskVersion::V5])
                        }
                        ProtectedDataConfig::Seipd(_) => {
                            bail!("Seipd config not allowed in GnupgAeadData")
                        }
                    },
                };
                esks.retain(|esk| match esk {
                    Esk::PublicKeyEncryptedSessionKey(k) => k.version() == pkesk,
                    Esk::SymKeyEncryptedSessionKey(k) => skesk.contains(&k.version()),
                });
                return Ok(Message::Encrypted {
                    esk: esks,
                    edata,
                    is_nested,
                });
            }
            Tag::Padding | Tag::Marker => drain(&mut packet)?,
            tag => bail!("unexpected tag in an encrypted message: {tag:?}"),
        }
        parser = PacketParser::new(packet.into_inner());
    }
}

/// Compressed or encrypted layers around a message. Every layer holds a
/// decoder (a BZip2 one ~8 MiB, an AEAD one up to three 4 MiB chunks) and
/// re-reads the data of the ones inside it; real messages use two or three.
/// GnuPG allows 32 and Sequoia 16.
const MAX_NESTING: usize = 8;

/// Signatures on one layer: each hashes all of the data again.
pub(crate) const MAX_SIGNATURES: usize = 16;

/// Session key packets before one encrypted packet; a message to many
/// recipients has one each.
const MAX_ESKS: usize = 1024;

impl<'a> Message<'a> {
    fn from_source(mut source: MessageReader<'a>, is_nested: bool) -> Result<Self> {
        ensure!(
            source.depth() <= MAX_NESTING,
            "message nested deeper than {MAX_NESTING} compressed or encrypted layers"
        );
        parse(source, is_nested)?.ok_or_else(|| format_err!("no valid OpenPGP message found"))
    }

    /// Parses binary `source`.
    ///
    /// # Errors
    ///
    /// If it holds no valid message.
    pub fn from_bytes<R: BufRead + std::fmt::Debug + Send + 'a>(source: R) -> Result<Self> {
        Self::from_source(MessageReader::Reader(Box::new(source)), false)
    }

    pub(super) fn from_edata(edata: Edata<'a>, is_nested: bool) -> Result<Self> {
        Self::from_source(MessageReader::Edata(Box::new(edata)), is_nested)
    }

    pub(super) fn from_compressed(
        reader: CompressedDataReader<MessageReader<'a>>,
        is_nested: bool,
    ) -> Result<Self> {
        Self::from_source(MessageReader::Compressed(Box::new(reader)), is_nested)
    }

    /// Parses the armored file at `path`.
    ///
    /// # Errors
    ///
    /// If it cannot be read or holds no valid message.
    pub fn from_armor_file<P: AsRef<Path>>(path: P) -> Result<(Self, armor::Headers)> {
        Self::from_armor(BufReader::new(std::fs::File::open(path)?))
    }

    /// Parses armored `data`.
    ///
    /// # Errors
    ///
    /// If it holds no valid message.
    pub fn from_string(data: &'a str) -> Result<(Self, armor::Headers)> {
        Self::from_armor(data.as_bytes())
    }

    /// Parses the binary file at `path`.
    ///
    /// # Errors
    ///
    /// If it cannot be read or holds no valid message.
    pub fn from_file<P: AsRef<Path>>(path: P) -> Result<Self> {
        Self::from_bytes(BufReader::new(std::fs::File::open(path)?))
    }

    /// Parses armored `input`.
    ///
    /// # Errors
    ///
    /// If it holds no valid message.
    pub fn from_armor<R: BufRead + std::fmt::Debug + Send + 'a>(
        input: R,
    ) -> Result<(Self, armor::Headers)> {
        Self::from_armor_with_options(input, DearmorOptions::default())
    }

    /// Parses armored `input`, dearmored with `opt`.
    ///
    /// # Errors
    ///
    /// If it holds no valid message.
    pub fn from_armor_with_options<R: BufRead + std::fmt::Debug + Send + 'a>(
        input: R,
        opt: DearmorOptions,
    ) -> Result<(Self, armor::Headers)> {
        let mut dearmor = armor::Dearmor::with_options(input, opt);
        dearmor.read_header()?;
        let typ = dearmor
            .typ
            .ok_or_else(|| format_err!("dearmor failed to retrieve armor type"))?;
        match typ {
            BlockType::File | BlockType::Message | BlockType::MultiPartMessage(..) => {
                let headers = dearmor.headers.clone();
                Ok((Self::from_bytes(BufReader::new(dearmor))?, headers))
            }
            _ => Err(unimplemented_err!("key format {typ:?}")),
        }
    }

    /// Parses `source`, armored or not.
    ///
    /// # Errors
    ///
    /// If it holds no valid message.
    pub fn from_reader<R: BufRead + std::fmt::Debug + Send + 'a>(
        mut source: R,
    ) -> Result<(Self, Option<armor::Headers>)> {
        if is_binary(&mut source)? {
            Ok((Self::from_bytes(source)?, None))
        } else {
            let (message, headers) = Self::from_armor(source)?;
            Ok((message, Some(headers)))
        }
    }
}
