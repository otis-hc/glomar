//! OpenPGP packets (RFC 9580 §5).

mod compressed_data;
mod gnupg_aead;
mod header;
mod key;
mod literal_data;
mod one_pass_signature;
mod parser;
mod pkesk;
mod seipd;
mod signature;
mod simple;
mod skesk;
mod user_attribute;
mod user_id;

use std::io::{BufRead, Write};

pub use crate::compression::Inflater;
pub use compressed_data::{CompressedData, Decompressor};
pub use gnupg_aead::{GnupgAeadData, GnupgAeadDataConfig};
pub use header::{NewPacketHeader, OldPacketHeader, PacketHeader};
pub(crate) use key::delegate_key_details;
pub use key::{PubKeyInner, PublicKey, PublicSubkey, SecretKey, SecretSubkey};
pub use literal_data::{DataMode, LiteralData, LiteralDataHeader};
pub use one_pass_signature::{OnePassSignature, OpsVersionSpecific};
pub use parser::PacketParser;
pub use pkesk::PublicKeyEncryptedSessionKey;
pub use seipd::{
    ProtectedDataConfig, StreamDecryptor, SymEncryptedData, SymEncryptedProtectedData,
    SymEncryptedProtectedDataConfig,
};
pub(crate) use signature::{DataHasher, V5Literal, bind_subkey, config_for};
pub use signature::{
    Features, KeyFlags, KnownFeatures, KnownFeaturesBuilder, KnownKeyFlags, KnownKeyFlagsBuilder,
    Notation, RevocationCode, Signature, SignatureConfig, SignatureHasher, SignatureType,
    SignatureVersion, SignatureVersionSpecific, Subpacket, SubpacketData, SubpacketLength,
    SubpacketType,
};
pub use simple::{Marker, ModDetectionCode, Padding, Trust};
pub use skesk::{AeadProps, SymKeyEncryptedSessionKey};
pub use user_attribute::{ImageHeader, ImageHeaderV1, UserAttribute, UserAttributeType};
pub use user_id::UserId;

use crate::errors::{Error, Result};
use crate::parsing::Reader;
use crate::ser::Serialize;
use crate::types::{PacketHeaderVersion, PacketLength, Tag};

/// The signature types that certify a User ID or attribute.
pub const CERTIFICATION_SIGNATURE_TYPES: &[SignatureType] = &[
    SignatureType::CertPositive,
    SignatureType::CertGeneric,
    SignatureType::CertCasual,
    SignatureType::CertPersona,
];

/// What every packet has: a header, and a body that serializes.
pub trait PacketTrait: Serialize {
    /// The header the packet was read or built with.
    fn packet_header(&self) -> &PacketHeader;

    /// The header format.
    fn packet_header_version(&self) -> PacketHeaderVersion {
        self.packet_header().version()
    }

    /// The tag.
    fn tag(&self) -> Tag {
        self.packet_header().tag()
    }

    /// Writes header and body. A fixed or partial length is recomputed
    /// in the original format; an indeterminate one is kept.
    ///
    /// # Errors
    ///
    /// If writing fails or the body is longer than 4 GiB.
    fn to_writer_with_header<W: Write>(&self, writer: &mut W) -> Result<()> {
        let header = self.packet_header();
        match header.packet_length() {
            PacketLength::Indeterminate => header.to_writer(writer)?,
            _ => header.with_len(self.write_len())?.to_writer(writer)?,
        }
        self.to_writer(writer)
    }

    /// The length [`Self::to_writer_with_header`] writes.
    fn write_len_with_header(&self) -> usize {
        let header = self.packet_header();
        let header_len = match header.packet_length() {
            PacketLength::Indeterminate => header.write_len(),
            _ => header
                .with_len(self.write_len())
                .map_or(6, |h| h.write_len()),
        };
        header_len.saturating_add(self.write_len())
    }
}

impl<T: PacketTrait> PacketTrait for &T {
    fn packet_header(&self) -> &PacketHeader {
        (*self).packet_header()
    }
}

/// Parses a body that must be consumed whole.
pub(crate) fn parse_body<T>(
    body: impl BufRead,
    parse: impl FnOnce(&mut Reader) -> Result<T>,
) -> Result<T> {
    let mut r = crate::parsing::reader_from(body)?;
    let value = parse(&mut r)?;
    if !r.is_empty() {
        return Err(Error::PacketTooLarge {
            size: u64::try_from(r.len())?,
        });
    }
    Ok(value)
}

macro_rules! packets {
    ($($variant:ident,)+) => {
        /// Any packet.
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub enum Packet {
            $(
                #[doc = concat!("A [`", stringify!($variant), "`].")]
                $variant($variant),
            )+
        }

        $(
            impl From<$variant> for Packet {
                fn from(packet: $variant) -> Self {
                    Self::$variant(packet)
                }
            }

            impl TryFrom<Packet> for $variant {
                type Error = Error;

                fn try_from(packet: Packet) -> Result<Self> {
                    match packet {
                        Packet::$variant(p) => Ok(p),
                        other => Err(format_err!("invalid packet type: {:?}", other.tag())),
                    }
                }
            }
        )+

        impl Serialize for Packet {
            fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
                match self {
                    $(Self::$variant(p) => p.to_writer_with_header(w),)+
                }
            }

            fn write_len(&self) -> usize {
                match self {
                    $(Self::$variant(p) => p.write_len_with_header(),)+
                }
            }
        }

        impl PacketTrait for Packet {
            fn packet_header(&self) -> &PacketHeader {
                match self {
                    $(Self::$variant(p) => p.packet_header(),)+
                }
            }
        }

        impl Packet {
            /// Parses the body of the packet `header` introduces.
            ///
            /// # Errors
            ///
            /// [`Error::PacketIncomplete`] if the body ends early, and
            /// [`Error::InvalidPacketContent`] around any other error,
            /// [`Error::Unsupported`] for a non-critical unknown tag.
            pub fn from_reader<R: BufRead>(header: PacketHeader, mut body: R) -> Result<Self> {
                let parsed = match header.tag() {
                    $(Tag::$variant => $variant::try_from_reader(header, &mut body).map(Self::from),)+
                    Tag::UnassignedNonCritical(id) => Err(unsupported_err!("non-critical packet type {id:?}")),
                    Tag::Experimental(id) => Err(unsupported_err!("experimental packet type {id:?}")),
                    tag => Err(format_err!("unexpected packet type {tag:?}")),
                };
                let leftover = std::io::copy(&mut body, &mut std::io::sink())?;
                match parsed {
                    Ok(_) if leftover > 0 => Err(Error::PacketTooLarge { size: leftover }),
                    Ok(packet) => Ok(packet),
                    Err(e @ Error::PacketIncomplete { .. }) => Err(e),
                    Err(Error::IO { source, backtrace }) if source.kind() == std::io::ErrorKind::UnexpectedEof => {
                        Err(Error::PacketIncomplete {
                            source: Box::new(crate::errors::ParsingError::UnexpectedEof { source, backtrace }),
                        })
                    }
                    Err(e) => Err(Error::InvalidPacketContent { source: Box::new(e) }),
                }
            }
        }
    };
}

packets! {
    CompressedData,
    PublicKey,
    PublicSubkey,
    SecretKey,
    SecretSubkey,
    LiteralData,
    Marker,
    ModDetectionCode,
    OnePassSignature,
    PublicKeyEncryptedSessionKey,
    Signature,
    SymEncryptedData,
    SymEncryptedProtectedData,
    SymKeyEncryptedSessionKey,
    Trust,
    UserAttribute,
    UserId,
    Padding,
    GnupgAeadData,
}
