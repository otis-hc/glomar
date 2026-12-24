//! Packet tags, lengths and header formats (RFC 9580 §4.2, §5).

use std::io::{BufRead, Write};

use crate::errors::Result;
use crate::util::{code_enum, write_be_u32, write_u8};

/// The length field of a packet header (RFC 9580 §4.2.1).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum PacketLength {
    /// A known length.
    Fixed(u32),
    /// Until the end of input (legacy headers only).
    Indeterminate,
    /// A partial body of this many bytes, more following.
    Partial(u32),
}

impl PacketLength {
    /// The length of a new-format encoding of the fixed length `len`.
    #[must_use]
    pub const fn fixed_encoding_len(len: u32) -> usize {
        if len < 192 {
            1
        } else if len < 8384 {
            2
        } else {
            5
        }
    }

    /// Reads a new-format length.
    ///
    /// # Errors
    ///
    /// If the reader ends early.
    pub fn try_from_reader<R: BufRead>(mut r: R) -> std::io::Result<Self> {
        let mut first = [0];
        r.read_exact(&mut first)?;
        let [first] = first;
        Ok(match first {
            0..=191 => Self::Fixed(first.into()),
            192..=223 => {
                let mut second = [0];
                r.read_exact(&mut second)?;
                let high = u32::from(first.wrapping_sub(192)) << 8;
                Self::Fixed(high.wrapping_add(u32::from(second[0])).wrapping_add(192))
            }
            224..=254 => Self::Partial(1 << (first & 0x1f)),
            255 => {
                let mut len = [0; 4];
                r.read_exact(&mut len)?;
                Self::Fixed(u32::from_be_bytes(len))
            }
        })
    }

    /// The length, unless indeterminate.
    #[must_use]
    pub const fn maybe_len(&self) -> Option<u32> {
        match self {
            Self::Fixed(len) | Self::Partial(len) => Some(*len),
            Self::Indeterminate => None,
        }
    }

    /// Writes the new-format encoding.
    ///
    /// # Errors
    ///
    /// For an indeterminate length, or a partial one that is not a power of
    /// two from 1 to 2^30.
    pub fn to_writer_new<W: Write>(&self, writer: &mut W) -> Result<()> {
        match *self {
            Self::Fixed(len) if len < 192 => write_u8(writer, u8::try_from(len)?),
            Self::Fixed(len) if len < 8384 => {
                let len = len.wrapping_sub(192);
                write_u8(writer, u8::try_from((len >> 8).wrapping_add(192))?)?;
                write_u8(writer, u8::try_from(len & 0xff)?)
            }
            Self::Fixed(len) => {
                write_u8(writer, 255)?;
                write_be_u32(writer, len)
            }
            Self::Partial(len) if len.is_power_of_two() && len <= 1 << 30 => write_u8(
                writer,
                u8::try_from(len.trailing_zeros())?.wrapping_add(224),
            ),
            Self::Partial(_) => bail!("invalid partial length {self:?}"),
            Self::Indeterminate => bail!("indeterminate length in a new-format header"),
        }
    }
}

/// A packet tag (RFC 9580 §5).
#[derive(Debug, PartialEq, Eq, Clone, Copy, Hash)]
#[non_exhaustive]
pub enum Tag {
    /// 1.
    PublicKeyEncryptedSessionKey,
    /// 2.
    Signature,
    /// 3.
    SymKeyEncryptedSessionKey,
    /// 4.
    OnePassSignature,
    /// 5.
    SecretKey,
    /// 6.
    PublicKey,
    /// 7.
    SecretSubkey,
    /// 8.
    CompressedData,
    /// 9.
    SymEncryptedData,
    /// 10.
    Marker,
    /// 11.
    LiteralData,
    /// 12.
    Trust,
    /// 13.
    UserId,
    /// 14.
    PublicSubkey,
    /// 17.
    UserAttribute,
    /// 18.
    SymEncryptedProtectedData,
    /// 19.
    ModDetectionCode,
    /// 20: LibrePGP's OCB Encrypted Data.
    GnupgAeadData,
    /// 21.
    Padding,
    /// 0.
    Invalid(InvalidTag),
    /// 22 to 39.
    UnassignedCritical(UnassignedCriticalTag),
    /// 40 to 59.
    UnassignedNonCritical(UnassignedNonCriticalTag),
    /// 60 to 63.
    Experimental(ExperimentalTag),
}

impl Tag {
    /// The new-format header octet for this tag.
    #[must_use]
    pub fn encode(self) -> u8 {
        0b1100_0000 | u8::from(self)
    }
}

impl From<u8> for Tag {
    fn from(value: u8) -> Self {
        match value {
            1 => Self::PublicKeyEncryptedSessionKey,
            2 => Self::Signature,
            3 => Self::SymKeyEncryptedSessionKey,
            4 => Self::OnePassSignature,
            5 => Self::SecretKey,
            6 => Self::PublicKey,
            7 => Self::SecretSubkey,
            8 => Self::CompressedData,
            9 => Self::SymEncryptedData,
            10 => Self::Marker,
            11 => Self::LiteralData,
            12 => Self::Trust,
            13 => Self::UserId,
            14 => Self::PublicSubkey,
            17 => Self::UserAttribute,
            18 => Self::SymEncryptedProtectedData,
            19 => Self::ModDetectionCode,
            20 => Self::GnupgAeadData,
            21 => Self::Padding,
            22..=39 => Self::UnassignedCritical(UnassignedCriticalTag(value)),
            40..=59 => Self::UnassignedNonCritical(UnassignedNonCriticalTag(value)),
            60..=63 => Self::Experimental(ExperimentalTag(value)),
            _ => Self::Invalid(InvalidTag(value)),
        }
    }
}

impl From<Tag> for u8 {
    fn from(tag: Tag) -> Self {
        match tag {
            Tag::PublicKeyEncryptedSessionKey => 1,
            Tag::Signature => 2,
            Tag::SymKeyEncryptedSessionKey => 3,
            Tag::OnePassSignature => 4,
            Tag::SecretKey => 5,
            Tag::PublicKey => 6,
            Tag::SecretSubkey => 7,
            Tag::CompressedData => 8,
            Tag::SymEncryptedData => 9,
            Tag::Marker => 10,
            Tag::LiteralData => 11,
            Tag::Trust => 12,
            Tag::UserId => 13,
            Tag::PublicSubkey => 14,
            Tag::UserAttribute => 17,
            Tag::SymEncryptedProtectedData => 18,
            Tag::ModDetectionCode => 19,
            Tag::GnupgAeadData => 20,
            Tag::Padding => 21,
            Tag::Invalid(InvalidTag(t))
            | Tag::UnassignedCritical(UnassignedCriticalTag(t))
            | Tag::UnassignedNonCritical(UnassignedNonCriticalTag(t))
            | Tag::Experimental(ExperimentalTag(t)) => t,
        }
    }
}

macro_rules! tag_range {
    ($($(#[$meta:meta])* $name:ident: $range:pat,)+) => {$(
        $(#[$meta])*
        #[derive(Debug, PartialEq, Eq, Clone, Copy, Hash)]
        pub struct $name(u8);

        impl $name {
            /// The tag, if `tag` is in this range.
            #[must_use]
            pub const fn new(tag: u8) -> Option<Self> {
                match tag {
                    $range => Some(Self(tag)),
                    _ => None,
                }
            }
        }

        impl From<$name> for u8 {
            fn from(tag: $name) -> Self {
                tag.0
            }
        }
    )+};
}

tag_range! {
    /// A tag of 0 or above 63.
    InvalidTag: 0 | 64..,
    /// A tag from 22 to 39: unknown, and critical (RFC 9580 §4.3).
    UnassignedCriticalTag: 22..=39,
    /// A tag from 40 to 59: unknown, and skipped (RFC 9580 §4.3).
    UnassignedNonCriticalTag: 40..=59,
    /// A tag from 60 to 63, for private or experimental use.
    ExperimentalTag: 60..=63,
}

/// The packet header format (RFC 9580 §4.2).
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default, Hash)]
pub enum PacketHeaderVersion {
    /// The legacy format.
    Old,
    /// The OpenPGP format.
    #[default]
    New,
}

impl TryFrom<u8> for PacketHeaderVersion {
    type Error = u8;

    fn try_from(value: u8) -> Result<Self, u8> {
        match value {
            0 => Ok(Self::Old),
            1 => Ok(Self::New),
            other => Err(other),
        }
    }
}

impl PacketHeaderVersion {
    /// The length of a header for a body of `len` bytes.
    #[must_use]
    pub fn header_len(self, len: usize) -> usize {
        let len = u32::try_from(len).unwrap_or(u32::MAX);
        match self {
            Self::Old if len < 256 => 2,
            Self::Old if len < 65536 => 3,
            Self::Old => 5,
            Self::New => PacketLength::fixed_encoding_len(len).saturating_add(1),
        }
    }

    /// Writes a header with tag `tag` for a body of `len` bytes.
    ///
    /// # Errors
    ///
    /// If writing fails, or a legacy header gets a tag above 15.
    pub fn write_header(self, writer: &mut impl Write, tag: Tag, len: usize) -> Result<()> {
        let len = u32::try_from(len)?;
        match self {
            Self::Old => {
                let tag = u8::from(tag);
                ensure!(tag < 16, "tag {tag} needs a new-format header");
                let tag = 0b1000_0000 | (tag << 2);
                if len < 256 {
                    write_u8(writer, tag)?;
                    write_u8(writer, u8::try_from(len)?)
                } else if len < 65536 {
                    write_u8(writer, tag | 1)?;
                    Ok(writer.write_all(&u16::try_from(len)?.to_be_bytes())?)
                } else {
                    write_u8(writer, tag | 2)?;
                    write_be_u32(writer, len)
                }
            }
            Self::New => {
                write_u8(writer, tag.encode())?;
                PacketLength::Fixed(len).to_writer_new(writer)
            }
        }
    }
}

code_enum! {
    /// A key version (RFC 9580 §5.5.2).
    #[derive(Default)]
    pub enum KeyVersion {
        /// Version 2, legacy.
        V2 = 2,
        /// Version 3, legacy.
        V3 = 3,
        /// Version 4 (RFC 4880).
        #[default]
        V4 = 4,
        /// LibrePGP's version 5.
        V5 = 5,
        /// Version 6 (RFC 9580).
        V6 = 6,
        ;
        /// Any other version.
        Other(u8),
    }
}

impl PartialOrd for KeyVersion {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        u8::from(*self).partial_cmp(&u8::from(*other))
    }
}

impl KeyVersion {
    /// Whether a subkey of this version may belong to a `primary` key of
    /// that one: the same, or LibrePGP's v5 under v4, as GnuPG adds Kyber
    /// subkeys.
    pub(crate) fn fits_primary(self, primary: Self) -> bool {
        self == primary || (self == Self::V5 && primary == Self::V4)
    }

    /// The length of a fingerprint of this version.
    #[must_use]
    pub const fn fingerprint_len(&self) -> Option<usize> {
        match self {
            Self::V2 | Self::V3 => Some(16),
            Self::V4 => Some(20),
            Self::V5 | Self::V6 => Some(32),
            Self::Other(_) => None,
        }
    }
}

code_enum! {
    /// A Public-Key Encrypted Session Key packet version (RFC 9580 §5.1).
    pub enum PkeskVersion {
        /// Version 3.
        V3 = 3,
        /// Version 6.
        V6 = 6,
        ;
        /// Any other version.
        Other(u8),
    }
}

code_enum! {
    /// A Symmetric-Key Encrypted Session Key packet version (RFC 9580 §5.3).
    pub enum SkeskVersion {
        /// Version 4.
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
