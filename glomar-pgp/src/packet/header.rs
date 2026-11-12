//! Packet headers (RFC 9580 §4.2).

use std::io::{self, BufRead, Write};

use crate::bitfield::bitfield;
use crate::errors::Result;
use crate::ser::Serialize;
use crate::types::{PacketHeaderVersion, PacketLength, Tag};
use crate::util::{write_be_u32, write_u8};

bitfield! {
    /// The first octet of a legacy-format header.
    pub struct OldPacketHeader(u8) {
        /// The high bit, always set.
        padding: bool [7, 1] = true => PADDING_OFFSET, PADDING_BITS, set_padding, checked_set_padding;
        /// Set for the OpenPGP format, clear here.
        version: bool [6, 1] = false => VERSION_OFFSET, VERSION_BITS, set_version, checked_set_version;
        /// The tag, 0 to 15.
        tag: int [2, 4] => TAG_OFFSET, TAG_BITS, set_tag, checked_set_tag;
        /// The length encoding: 1, 2 or 4 octets, or indeterminate.
        length_type: int [0, 2] => LENGTH_TYPE_OFFSET, LENGTH_TYPE_BITS, set_length_type, checked_set_length_type;
    }
}

bitfield! {
    /// The first octet of an OpenPGP-format header.
    pub struct NewPacketHeader(u8) {
        /// The high bit, always set.
        padding: bool [7, 1] = true => PADDING_OFFSET, PADDING_BITS, set_padding, checked_set_padding;
        /// Set for the OpenPGP format.
        version: bool [6, 1] = true => VERSION_OFFSET, VERSION_BITS, set_version, checked_set_version;
        /// The tag.
        tag: int [0, 6] => TAG_OFFSET, TAG_BITS, set_tag, checked_set_tag;
    }
}

/// A packet header: format, tag and length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketHeader {
    /// The legacy format (RFC 9580 §4.2.2).
    Old {
        /// The first octet.
        header: OldPacketHeader,
        /// The body length.
        length: PacketLength,
    },
    /// The OpenPGP format (RFC 9580 §4.2.1).
    New {
        /// The first octet.
        header: NewPacketHeader,
        /// The body length.
        length: PacketLength,
    },
}

impl PacketHeader {
    /// The header of `version` for `tag` and `length`.
    ///
    /// # Errors
    ///
    /// For a legacy header with a tag above 15 or a partial length, or a
    /// new-format one with an indeterminate length.
    pub fn from_parts(
        version: PacketHeaderVersion,
        tag: Tag,
        length: PacketLength,
    ) -> Result<Self> {
        let tag_bits = u8::from(tag);
        match version {
            PacketHeaderVersion::Old => {
                ensure!(tag_bits < 16, "tag {tag:?} needs a new-format header");
                let length_type = match length {
                    PacketLength::Fixed(len) if len < 256 => 0,
                    PacketLength::Fixed(len) if len < 65536 => 1,
                    PacketLength::Fixed(_) => 2,
                    PacketLength::Indeterminate => 3,
                    PacketLength::Partial(_) => bail!("legacy headers have no partial lengths"),
                };
                let mut header = OldPacketHeader::new();
                header.set_tag(tag_bits);
                header.set_length_type(length_type);
                Ok(Self::Old { header, length })
            }
            PacketHeaderVersion::New => {
                ensure!(
                    length != PacketLength::Indeterminate,
                    "new-format headers have no indeterminate length"
                );
                let mut header = NewPacketHeader::new();
                header.set_tag(tag_bits);
                Ok(Self::New { header, length })
            }
        }
    }

    /// A new-format header for a body of `len` octets.
    #[must_use]
    pub fn new_fixed(tag: Tag, len: u32) -> Self {
        let mut header = NewPacketHeader::new();
        header.set_tag(u8::from(tag) & 0x3f);
        Self::New {
            header,
            length: PacketLength::Fixed(len),
        }
    }

    /// The format.
    #[must_use]
    pub const fn version(&self) -> PacketHeaderVersion {
        match self {
            Self::Old { .. } => PacketHeaderVersion::Old,
            Self::New { .. } => PacketHeaderVersion::New,
        }
    }

    /// The tag.
    #[must_use]
    pub fn tag(&self) -> Tag {
        match self {
            Self::Old { header, .. } => Tag::from(header.tag()),
            Self::New { header, .. } => Tag::from(header.tag()),
        }
    }

    /// The length.
    #[must_use]
    pub const fn packet_length(&self) -> PacketLength {
        match self {
            Self::Old { length, .. } | Self::New { length, .. } => *length,
        }
    }

    /// Reads a header.
    ///
    /// # Errors
    ///
    /// If the reader ends early or the first octet lacks its high bit.
    pub fn try_from_reader<R: BufRead>(mut r: R) -> io::Result<Self> {
        let mut first = [0];
        r.read_exact(&mut first)?;
        let [first] = first;
        if first & 0x80 == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "packet header without its high bit",
            ));
        }
        if first & 0x40 != 0 {
            let header = NewPacketHeader::from_bits(first);
            let length = PacketLength::try_from_reader(&mut r)?;
            return Ok(Self::New { header, length });
        }
        let header = OldPacketHeader::from_bits(first);
        let length = match header.length_type() {
            0 => {
                let mut b = [0];
                r.read_exact(&mut b)?;
                PacketLength::Fixed(b[0].into())
            }
            1 => {
                let mut b = [0; 2];
                r.read_exact(&mut b)?;
                PacketLength::Fixed(u16::from_be_bytes(b).into())
            }
            2 => {
                let mut b = [0; 4];
                r.read_exact(&mut b)?;
                PacketLength::Fixed(u32::from_be_bytes(b))
            }
            _ => PacketLength::Indeterminate,
        };
        Ok(Self::Old { header, length })
    }

    /// This header's format and tag, with the fixed length `len`.
    pub(crate) fn with_len(self, len: usize) -> Result<Self> {
        let len = u32::try_from(len)?;
        Self::from_parts(self.version(), self.tag(), PacketLength::Fixed(len))
            .or_else(|_| Ok(Self::new_fixed(self.tag(), len)))
    }
}

impl Serialize for PacketHeader {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        match self {
            Self::Old { header, length } => {
                write_u8(w, header.into_bits())?;
                match (header.length_type(), length) {
                    (0, PacketLength::Fixed(len)) => write_u8(w, u8::try_from(*len)?),
                    (1, PacketLength::Fixed(len)) => {
                        Ok(w.write_all(&u16::try_from(*len)?.to_be_bytes())?)
                    }
                    (2, PacketLength::Fixed(len)) => write_be_u32(w, *len),
                    (3, PacketLength::Indeterminate) => Ok(()),
                    _ => bail!("inconsistent legacy header"),
                }
            }
            Self::New { header, length } => {
                write_u8(w, header.into_bits())?;
                length.to_writer_new(w)
            }
        }
    }

    fn write_len(&self) -> usize {
        match self {
            Self::Old { header, .. } => match header.length_type() {
                0 => 2,
                1 => 3,
                2 => 5,
                _ => 1,
            },
            Self::New { length, .. } => match length {
                PacketLength::Fixed(len) => {
                    PacketLength::fixed_encoding_len(*len).saturating_add(1)
                }
                _ => 2,
            },
        }
    }
}
