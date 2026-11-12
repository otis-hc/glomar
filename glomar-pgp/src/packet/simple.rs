//! The packets with nothing but bytes: Marker, Trust, MDC and Padding.

use std::io::{BufRead, Write};

use bytes::Bytes;

use super::{PacketHeader, parse_body};
use crate::errors::Result;
use crate::ser::Serialize;
use crate::types::{PacketHeaderVersion, PacketLength, Tag};

const PGP: [u8; 3] = *b"PGP";

macro_rules! packet_trait {
    ($($name:ident),+) => {$(
        impl $crate::packet::PacketTrait for $name {
            fn packet_header(&self) -> &$crate::packet::PacketHeader {
                &self.packet_header
            }
        }
    )+};
}

pub(crate) use packet_trait;

/// The Marker packet, "PGP" (RFC 9580 §5.8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Marker {
    packet_header: PacketHeader,
}

impl Marker {
    /// Reads the body.
    ///
    /// # Errors
    ///
    /// Unless it is "PGP".
    pub fn try_from_reader<B: BufRead>(packet_header: PacketHeader, input: B) -> Result<Self> {
        parse_body(input, |r| Ok(r.expect(&PGP, "marker")?))?;
        Ok(Self { packet_header })
    }
}

impl Serialize for Marker {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        Ok(w.write_all(&PGP)?)
    }

    fn write_len(&self) -> usize {
        PGP.len()
    }
}

/// A Trust packet: implementation-defined, kept as read (RFC 9580 §5.10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trust {
    packet_header: PacketHeader,
    data: Bytes,
}

impl Trust {
    /// Reads the body.
    ///
    /// # Errors
    ///
    /// If reading fails.
    pub fn try_from_reader<B: BufRead>(packet_header: PacketHeader, input: B) -> Result<Self> {
        let data = parse_body(input, |r| Ok(r.rest()))?;
        Ok(Self {
            packet_header,
            data,
        })
    }
}

impl Serialize for Trust {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        Ok(w.write_all(&self.data)?)
    }

    fn write_len(&self) -> usize {
        self.data.len()
    }
}

/// The legacy Modification Detection Code packet (RFC 9580 §5.14).
#[derive(Clone, PartialEq, Eq)]
pub struct ModDetectionCode {
    packet_header: PacketHeader,
    hash: [u8; 20],
}

impl std::fmt::Debug for ModDetectionCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ModDetectionCode")
            .field("packet_header", &self.packet_header)
            .field("hash", &crate::util::hex(&self.hash))
            .finish()
    }
}

impl ModDetectionCode {
    /// Reads the body.
    ///
    /// # Errors
    ///
    /// Unless it is a SHA-1 digest.
    pub fn try_from_reader<B: BufRead>(packet_header: PacketHeader, input: B) -> Result<Self> {
        let hash = parse_body(input, |r| Ok(r.array("MDC")?))?;
        Ok(Self {
            packet_header,
            hash,
        })
    }
}

impl Serialize for ModDetectionCode {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        Ok(w.write_all(&self.hash)?)
    }

    fn write_len(&self) -> usize {
        self.hash.len()
    }
}

/// A Padding packet of random octets (RFC 9580 §5.15).
#[derive(Clone, PartialEq, Eq)]
pub struct Padding {
    packet_header: PacketHeader,
    data: Bytes,
}

impl std::fmt::Debug for Padding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Padding")
            .field("packet_header", &self.packet_header)
            .field("len", &self.data.len())
            .finish()
    }
}

impl Padding {
    /// Reads the body.
    ///
    /// # Errors
    ///
    /// If reading fails.
    pub fn try_from_reader<B: BufRead>(packet_header: PacketHeader, input: B) -> Result<Self> {
        let data = parse_body(input, |r| Ok(r.rest()))?;
        Ok(Self {
            packet_header,
            data,
        })
    }

    /// `size` random octets from `rng`.
    ///
    /// # Errors
    ///
    /// If `size` does not fit the header.
    pub fn new<R: rand_core::CryptoRng + rand_core::RngCore>(
        mut rng: R,
        packet_version: PacketHeaderVersion,
        size: usize,
    ) -> Result<Self> {
        let mut data = vec![0; size];
        rng.fill_bytes(&mut data);
        let packet_header = PacketHeader::from_parts(
            packet_version,
            Tag::Padding,
            PacketLength::Fixed(u32::try_from(size)?),
        )?;
        Ok(Self {
            packet_header,
            data: data.into(),
        })
    }
}

impl Serialize for Padding {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        Ok(w.write_all(&self.data)?)
    }

    fn write_len(&self) -> usize {
        self.data.len()
    }
}

packet_trait!(Marker, Trust, ModDetectionCode, Padding);
