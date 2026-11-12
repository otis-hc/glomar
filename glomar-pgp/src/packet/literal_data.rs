//! The Literal Data packet (RFC 9580 §5.9).

use std::io::{self, BufRead, Write};

use bytes::Bytes;

use super::simple::packet_trait;
use super::{PacketHeader, parse_body};
use crate::errors::Result;
use crate::line_writer::LineBreak;
use crate::normalize_lines::normalize_lines;
use crate::parsing::Reader;
use crate::ser::Serialize;
use crate::types::{Tag, Timestamp};
use crate::util::{code_enum, write_u8, write_u8_prefixed};

code_enum! {
    /// How the literal data is to be read.
    pub enum DataMode {
        /// Binary.
        Binary = b'b',
        /// Text, with CR LF line endings.
        Text = b't',
        /// UTF-8 text, with CR LF line endings.
        Utf8 = b'u',
        /// MIME (LibrePGP).
        Mime = b'm',
        ;
        /// Any other mode.
        Other(u8),
    }
}

/// The metadata before the literal data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiteralDataHeader {
    mode: DataMode,
    file_name: Bytes,
    created: Timestamp,
}

impl LiteralDataHeader {
    /// A header of `mode`, with no file name or date.
    #[must_use]
    pub fn new(mode: DataMode) -> Self {
        Self {
            mode,
            file_name: Bytes::new(),
            created: Timestamp::default(),
        }
    }

    /// The data mode.
    #[must_use]
    pub const fn mode(&self) -> DataMode {
        self.mode
    }

    /// The file name.
    #[must_use]
    pub const fn file_name(&self) -> &Bytes {
        &self.file_name
    }

    /// The date.
    #[must_use]
    pub const fn created(&self) -> Timestamp {
        self.created
    }

    /// Reads a header.
    ///
    /// # Errors
    ///
    /// If the reader ends early.
    pub fn try_from_reader<R: BufRead>(mut r: R) -> io::Result<Self> {
        let mut fixed = [0; 2];
        r.read_exact(&mut fixed)?;
        let [mode, name_len] = fixed;
        let mut file_name = vec![0; usize::from(name_len)];
        r.read_exact(&mut file_name)?;
        let mut created = [0; 4];
        r.read_exact(&mut created)?;
        Ok(Self {
            mode: DataMode::from(mode),
            file_name: file_name.into(),
            created: Timestamp::from_secs(u32::from_be_bytes(created)),
        })
    }

    pub(crate) fn parse(r: &mut Reader) -> Result<Self> {
        let mode = DataMode::from(r.u8("data mode")?);
        let file_name = r.u8_prefixed("file name")?;
        let created = Timestamp::from_secs(r.be_u32("literal date")?);
        Ok(Self {
            mode,
            file_name,
            created,
        })
    }

    pub(crate) const fn with(mode: DataMode, file_name: Bytes, created: Timestamp) -> Self {
        Self {
            mode,
            file_name,
            created,
        }
    }
}

impl Serialize for LiteralDataHeader {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        write_u8(w, u8::from(self.mode))?;
        write_u8_prefixed(w, &self.file_name)?;
        self.created.to_writer(w)
    }

    fn write_len(&self) -> usize {
        self.file_name.len().saturating_add(6)
    }
}

/// A Literal Data packet, held whole.
#[derive(Clone, PartialEq, Eq)]
pub struct LiteralData {
    packet_header: PacketHeader,
    header: LiteralDataHeader,
    data: Bytes,
}

impl std::fmt::Debug for LiteralData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiteralData")
            .field("packet_header", &self.packet_header)
            .field("header", &self.header)
            .field("len", &self.data.len())
            .finish()
    }
}

impl LiteralData {
    /// UTF-8 text, its line endings normalized to CR LF, dated now.
    ///
    /// # Errors
    ///
    /// If it is longer than 4 GiB.
    pub fn from_str(file_name: impl Into<Bytes>, raw_data: &str) -> Result<Self> {
        let data = Bytes::from(normalize_lines(raw_data, LineBreak::Crlf).into_owned());
        Self::new(
            LiteralDataHeader::with(DataMode::Utf8, file_name.into(), Timestamp::now()),
            data,
        )
    }

    /// Binary `data`, dated now.
    ///
    /// # Errors
    ///
    /// If it is longer than 4 GiB.
    pub fn from_bytes(file_name: impl Into<Bytes>, data: Bytes) -> Result<Self> {
        Self::new(
            LiteralDataHeader::with(DataMode::Binary, file_name.into(), Timestamp::now()),
            data,
        )
    }

    fn new(header: LiteralDataHeader, data: Bytes) -> Result<Self> {
        let len = u32::try_from(header.write_len().saturating_add(data.len()))?;
        Ok(Self {
            packet_header: PacketHeader::new_fixed(Tag::LiteralData, len),
            header,
            data,
        })
    }

    /// Reads the body.
    ///
    /// # Errors
    ///
    /// If the header is cut short.
    pub fn try_from_reader<B: BufRead>(packet_header: PacketHeader, input: B) -> Result<Self> {
        parse_body(input, |r| {
            let header = LiteralDataHeader::parse(r)?;
            Ok(Self {
                packet_header,
                header,
                data: r.rest(),
            })
        })
    }

    /// The file name.
    #[must_use]
    pub const fn file_name(&self) -> &Bytes {
        &self.header.file_name
    }

    /// Whether the mode is binary.
    #[must_use]
    pub const fn is_binary(&self) -> bool {
        matches!(self.header.mode, DataMode::Binary)
    }

    /// The data.
    #[must_use]
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// The data.
    #[must_use]
    pub fn into_bytes(self) -> Bytes {
        self.data
    }

    /// The data as text.
    ///
    /// # Errors
    ///
    /// The data, if it is binary or not UTF-8.
    pub fn try_into_string(self) -> Result<String, Bytes> {
        if self.is_binary() {
            return Err(self.data);
        }
        String::from_utf8(self.data.to_vec()).map_err(|_| self.data)
    }

    /// The data as text, unless it is binary or not UTF-8.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        if self.is_binary() {
            return None;
        }
        std::str::from_utf8(&self.data).ok()
    }
}

impl AsRef<[u8]> for LiteralData {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

impl Serialize for LiteralData {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        self.header.to_writer(w)?;
        Ok(w.write_all(&self.data)?)
    }

    fn write_len(&self) -> usize {
        self.header.write_len().saturating_add(self.data.len())
    }
}

packet_trait!(LiteralData);
