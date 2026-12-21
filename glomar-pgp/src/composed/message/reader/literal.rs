//! Reading a Literal Data packet's data.

use std::io::{self, BufRead, Read};

use super::PacketBodyReader;
use crate::packet::{LiteralDataHeader, PacketHeader};

/// The data of a Literal Data packet, after its header (glomar: a struct,
/// not rPGP's state enum).
#[derive(Debug)]
pub struct LiteralDataReader<R: BufRead> {
    header: LiteralDataHeader,
    source: PacketBodyReader<R>,
}

impl<R: BufRead> LiteralDataReader<R> {
    /// Reads the header from `source`.
    ///
    /// # Errors
    ///
    /// If the header is cut short.
    pub fn new(mut source: PacketBodyReader<R>) -> io::Result<Self> {
        let header = LiteralDataHeader::try_from_reader(&mut source)?;
        Ok(Self { header, source })
    }

    /// Whether the data was read to its end.
    pub fn is_done(&self) -> bool {
        self.source.is_done()
    }

    /// As [`PacketBodyReader::remaining`].
    pub(crate) const fn remaining(&self) -> u64 {
        self.source.remaining()
    }

    /// The packet body.
    pub fn into_inner(self) -> PacketBodyReader<R> {
        self.source
    }

    /// The packet body.
    pub const fn get_mut(&mut self) -> &mut PacketBodyReader<R> {
        &mut self.source
    }

    /// The packet header.
    pub const fn packet_header(&self) -> PacketHeader {
        self.source.packet_header()
    }

    /// The literal data header.
    pub const fn data_header(&self) -> &LiteralDataHeader {
        &self.header
    }
}

impl<R: BufRead> BufRead for LiteralDataReader<R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        self.source.fill_buf()
    }

    fn consume(&mut self, amt: usize) {
        self.source.consume(amt);
    }
}

impl<R: BufRead> Read for LiteralDataReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.source.read(buf)
    }
}
