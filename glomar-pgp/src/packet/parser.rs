//! Splitting a stream into packets.

use std::io::{self, BufRead};

use super::{Packet, PacketHeader};
use crate::composed::PacketBodyReader;
use crate::errors::{Error, Result};

/// The packets of a stream, each parsed whole.
#[derive(Debug)]
pub struct PacketParser<R: BufRead> {
    reader: R,
    is_done: bool,
}

impl<R: BufRead> PacketParser<R> {
    /// Parses `source`.
    pub const fn new(source: R) -> Self {
        Self {
            reader: source,
            is_done: false,
        }
    }

    /// The source, past the packets read.
    pub fn into_inner(self) -> R {
        self.reader
    }

    /// The next header; `None` only at a clean end of the stream, so a
    /// truncated header or a failing source is an error.
    fn header(&mut self) -> Option<io::Result<PacketHeader>> {
        match crate::parsing::peek_byte(&mut self.reader) {
            Ok(None) => None,
            Ok(Some(_)) => Some(PacketHeader::try_from_reader(&mut self.reader)),
            Err(e) => Some(Err(e)),
        }
    }

    /// The next packet's body, to stream.
    pub fn next_ref(&mut self) -> Option<Result<PacketBodyReader<&mut R>>> {
        if self.is_done {
            return None;
        }
        let header = match self.header()? {
            Ok(header) => header,
            Err(e) => {
                self.is_done = true;
                return Some(Err(e.into()));
            }
        };
        let body = PacketBodyReader::new(header, &mut self.reader);
        self.is_done = body.is_err();
        Some(body.map_err(Into::into))
    }

    /// The next packet's body, owning the source.
    pub fn next_owned(mut self) -> Option<Result<PacketBodyReader<R>>> {
        if self.is_done {
            return None;
        }
        let header = match self.header()? {
            Ok(header) => header,
            Err(e) => return Some(Err(e.into())),
        };
        Some(PacketBodyReader::new(header, self.reader).map_err(Into::into))
    }
}

impl<R: BufRead> Iterator for PacketParser<R> {
    type Item = Result<Packet>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.is_done {
            return None;
        }
        let header = match self.header()? {
            Ok(header) => header,
            Err(e) => {
                self.is_done = true;
                return Some(Err(e.into()));
            }
        };
        let packet = PacketBodyReader::new(header, &mut self.reader)
            .map_err(Into::into)
            .and_then(|mut body| Packet::from_reader(header, &mut body));
        // The body wasn't skipped, and must not be read as packets.
        self.is_done = matches!(packet, Err(Error::IO { .. }));
        Some(packet)
    }
}
