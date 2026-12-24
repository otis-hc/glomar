//! Reading a Compressed Data packet's data.

use std::io::{self, BufRead, Read};

use super::{DebugBufRead, PacketBodyReader};
use crate::packet::{Decompressor, PacketHeader};

#[derive(Debug)]
enum Source<R: DebugBufRead> {
    Raw(PacketBodyReader<R>),
    Decompress(Decompressor<PacketBodyReader<R>>),
}

/// The data of a Compressed Data packet, raw or decompressed (glomar: a
/// struct, not rPGP's state enum).
#[derive(Debug)]
pub struct CompressedDataReader<R: DebugBufRead> {
    source: Source<R>,
    started: bool,
    done: bool,
}

impl<R: DebugBufRead> CompressedDataReader<R> {
    /// Reads `source`, decompressing if `decompress`.
    ///
    /// # Errors
    ///
    /// For an unsupported algorithm.
    pub fn new(source: PacketBodyReader<R>, decompress: bool) -> io::Result<Self> {
        let source = if decompress {
            Source::Decompress(Decompressor::from_reader(source)?)
        } else {
            Source::Raw(source)
        };
        Ok(Self {
            source,
            started: false,
            done: false,
        })
    }

    /// A reader already at its end.
    pub const fn new_done(source: PacketBodyReader<R>) -> Self {
        Self {
            source: Source::Raw(source),
            started: true,
            done: true,
        }
    }

    /// Whether the data was read to its end.
    pub const fn is_done(&self) -> bool {
        self.done
    }

    /// The packet body.
    pub fn into_inner(self) -> PacketBodyReader<R> {
        match self.source {
            Source::Raw(r) => r,
            Source::Decompress(r) => r.into_inner(),
        }
    }

    /// The packet body.
    pub const fn get_mut(&mut self) -> &mut PacketBodyReader<R> {
        match &mut self.source {
            Source::Raw(r) => r,
            Source::Decompress(r) => r.get_mut(),
        }
    }

    /// The packet header.
    pub const fn packet_header(&self) -> PacketHeader {
        match &self.source {
            Source::Raw(r) => r.packet_header(),
            Source::Decompress(r) => r.get_ref().packet_header(),
        }
    }

    /// Switches to decompressing.
    ///
    /// # Errors
    ///
    /// After reading started, or for an unsupported algorithm.
    pub fn decompress(self) -> io::Result<Self> {
        if self.started {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot decompress after starting to read",
            ));
        }
        match self.source {
            Source::Raw(r) => Self::new(r, true),
            Source::Decompress(_) => Ok(self),
        }
    }
}

impl<R: DebugBufRead> BufRead for CompressedDataReader<R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.done {
            return Ok(&[]);
        }
        self.started = true;
        let buf = match &mut self.source {
            Source::Raw(r) => r.fill_buf()?,
            Source::Decompress(r) => r.fill_buf()?,
        };
        if buf.is_empty() {
            self.done = true;
        }
        Ok(buf)
    }

    fn consume(&mut self, amt: usize) {
        match &mut self.source {
            Source::Raw(r) => r.consume(amt),
            Source::Decompress(r) => r.consume(amt),
        }
    }
}

impl<R: DebugBufRead> Read for CompressedDataReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        super::read_buffered(self, buf)
    }
}
