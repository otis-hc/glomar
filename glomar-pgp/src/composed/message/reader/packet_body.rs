//! A packet's body, across partial-length chunks (RFC 9580 §4.2.1.4).

use std::io::{self, BufRead, Read};

use crate::packet::PacketHeader;
use crate::types::{PacketLength, Tag};

/// A reader limited to a body length.
#[derive(Debug)]
pub enum LimitedReader<R: BufRead> {
    /// A fixed length.
    Fixed {
        /// The limited source.
        reader: io::Take<R>,
    },
    /// Up to the end of the source.
    Indeterminate(R),
    /// One partial chunk.
    Partial(io::Take<R>),
}

impl<R: BufRead> LimitedReader<R> {
    /// `reader`, limited to `limit` octets.
    pub fn fixed(limit: u64, reader: R) -> Self {
        Self::Fixed {
            reader: reader.take(limit),
        }
    }

    /// The source.
    pub fn into_inner(self) -> R {
        match self {
            Self::Fixed { reader } | Self::Partial(reader) => reader.into_inner(),
            Self::Indeterminate(r) => r,
        }
    }

    /// The source.
    pub fn get_mut(&mut self) -> &mut R {
        match self {
            Self::Fixed { reader } | Self::Partial(reader) => reader.get_mut(),
            Self::Indeterminate(r) => r,
        }
    }
}

impl<R: BufRead> Read for LimitedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Fixed { reader } | Self::Partial(reader) => reader.read(buf),
            Self::Indeterminate(r) => r.read(buf),
        }
    }
}

impl<R: BufRead> BufRead for LimitedReader<R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        match self {
            Self::Fixed { reader } | Self::Partial(reader) => reader.fill_buf(),
            Self::Indeterminate(r) => r.fill_buf(),
        }
    }

    fn consume(&mut self, amt: usize) {
        match self {
            Self::Fixed { reader } | Self::Partial(reader) => reader.consume(amt),
            Self::Indeterminate(r) => r.consume(amt),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Chunk {
    /// The last chunk, of `remaining` octets.
    Last,
    /// A partial chunk; a length follows it.
    Partial,
    /// To the end of the source.
    Indeterminate,
    Done,
}

/// The body of one packet, read from its source.
#[derive(Debug)]
pub struct PacketBodyReader<R: BufRead> {
    packet_header: PacketHeader,
    source: R,
    chunk: Chunk,
    remaining: u64,
}

impl<R: BufRead> PacketBodyReader<R> {
    /// The body of the packet `packet_header` introduces.
    ///
    /// # Errors
    ///
    /// For a partial length on a packet that may not have one, or a first
    /// partial chunk shorter than 512 octets.
    pub fn new(packet_header: PacketHeader, source: R) -> io::Result<Self> {
        let tag = packet_header.tag();
        let (chunk, remaining) = match packet_header.packet_length() {
            PacketLength::Fixed(len) => {
                if u64::from(len) > max_body_len(tag) {
                    return Err(invalid(format!(
                        "{tag:?} packet of {len} octets is too long"
                    )));
                }
                (Chunk::Last, u64::from(len))
            }
            PacketLength::Indeterminate => {
                if !is_data(tag) {
                    return Err(invalid(format!(
                        "Indeterminate length is not allowed for packet type {tag:?}"
                    )));
                }
                (Chunk::Indeterminate, 0)
            }
            PacketLength::Partial(len) => {
                if !is_data(tag) {
                    return Err(invalid(format!(
                        "Partial body length is not allowed for packet type {tag:?}"
                    )));
                }
                if len < 512 {
                    return Err(invalid(format!(
                        "Illegal first partial body length {len} (shorter than 512 bytes)"
                    )));
                }
                (Chunk::Partial, u64::from(len))
            }
        };
        Ok(Self {
            packet_header,
            source,
            chunk,
            remaining,
        })
    }

    /// A body already read to its end.
    pub const fn new_done(packet_header: PacketHeader, source: R) -> Self {
        Self {
            packet_header,
            source,
            chunk: Chunk::Done,
            remaining: 0,
        }
    }

    /// Whether the body was read to its end.
    pub fn is_done(&self) -> bool {
        self.chunk == Chunk::Done
    }

    /// The source, positioned where reading stopped.
    pub fn into_inner(self) -> R {
        self.source
    }

    /// The source.
    pub const fn get_mut(&mut self) -> &mut R {
        &mut self.source
    }

    /// The header.
    pub const fn packet_header(&self) -> PacketHeader {
        self.packet_header
    }

    /// Moves past exhausted chunks.
    fn advance(&mut self) -> io::Result<()> {
        while self.remaining == 0 {
            match self.chunk {
                Chunk::Last => self.chunk = Chunk::Done,
                Chunk::Partial => match PacketLength::try_from_reader(&mut self.source)? {
                    PacketLength::Fixed(len) => {
                        (self.chunk, self.remaining) = (Chunk::Last, u64::from(len));
                    }
                    PacketLength::Partial(len) => self.remaining = u64::from(len),
                    PacketLength::Indeterminate => {
                        return Err(invalid("invalid indeterminate packet length".into()));
                    }
                },
                Chunk::Indeterminate | Chunk::Done => return Ok(()),
            }
        }
        Ok(())
    }
}

/// Whether `tag`'s body is streamed rather than read whole, so it may have a
/// partial or indeterminate length.
const fn is_data(tag: Tag) -> bool {
    matches!(
        tag,
        Tag::LiteralData
            | Tag::CompressedData
            | Tag::SymEncryptedData
            | Tag::SymEncryptedProtectedData
            | Tag::GnupgAeadData
    )
}

/// The longest body allowed for `tag`: GnuPG's `parse-packet.c` limits,
/// raised where post-quantum keys and signatures need it. Packets inside a
/// compressed layer cost an attacker next to nothing, so everything read
/// whole is bounded here.
const fn max_body_len(tag: Tag) -> u64 {
    match tag {
        Tag::PublicKey
        | Tag::PublicSubkey
        | Tag::SecretKey
        | Tag::SecretSubkey
        | Tag::Signature => 256 << 10,
        Tag::UserAttribute => 16 << 20,
        Tag::UserId => 64 << 10,
        // ML-KEM-1024+X448's, the largest, is under 2 KiB.
        Tag::PublicKeyEncryptedSessionKey
        | Tag::SymKeyEncryptedSessionKey
        | Tag::OnePassSignature
        | Tag::Marker
        | Tag::Trust
        | Tag::ModDetectionCode => 16 << 10,
        _ => u64::MAX,
    }
}

fn invalid(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

impl<R: BufRead> BufRead for PacketBodyReader<R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        self.advance()?;
        match self.chunk {
            Chunk::Done => Ok(&[]),
            Chunk::Indeterminate => {
                let buf = self.source.fill_buf()?;
                if buf.is_empty() {
                    self.chunk = Chunk::Done;
                }
                Ok(buf)
            }
            Chunk::Last | Chunk::Partial => {
                let limit = usize::try_from(self.remaining).unwrap_or(usize::MAX);
                let buf = self.source.fill_buf()?;
                if buf.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "packet body shorter than its length",
                    ));
                }
                Ok(buf.get(..limit.min(buf.len())).unwrap_or_default())
            }
        }
    }

    fn consume(&mut self, amt: usize) {
        match self.chunk {
            Chunk::Indeterminate => self.source.consume(amt),
            Chunk::Last | Chunk::Partial => {
                let amt = u64::try_from(amt).unwrap_or(u64::MAX).min(self.remaining);
                self.source.consume(usize::try_from(amt).unwrap_or(0));
                self.remaining = self.remaining.saturating_sub(amt);
            }
            Chunk::Done => {}
        }
    }
}

impl<R: BufRead> Read for PacketBodyReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let available = self.fill_buf()?;
        let n = available.len().min(buf.len());
        buf.get_mut(..n)
            .unwrap_or_default()
            .copy_from_slice(available.get(..n).unwrap_or_default());
        self.consume(n);
        Ok(n)
    }
}
