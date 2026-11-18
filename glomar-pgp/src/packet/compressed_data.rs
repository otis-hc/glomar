//! The Compressed Data packet (RFC 9580 §5.6).

use std::io::{self, BufRead, Read, Write};

use bytes::Bytes;

use super::simple::packet_trait;
use super::{PacketHeader, parse_body};
use crate::compression::{Format, Inflater};
use crate::errors::Result;
use crate::ser::Serialize;
use crate::types::CompressionAlgorithm;
use crate::util::write_u8;

/// A Compressed Data packet, held whole.
#[derive(Clone, PartialEq, Eq)]
pub struct CompressedData {
    packet_header: PacketHeader,
    compression_algorithm: CompressionAlgorithm,
    data: Bytes,
}

impl std::fmt::Debug for CompressedData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompressedData")
            .field("packet_header", &self.packet_header)
            .field("compression_algorithm", &self.compression_algorithm)
            .field("len", &self.data.len())
            .finish()
    }
}

/// A decompressing reader (glomar: ZIP and ZLIB through deflate-turbo,
/// BZip2 through bzip2-turbo-rs).
#[derive(Debug)]
pub enum Decompressor<R> {
    /// Stored.
    Uncompressed(R),
    /// Raw DEFLATE.
    Zip(Inflater<R>),
    /// zlib.
    Zlib(Inflater<R>),
    /// BZip2.
    Bzip2(Inflater<R>),
}

impl<R: BufRead> Decompressor<R> {
    /// Reads the algorithm octet, then decompresses the rest.
    ///
    /// # Errors
    ///
    /// If the reader is empty or the algorithm is unsupported.
    pub fn from_reader(mut r: R) -> io::Result<Self> {
        let mut alg = [0];
        r.read_exact(&mut alg)?;
        let [alg] = alg;
        Self::from_algorithm(CompressionAlgorithm::from(alg), r)
    }

    /// Decompresses `r` with `alg`.
    ///
    /// # Errors
    ///
    /// For unknown algorithms.
    pub fn from_algorithm(alg: CompressionAlgorithm, r: R) -> io::Result<Self> {
        match alg {
            CompressionAlgorithm::Uncompressed => Ok(Self::Uncompressed(r)),
            CompressionAlgorithm::ZIP => Ok(Self::Zip(Inflater::new(r, Format::Deflate))),
            CompressionAlgorithm::ZLIB => Ok(Self::Zlib(Inflater::new(r, Format::Zlib))),
            CompressionAlgorithm::BZip2 => Ok(Self::Bzip2(Inflater::new(r, Format::Bzip2))),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported compression algorithm {alg:?}"),
            )),
        }
    }

    /// The compressed source.
    pub const fn get_ref(&self) -> &R {
        match self {
            Self::Uncompressed(r) => r,
            Self::Zip(r) | Self::Zlib(r) | Self::Bzip2(r) => r.get_ref(),
        }
    }

    /// The compressed source.
    pub const fn get_mut(&mut self) -> &mut R {
        match self {
            Self::Uncompressed(r) => r,
            Self::Zip(r) | Self::Zlib(r) | Self::Bzip2(r) => r.get_mut(),
        }
    }

    /// The compressed source.
    pub fn into_inner(self) -> R {
        match self {
            Self::Uncompressed(r) => r,
            Self::Zip(r) | Self::Zlib(r) | Self::Bzip2(r) => r.into_inner(),
        }
    }
}

impl<R: BufRead> BufRead for Decompressor<R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        match self {
            Self::Uncompressed(r) => r.fill_buf(),
            Self::Zip(r) | Self::Zlib(r) | Self::Bzip2(r) => r.fill_buf(),
        }
    }

    fn consume(&mut self, amt: usize) {
        match self {
            Self::Uncompressed(r) => r.consume(amt),
            Self::Zip(r) | Self::Zlib(r) | Self::Bzip2(r) => r.consume(amt),
        }
    }
}

impl<R: BufRead> Read for Decompressor<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Uncompressed(r) => r.read(buf),
            Self::Zip(r) | Self::Zlib(r) | Self::Bzip2(r) => r.read(buf),
        }
    }
}

impl CompressedData {
    /// Reads the body.
    ///
    /// # Errors
    ///
    /// If it is empty.
    pub fn try_from_reader<B: BufRead>(packet_header: PacketHeader, input: B) -> Result<Self> {
        parse_body(input, |r| {
            let compression_algorithm = CompressionAlgorithm::from(r.u8("compression algorithm")?);
            Ok(Self {
                packet_header,
                compression_algorithm,
                data: r.rest(),
            })
        })
    }

    /// A reader of the decompressed data.
    ///
    /// # Errors
    ///
    /// If the algorithm is unsupported.
    pub fn decompress(&self) -> Result<Decompressor<&[u8]>> {
        Ok(Decompressor::from_algorithm(
            self.compression_algorithm,
            self.data.as_ref(),
        )?)
    }

    /// The compressed data.
    #[must_use]
    pub fn compressed_data(&self) -> &[u8] {
        &self.data
    }
}

impl Serialize for CompressedData {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        write_u8(w, u8::from(self.compression_algorithm))?;
        Ok(w.write_all(&self.data)?)
    }

    fn write_len(&self) -> usize {
        self.data.len().saturating_add(1)
    }
}

packet_trait!(CompressedData);
