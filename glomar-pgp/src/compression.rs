//! Streaming DEFLATE (RFC 1951) and zlib (RFC 1950) over deflate-turbo, and
//! BZip2 over bzip2-turbo-rs.

use std::io::{self, BufRead, Read};

use glomar::zeroize::Zeroizing;

use crate::types::CompressionAlgorithm;

const BUF_LEN: usize = 32 * 1024;

/// A compressed stream's format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Format {
    Deflate,
    Zlib,
    Bzip2,
}

impl Format {
    /// The format of `alg`, unless it is stored or unknown.
    pub(crate) const fn of(alg: CompressionAlgorithm) -> Option<Self> {
        match alg {
            CompressionAlgorithm::ZIP => Some(Self::Deflate),
            CompressionAlgorithm::ZLIB => Some(Self::Zlib),
            CompressionAlgorithm::BZip2 => Some(Self::Bzip2),
            _ => None,
        }
    }
}

const fn deflate_format(format: Format) -> deflate_turbo::Format {
    match format {
        Format::Zlib => deflate_turbo::Format::Zlib,
        Format::Deflate | Format::Bzip2 => deflate_turbo::Format::Deflate,
    }
}

/// One streaming step: input used, output written, whether the stream ended.
struct Step {
    consumed: usize,
    written: usize,
    end: bool,
}

enum Decoder {
    Deflate(Box<deflate_turbo::DecompressStream>),
    Bzip2(Box<bzip2_turbo_rs::DecompressStream>),
}

impl Decoder {
    fn new(format: Format) -> Self {
        match format {
            Format::Bzip2 => Self::Bzip2(Box::default()),
            other => Self::Deflate(Box::new(deflate_turbo::DecompressStream::new(
                deflate_format(other),
            ))),
        }
    }

    fn step(&mut self, input: &[u8], output: &mut [u8]) -> Option<Step> {
        Some(match self {
            Self::Deflate(d) => {
                let r = d.decompress(input, output).ok()?;
                Step {
                    consumed: r.consumed,
                    written: r.written,
                    end: r.status == deflate_turbo::Status::StreamEnd,
                }
            }
            Self::Bzip2(d) => {
                let r = d.decompress(input, output).ok()?;
                Step {
                    consumed: r.consumed,
                    written: r.written,
                    end: r.status == bzip2_turbo_rs::Status::StreamEnd,
                }
            }
        })
    }
}

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

/// Decompresses a raw DEFLATE, zlib or BZip2 stream from a `BufRead`.
///
/// The stream must end exactly where the source does: bytes after it,
/// including a second concatenated stream, are an error.
pub struct Inflater<R> {
    source: R,
    state: Decoder,
    out: Zeroizing<Box<[u8]>>,
    pos: usize,
    len: usize,
    done: bool,
}

impl<R> std::fmt::Debug for Inflater<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Inflater")
            .field("done", &self.done)
            .finish_non_exhaustive()
    }
}

impl<R: BufRead> Inflater<R> {
    pub(crate) fn new(source: R, format: Format) -> Self {
        Self {
            source,
            state: Decoder::new(format),
            out: Zeroizing::new(vec![0; BUF_LEN].into_boxed_slice()),
            pos: 0,
            len: 0,
            done: false,
        }
    }

    /// The source.
    pub const fn get_ref(&self) -> &R {
        &self.source
    }

    /// The source.
    pub const fn get_mut(&mut self) -> &mut R {
        &mut self.source
    }

    /// The source, past what was decompressed.
    pub fn into_inner(self) -> R {
        self.source
    }
}

impl<R: BufRead> BufRead for Inflater<R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        while self.pos >= self.len && !self.done {
            let input = self.source.fill_buf()?;
            let eof = input.is_empty();
            let step = self
                .state
                .step(input, &mut self.out)
                .ok_or_else(|| invalid("invalid compressed data"))?;
            self.source.consume(step.consumed);
            self.pos = 0;
            self.len = step.written;
            if step.end {
                self.done = true;
                if !self.source.fill_buf()?.is_empty() {
                    return Err(invalid("data after the end of the compressed stream"));
                }
            } else if eof && step.written == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated compressed data",
                ));
            }
        }
        Ok(self.out.get(self.pos..self.len).unwrap_or_default())
    }

    fn consume(&mut self, amt: usize) {
        self.pos = self.pos.saturating_add(amt).min(self.len);
    }
}

impl<R: BufRead> Read for Inflater<R> {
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

enum Encoder {
    Deflate(Box<deflate_turbo::CompressStream>),
    Bzip2(Box<bzip2_turbo_rs::CompressStream>),
}

impl Encoder {
    /// Returns the step and whether the stream ended.
    fn step(&mut self, input: &[u8], output: &mut [u8], finish: bool) -> (usize, usize, bool) {
        match self {
            Self::Deflate(e) => {
                let flush = if finish {
                    deflate_turbo::Flush::Finish
                } else {
                    deflate_turbo::Flush::None
                };
                let r = e.compress(input, output, flush);
                let end = r.status == deflate_turbo::Status::StreamEnd;
                (r.consumed, r.written, end)
            }
            Self::Bzip2(e) => {
                let flush = if finish {
                    bzip2_turbo_rs::Flush::Finish
                } else {
                    bzip2_turbo_rs::Flush::None
                };
                let r = e.compress(input, output, flush);
                let end = r.status == bzip2_turbo_rs::Status::StreamEnd;
                (r.consumed, r.written, end)
            }
        }
    }
}

/// Compresses a `Read` into a raw DEFLATE, zlib or BZip2 stream.
pub(crate) struct Deflater<R> {
    source: R,
    state: Encoder,
    input: Zeroizing<Box<[u8]>>,
    pos: usize,
    len: usize,
    eof: bool,
    done: bool,
}

impl<R: Read> Deflater<R> {
    pub(crate) fn new(source: R, format: Format) -> Self {
        let state = match format {
            Format::Bzip2 => Encoder::Bzip2(Box::new(bzip2_turbo_rs::CompressStream::new(
                bzip2_turbo_rs::Level::DEFAULT,
            ))),
            other => Encoder::Deflate(Box::new(deflate_turbo::CompressStream::new(
                deflate_turbo::Level::DEFAULT,
                deflate_format(other),
            ))),
        };
        Self {
            source,
            state,
            input: Zeroizing::new(vec![0; BUF_LEN].into_boxed_slice()),
            pos: 0,
            len: 0,
            eof: false,
            done: false,
        }
    }
}

impl<R: Read> Read for Deflater<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        while !self.done {
            if self.pos >= self.len && !self.eof {
                self.len = self.source.read(&mut self.input)?;
                self.pos = 0;
                self.eof = self.len == 0;
            }
            let input = self.input.get(self.pos..self.len).unwrap_or_default();
            let (consumed, written, end) = self.state.step(input, buf, self.eof);
            self.pos = self.pos.saturating_add(consumed);
            self.done = end;
            if written > 0 {
                return Ok(written);
            }
        }
        Ok(0)
    }
}
