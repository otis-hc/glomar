//! Streaming DEFLATE (RFC 1951) and zlib (RFC 1950) over deflate-turbo.

use std::io::{self, BufRead, Read};

use deflate_turbo::{CompressStream, DecompressStream, Flush, Format, Level, Status};

const BUF_LEN: usize = 32 * 1024;

const fn format(zlib: bool) -> Format {
    if zlib { Format::Zlib } else { Format::Deflate }
}

/// Inflates a raw DEFLATE or zlib stream from a `BufRead`.
pub struct Inflater<R> {
    source: R,
    state: Box<DecompressStream>,
    out: Box<[u8]>,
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
    pub(crate) fn new(source: R, zlib: bool) -> Self {
        Self {
            source,
            state: Box::new(DecompressStream::new(format(zlib))),
            out: vec![0; BUF_LEN].into_boxed_slice(),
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

    /// The source, past what was inflated.
    pub fn into_inner(self) -> R {
        self.source
    }
}

impl<R: BufRead> BufRead for Inflater<R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        while self.pos >= self.len && !self.done {
            let input = self.source.fill_buf()?;
            let eof = input.is_empty();
            let step = self.state.decompress(input, &mut self.out).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid compressed data")
            })?;
            self.source.consume(step.consumed);
            self.pos = 0;
            self.len = step.written;
            match step.status {
                Status::StreamEnd => self.done = true,
                Status::Ok if eof && step.written == 0 => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated compressed data",
                    ));
                }
                Status::Ok => {}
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

/// Deflates a `Read` into a raw DEFLATE or zlib stream.
pub(crate) struct Deflater<R> {
    source: R,
    state: Box<CompressStream>,
    input: Box<[u8]>,
    pos: usize,
    len: usize,
    eof: bool,
    done: bool,
}

impl<R: Read> Deflater<R> {
    pub(crate) fn new(source: R, zlib: bool) -> Self {
        Self {
            source,
            state: Box::new(CompressStream::new(Level::DEFAULT, format(zlib))),
            input: vec![0; BUF_LEN].into_boxed_slice(),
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
            let flush = if self.eof { Flush::Finish } else { Flush::None };
            let input = self.input.get(self.pos..self.len).unwrap_or_default();
            let step = self.state.compress(input, buf, flush);
            self.pos = self.pos.saturating_add(step.consumed);
            self.done = step.status == Status::StreamEnd;
            if step.written > 0 {
                return Ok(step.written);
            }
        }
        Ok(0)
    }
}
