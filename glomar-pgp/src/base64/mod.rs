//! Streaming base64 (RFC 4648 §4), for ASCII armor.

use std::fmt;
use std::io::{self, BufRead, Read, Write};

use base64_turbo::{STANDARD, STANDARD_NO_PAD};

/// Invalid base64.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecodeError {
    /// A character outside the alphabet, at this offset.
    InvalidByte(usize, u8),
    /// A length that is not a whole number of characters.
    InvalidLength,
    /// Padding or bits where none belong.
    InvalidPadding,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidByte(at, b) => write!(f, "invalid base64 byte {b:#04x} at {at}"),
            Self::InvalidLength => f.write_str("invalid base64 length"),
            Self::InvalidPadding => f.write_str("invalid base64 padding"),
        }
    }
}

impl std::error::Error for DecodeError {}

const fn is_base64(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'=')
}

#[derive(Debug, Default)]
pub(crate) struct Decoder {
    pending: Vec<u8>,
    padded: bool,
}

impl Decoder {
    pub(crate) fn push(
        &mut self,
        input: &[u8],
        offset: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), DecodeError> {
        if self.padded {
            return if input.iter().all(u8::is_ascii_whitespace) {
                Ok(())
            } else {
                Err(DecodeError::InvalidPadding)
            };
        }
        // Complete armor lines can go straight to the engine. On error
        // decode_vec leaves out unchanged, so retry with whitespace removed.
        if self.pending.is_empty()
            && input.len().is_multiple_of(4)
            && STANDARD.decode_vec(input, out).is_ok()
        {
            self.padded = input.ends_with(b"=");
            return Ok(());
        }

        for (at, &c) in input.iter().enumerate() {
            if c.is_ascii_whitespace() {
                continue;
            }
            if !is_base64(c) {
                return Err(DecodeError::InvalidByte(offset.saturating_add(at), c));
            }
            self.pending.push(c);
        }
        let (groups, tail) = self.pending.as_chunks::<4>();
        let complete = groups.as_flattened();
        self.padded = complete.ends_with(b"=");
        if self.padded && !tail.is_empty() {
            return Err(DecodeError::InvalidPadding);
        }
        STANDARD
            .decode_vec(complete, out)
            .map_err(|_| DecodeError::InvalidPadding)?;
        self.pending.drain(..complete.len());
        Ok(())
    }

    /// Accept completely omitted padding, as GnuPG does.
    pub(crate) fn finish_into(&self, out: &mut Vec<u8>) -> Result<(), DecodeError> {
        if self.pending.len() == 1 {
            return Err(DecodeError::InvalidLength);
        }
        STANDARD_NO_PAD
            .decode_vec(&self.pending, out)
            .map_err(|_| DecodeError::InvalidPadding)
    }
}

fn encode_to(writer: &mut impl Write, input: &[u8], scratch: &mut [u8]) -> io::Result<()> {
    let n = STANDARD
        .encode_slice(input, scratch)
        .map_err(io::Error::other)?;
    writer.write_all(scratch.get(..n).unwrap_or_default())
}

/// A streaming base64 encoder; [`Encoder::finish`] writes the padded
/// tail.
pub(crate) struct Encoder<W: Write> {
    inner: W,
    pending: [u8; 3],
    len: usize,
}

impl<W: Write> Encoder<W> {
    pub(crate) const fn new(inner: W) -> Self {
        Self {
            inner,
            pending: [0; 3],
            len: 0,
        }
    }

    pub(crate) fn finish(mut self) -> io::Result<W> {
        if self.len != 0 {
            encode_to(
                &mut self.inner,
                self.pending.get(..self.len).unwrap_or_default(),
                &mut [0; 4],
            )?;
        }
        Ok(self.inner)
    }
}

impl<W: Write> Write for Encoder<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut rest = buf;
        while self.len > 0 && self.len < 3 && !rest.is_empty() {
            let Some((&b, tail)) = rest.split_first() else {
                break;
            };
            if let Some(slot) = self.pending.get_mut(self.len) {
                *slot = b;
            }
            self.len = self.len.saturating_add(1);
            rest = tail;
        }
        if self.len == 3 {
            encode_to(&mut self.inner, &self.pending, &mut [0; 4])?;
            self.len = 0;
        }
        let (groups, tail) = rest.as_chunks::<3>();
        let mut scratch = [0; 4096];
        for batch in groups.chunks(1024) {
            encode_to(&mut self.inner, batch.as_flattened(), &mut scratch)?;
        }
        if !tail.is_empty() {
            self.pending
                .get_mut(..tail.len())
                .unwrap_or_default()
                .copy_from_slice(tail);
            self.len = tail.len();
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// The base64 characters of a `BufRead`, without whitespace, up to the
/// first other character.
#[derive(Debug)]
pub struct Base64Reader<R: BufRead> {
    inner: R,
    done: bool,
}

impl<R: BufRead> Base64Reader<R> {
    /// Filters `input`.
    pub const fn new(input: R) -> Self {
        Self {
            inner: input,
            done: false,
        }
    }

    /// The source, positioned at the first character not read.
    pub fn into_inner(self) -> R {
        self.inner
    }
}

impl<R: BufRead> Read for Base64Reader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut written = 0usize;
        while written < buf.len() && !self.done {
            let available = self.inner.fill_buf()?;
            if available.is_empty() {
                self.done = true;
                break;
            }
            let mut used = 0usize;
            for &c in available {
                if written >= buf.len() {
                    break;
                }
                if c.is_ascii_whitespace() {
                    used = used.saturating_add(1);
                    continue;
                }
                if !is_base64(c) {
                    self.done = true;
                    break;
                }
                if let Some(slot) = buf.get_mut(written) {
                    *slot = c;
                }
                written = written.saturating_add(1);
                used = used.saturating_add(1);
            }
            self.inner.consume(used);
            if written > 0 {
                break;
            }
        }
        Ok(written)
    }
}

/// Decodes the base64 characters of a reader.
#[derive(Debug)]
pub struct Base64Decoder<R> {
    inner: R,
    decoder: Decoder,
    out: Vec<u8>,
    pos: usize,
    position: usize,
    done: bool,
}

impl<R: Read> Base64Decoder<R> {
    /// Decodes `input`.
    pub const fn new(input: R) -> Self {
        Self {
            inner: input,
            decoder: Decoder {
                pending: Vec::new(),
                padded: false,
            },
            out: Vec::new(),
            pos: 0,
            position: 0,
            done: false,
        }
    }

    /// The source and the decoded octets not yet read.
    pub fn into_inner_with_buffer(self) -> (R, Vec<u8>) {
        let rest = self.out.get(self.pos..).unwrap_or_default().to_vec();
        (self.inner, rest)
    }

    fn refill(&mut self) -> io::Result<()> {
        let mut chunk = [0; 4096];
        let n = self.inner.read(&mut chunk)?;
        self.out.clear();
        self.pos = 0;
        if n == 0 {
            self.done = true;
            return self
                .decoder
                .finish_into(&mut self.out)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err));
        }
        if let Err(err) = self.decoder.push(
            chunk.get(..n).unwrap_or_default(),
            self.position,
            &mut self.out,
        ) {
            self.done = true;
            self.out.clear();
            return Err(io::Error::new(io::ErrorKind::InvalidData, err));
        }
        self.position = self.position.saturating_add(n);
        Ok(())
    }
}

impl<R: Read> Read for Base64Decoder<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        while self.pos >= self.out.len() {
            if self.done {
                return Ok(0);
            }
            self.refill()?;
        }
        let available = self.out.get(self.pos..).unwrap_or_default();
        let n = available.len().min(buf.len());
        buf.get_mut(..n)
            .unwrap_or_default()
            .copy_from_slice(available.get(..n).unwrap_or_default());
        self.pos = self.pos.saturating_add(n);
        Ok(n)
    }
}
