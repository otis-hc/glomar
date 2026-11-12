//! Streaming base64 (RFC 4648 §4), for ASCII armor.

use std::fmt;
use std::io::{self, BufRead, Read, Write};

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

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// The six bits of a base64 character.
const fn sextet(c: u8) -> Option<u8> {
    Some(match c {
        b'A'..=b'Z' => c.wrapping_sub(b'A'),
        b'a'..=b'z' => c.wrapping_sub(b'a').wrapping_add(26),
        b'0'..=b'9' => c.wrapping_sub(b'0').wrapping_add(52),
        b'+' => 62,
        b'/' => 63,
        _ => return None,
    })
}

const fn is_base64(c: u8) -> bool {
    sextet(c).is_some() || c == b'='
}

/// Encodes `data`, padded.
pub(crate) fn encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3).saturating_mul(4));
    let char_at = |i: u32| {
        char::from(
            ALPHABET
                .get(usize::try_from(i & 63).unwrap_or(0))
                .copied()
                .unwrap_or(b'A'),
        )
    };
    for chunk in data.chunks(3) {
        let bytes = [0, 1, 2].map(|i| chunk.get(i).copied().unwrap_or(0));
        let n = u32::from(bytes[0]) << 16 | u32::from(bytes[1]) << 8 | u32::from(bytes[2]);
        out.push(char_at(n >> 18));
        out.push(char_at(n >> 12));
        out.push(if chunk.len() > 1 {
            char_at(n >> 6)
        } else {
            '='
        });
        out.push(if chunk.len() > 2 { char_at(n) } else { '=' });
    }
    out
}

/// Decodes `text`, which must be whole and padded; whitespace is skipped.
pub(crate) fn decode(text: &[u8]) -> Result<Vec<u8>, DecodeError> {
    let mut decoder = Decoder::default();
    let mut out = Vec::with_capacity(text.len());
    for (at, &c) in text.iter().enumerate() {
        if !c.is_ascii_whitespace() {
            decoder.push(at, c, &mut out)?;
        }
    }
    decoder.finish_into(&mut out)?;
    Ok(out)
}

/// The state of a decoding: a partial group and whether padding started.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct Decoder {
    acc: u32,
    count: u8,
    padding: u8,
}

impl Decoder {
    pub(crate) fn push(&mut self, at: usize, c: u8, out: &mut Vec<u8>) -> Result<(), DecodeError> {
        if c == b'=' {
            if self.count < 2 {
                return Err(DecodeError::InvalidPadding);
            }
            self.padding = self.padding.saturating_add(1);
            self.acc <<= 6;
        } else {
            let bits = sextet(c).ok_or(DecodeError::InvalidByte(at, c))?;
            if self.padding > 0 {
                return Err(DecodeError::InvalidPadding);
            }
            self.acc = (self.acc << 6) | u32::from(bits);
        }
        self.count = self.count.saturating_add(1);
        if self.count == 4 {
            let [_, a, b, c] = self.acc.to_be_bytes();
            let keep = 3usize.saturating_sub(usize::from(self.padding));
            out.extend_from_slice([a, b, c].get(..keep).unwrap_or_default());
            // The padded-out bits must be zero (RFC 4648 §3.5).
            let padded_bits = match self.padding {
                0 => 0,
                1 => 0xff,
                _ => 0xffff,
            };
            if self.acc & padded_bits != 0 {
                return Err(DecodeError::InvalidPadding);
            }
            self.acc = 0;
            self.count = 0;
        }
        Ok(())
    }

    /// Ends the input; unpadded input is accepted, as GnuPG does.
    pub(crate) fn finish_into(&mut self, out: &mut Vec<u8>) -> Result<(), DecodeError> {
        match self.count {
            0 => Ok(()),
            1 => Err(DecodeError::InvalidLength),
            n => {
                let acc = self.acc << (6 * u32::from(4u8.saturating_sub(n)));
                let [_, a, b, _] = acc.to_be_bytes();
                out.push(a);
                if n == 3 {
                    out.push(b);
                }
                self.count = 0;
                Ok(())
            }
        }
    }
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
        let tail = encode(self.pending.get(..self.len).unwrap_or_default());
        self.inner.write_all(tail.as_bytes())?;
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
            self.inner.write_all(encode(&self.pending).as_bytes())?;
            self.len = 0;
        }
        let (groups, tail) = rest.as_chunks::<3>();
        if !groups.is_empty() {
            self.inner
                .write_all(encode(groups.as_flattened()).as_bytes())?;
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
                acc: 0,
                count: 0,
                padding: 0,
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
                .map_err(io::Error::other);
        }
        for &c in chunk.get(..n).unwrap_or_default() {
            if !c.is_ascii_whitespace() {
                self.decoder
                    .push(self.position, c, &mut self.out)
                    .map_err(io::Error::other)?;
            }
            self.position = self.position.saturating_add(1);
        }
        Ok(())
    }
}

impl<R: Read> Read for Base64Decoder<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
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
