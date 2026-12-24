//! Reading OpenPGP fields from the front of a buffer.

use std::io::{self, BufRead, Read};

use bytes::{Buf, Bytes};

use crate::errors::{ParsingError, RemainingError, Result, backtrace};

/// The longest packet body read into memory whole: everything but the
/// streamed data packets.
pub(crate) const MAX_BUFFERED_PACKET: u64 = 1 << 26;

pub(crate) fn peek_byte(reader: &mut impl BufRead) -> io::Result<Option<u8>> {
    loop {
        match reader.fill_buf() {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            result => return Ok(result?.first().copied()),
        }
    }
}

/// The kind of field a [`ParsingError::TooShort`] was reading.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Typ {
    /// One octet.
    U8,
    /// A big-endian `u16`.
    U16Be,
    /// A little-endian `u16`.
    U16Le,
    /// A big-endian `u32`.
    U32Be,
    /// A fixed-length array.
    Array(usize),
    /// A run of bytes.
    Take(usize),
    /// A fixed value.
    Tag(Vec<u8>),
}

/// Fields from the front of a packet body.
#[derive(Debug, Clone)]
pub(crate) struct Reader(Bytes);

impl Reader {
    pub(crate) const fn new(data: Bytes) -> Self {
        Self(data)
    }

    pub(crate) fn from_slice(data: &[u8]) -> Self {
        Self(Bytes::copy_from_slice(data))
    }

    fn ensure(&self, typ: Typ, needed: usize, context: &'static str) -> Result<(), ParsingError> {
        let remaining = self.0.len();
        if remaining < needed {
            return Err(ParsingError::TooShort {
                typ,
                context,
                source: RemainingError { needed, remaining },
            });
        }
        Ok(())
    }

    pub(crate) fn u8(&mut self, context: &'static str) -> Result<u8, ParsingError> {
        self.ensure(Typ::U8, 1, context)?;
        Ok(self.0.get_u8())
    }

    pub(crate) fn be_u16(&mut self, context: &'static str) -> Result<u16, ParsingError> {
        self.ensure(Typ::U16Be, 2, context)?;
        Ok(self.0.get_u16())
    }

    pub(crate) fn be_u32(&mut self, context: &'static str) -> Result<u32, ParsingError> {
        self.ensure(Typ::U32Be, 4, context)?;
        Ok(self.0.get_u32())
    }

    pub(crate) fn array<const N: usize>(
        &mut self,
        context: &'static str,
    ) -> Result<[u8; N], ParsingError> {
        self.ensure(Typ::Array(N), N, context)?;
        let mut out = [0; N];
        self.0.copy_to_slice(&mut out);
        Ok(out)
    }

    pub(crate) fn take(
        &mut self,
        len: usize,
        context: &'static str,
    ) -> Result<Bytes, ParsingError> {
        self.ensure(Typ::Take(len), len, context)?;
        Ok(self.0.split_to(len))
    }

    /// A field with a one-octet length prefix.
    pub(crate) fn u8_prefixed(&mut self, context: &'static str) -> Result<Bytes, ParsingError> {
        let len = self.u8(context)?;
        self.take(usize::from(len), context)
    }

    pub(crate) fn expect(
        &mut self,
        value: &[u8],
        context: &'static str,
    ) -> Result<(), ParsingError> {
        self.ensure(Typ::Tag(value.to_vec()), value.len(), context)?;
        let found = self.0.split_to(value.len());
        if found != value {
            return Err(ParsingError::TagMismatch {
                expected: value.to_vec(),
                found,
                context,
                backtrace: backtrace(),
            });
        }
        Ok(())
    }

    pub(crate) fn rest(&mut self) -> Bytes {
        std::mem::take(&mut self.0)
    }

    pub(crate) fn peek(&self) -> &[u8] {
        &self.0
    }

    /// The input from here on, for measuring what a parse consumed.
    pub(crate) fn snapshot(&self) -> Bytes {
        self.0.clone()
    }

    pub(crate) const fn len(&self) -> usize {
        self.0.len()
    }

    pub(crate) const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// The rest of `reader`, up to [`MAX_BUFFERED_PACKET`] bytes.
pub(crate) fn read_all(reader: impl Read) -> Result<Bytes> {
    let mut out = Vec::new();
    let read = reader
        .take(MAX_BUFFERED_PACKET.saturating_add(1))
        .read_to_end(&mut out)?;
    if u64::try_from(read).map_or(true, |n| n > MAX_BUFFERED_PACKET) {
        return Err(crate::errors::Error::PacketTooLarge {
            size: MAX_BUFFERED_PACKET,
        });
    }
    Ok(out.into())
}

/// The next `len` bytes of `reader`, for headers in front of streamed data.
pub(crate) fn read_exact(mut reader: impl Read, len: usize) -> Result<Vec<u8>> {
    let mut out = vec![0; len];
    reader.read_exact(&mut out)?;
    Ok(out)
}

/// A reader of the whole of a `BufRead` packet body.
pub(crate) fn reader_from(reader: impl BufRead) -> Result<Reader> {
    read_all(reader).map(Reader::new)
}
