//! Reading armor, a line at a time.

use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Read};

use super::{BlockType, Crc24, Headers};
use crate::base64::Decoder;
use crate::errors::Result;

/// The armor checksum, against what was decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArmorCrc24Status {
    /// The armor has no checksum line.
    NoCrc24,
    /// It matched.
    CheckedOk {
        /// The checksum.
        crc: u32,
    },
    /// It did not match.
    CheckedInvalid {
        /// The armor's checksum.
        footer_crc: u32,
        /// The data's.
        calculated_crc: u32,
    },
    /// Checking was not enabled.
    Unchecked {
        /// The armor's checksum.
        footer_crc: u32,
    },
}

/// How a [`Dearmor`] reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DearmorOptions {
    pub(crate) limit: usize,
    pub(crate) crc24_check: bool,
}

impl Default for DearmorOptions {
    fn default() -> Self {
        Self {
            limit: 1 << 30,
            crc24_check: false,
        }
    }
}

impl DearmorOptions {
    /// The defaults: a 1 GiB limit on header, footer and line lengths, and
    /// no checksum verification.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the length limit.
    #[must_use]
    pub const fn set_limit(mut self, limit: usize) -> Self {
        self.limit = limit;
        self
    }

    /// Verifies the CRC-24, failing the read on a mismatch.
    #[must_use]
    pub const fn enable_crc24_check(mut self) -> Self {
        self.crc24_check = true;
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Header,
    Body,
    Done,
}

/// Reads the data of an armor block.
pub struct Dearmor<R: BufRead> {
    /// The block type, once the header is read.
    pub typ: Option<BlockType>,
    /// The headers, once read.
    pub headers: Headers,
    /// The checksum, once the footer is read.
    pub checksum: Option<u64>,
    source: R,
    state: State,
    decoder: Decoder,
    out: Vec<u8>,
    pos: usize,
    pending_line: Option<Vec<u8>>,
    crc: Option<Crc24>,
    max_buffer_limit: usize,
}

impl<R: BufRead> std::fmt::Debug for Dearmor<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Dearmor")
            .field("typ", &self.typ)
            .field("headers", &self.headers)
            .field("checksum", &self.checksum)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

/// `line` without its line ending and trailing blanks.
fn trim_end(line: &[u8]) -> &[u8] {
    let end = line
        .iter()
        .rposition(|b| !matches!(b, b'\r' | b'\n' | b' ' | b'\t'))
        .map_or(0, |i| i.saturating_add(1));
    line.get(..end).unwrap_or_default()
}

/// The label of a `-----BEGIN label-----` or `-----END label-----` line.
fn label<'a>(line: &'a [u8], prefix: &[u8]) -> Option<&'a str> {
    let rest = line.strip_prefix(prefix)?.strip_suffix(b"-----")?;
    std::str::from_utf8(rest).ok()
}

impl<R: BufRead> Dearmor<R> {
    /// Reads `input` with the default options.
    pub fn new(input: R) -> Self {
        Self::with_options(input, DearmorOptions::default())
    }

    /// Reads `input` with `opt`.
    pub fn with_options(input: R, opt: DearmorOptions) -> Self {
        Self {
            typ: None,
            headers: BTreeMap::new(),
            checksum: None,
            source: input,
            state: State::Header,
            decoder: Decoder::default(),
            out: Vec::new(),
            pos: 0,
            pending_line: None,
            crc: opt.crc24_check.then(Crc24::default),
            max_buffer_limit: opt.limit,
        }
    }

    /// Reads the body of a block whose header was read already.
    pub fn after_header(typ: BlockType, headers: Headers, input: R, limit: usize) -> Self {
        let mut this = Self::with_options(input, DearmorOptions::default().set_limit(limit));
        this.typ = Some(typ);
        this.headers = headers;
        this.state = State::Body;
        this
    }

    /// The block type, headers, checksum and source (glomar: the source
    /// itself, not a `buffer_redux::BufReader` of it), positioned after
    /// what was read.
    pub fn into_parts(self) -> (Option<BlockType>, Headers, Option<u64>, BufReader<R>) {
        (
            self.typ,
            self.headers,
            self.checksum,
            BufReader::new(self.source),
        )
    }

    /// The length limit.
    pub const fn max_buffer_limit(&self) -> usize {
        self.max_buffer_limit
    }

    /// Reads the header alone: the block type, headers, whether data came
    /// before it, and the source positioned after it.
    ///
    /// # Errors
    ///
    /// If there is no valid header, or the header was read already.
    pub fn read_only_header(mut self) -> Result<(BlockType, Headers, bool, R)> {
        ensure!(
            self.state == State::Header,
            "invalid state, cannot read header"
        );
        let (typ, headers, leading) = self.parse_header(false)?;
        Ok((typ, headers, leading, self.source))
    }

    /// Reads the header.
    ///
    /// # Errors
    ///
    /// If there is no valid header, or the header was read already.
    pub fn read_header(&mut self) -> Result<()> {
        ensure!(
            self.state == State::Header,
            "invalid state, cannot read header"
        );
        let (typ, headers, _) = self.parse_header(true)?;
        self.typ = Some(typ);
        self.headers = headers;
        self.state = State::Body;
        Ok(())
    }

    /// The checksum status.
    pub fn crc24_status(&self) -> ArmorCrc24Status {
        let Some(footer) = self.checksum else {
            return ArmorCrc24Status::NoCrc24;
        };
        let footer_crc = u32::try_from(footer).unwrap_or(u32::MAX);
        match self.crc {
            None => ArmorCrc24Status::Unchecked { footer_crc },
            Some(crc) if crc.finish() == footer_crc => {
                ArmorCrc24Status::CheckedOk { crc: footer_crc }
            }
            Some(crc) => ArmorCrc24Status::CheckedInvalid {
                footer_crc,
                calculated_crc: crc.finish(),
            },
        }
    }

    /// The next line, at most the limit long; `None` at the end.
    fn line(&mut self) -> io::Result<Option<Vec<u8>>> {
        let mut line = Vec::new();
        let limit = u64::try_from(self.max_buffer_limit)
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        (&mut self.source)
            .take(limit)
            .read_until(b'\n', &mut line)?;
        if line.len() > self.max_buffer_limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "armor line too long",
            ));
        }
        Ok((!line.is_empty()).then_some(line))
    }

    /// Parses the header line and headers. A body line that follows the
    /// headers without the blank separator is kept when `lenient`.
    fn parse_header(&mut self, lenient: bool) -> Result<(BlockType, Headers, bool)> {
        let mut leading = false;
        let mut seen = 0usize;
        let typ = loop {
            let line = self
                .line()?
                .ok_or_else(|| format_err!("no armor header found"))?;
            seen = seen.saturating_add(line.len());
            ensure!(seen <= self.max_buffer_limit, "input too large");
            let text = trim_end(&line);
            if let Some(at) = text.windows(11).position(|w| w == b"-----BEGIN ") {
                let label = text.get(at..).and_then(|t| label(t, b"-----BEGIN "));
                if let Some(typ) = label.and_then(BlockType::from_label) {
                    leading |= at > 0;
                    break typ;
                }
            }
            leading = true;
        };
        let mut headers = Headers::new();
        loop {
            let line = self
                .line()?
                .ok_or_else(|| format_err!("armor ends in its headers"))?;
            seen = seen.saturating_add(line.len());
            ensure!(seen <= self.max_buffer_limit, "input too large");
            let text = trim_end(&line);
            if text.is_empty() {
                break;
            }
            let Some(colon) = text.iter().position(|&b| b == b':') else {
                ensure!(
                    lenient && typ != BlockType::CleartextMessage,
                    "missing blank line after the armor headers"
                );
                self.pending_line = Some(line);
                break;
            };
            let (key, value) = text.split_at(colon);
            let key = std::str::from_utf8(key)?.to_string();
            let value = std::str::from_utf8(value.get(1..).unwrap_or_default())?
                .trim_start()
                .to_string();
            let values = headers.entry(key.clone()).or_default();
            if typ == BlockType::CleartextMessage && key == "Hash" {
                values.extend(value.split(',').map(|v| v.trim().to_string()));
            } else {
                values.push(value);
            }
        }
        Ok((typ, headers, leading))
    }

    /// Decodes the next line into `out`, or reads the footer.
    fn next_line(&mut self) -> io::Result<()> {
        let line = match self.pending_line.take() {
            Some(line) => line,
            None => self.line()?.ok_or_else(|| {
                io::Error::new(io::ErrorKind::UnexpectedEof, "missing armor footer")
            })?,
        };
        let text = trim_end(&line);
        if text.starts_with(b"-----END ") {
            return self.footer(text).map_err(io::Error::other);
        }
        if text.len() == 5 && text.first() == Some(&b'=') && self.checksum.is_none() {
            let crc = crate::base64::decode(text.get(1..).unwrap_or_default())
                .map_err(io::Error::other)?;
            let [a, b, c] = crc.as_slice() else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid armor checksum",
                ));
            };
            self.checksum = Some(u64::from(u32::from_be_bytes([0, *a, *b, *c])));
            return Ok(());
        }
        if self.checksum.is_some() && !text.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "data after the armor checksum",
            ));
        }
        self.out.clear();
        self.pos = 0;
        for (at, &c) in text.iter().enumerate() {
            if !c.is_ascii_whitespace() {
                self.decoder
                    .push(at, c, &mut self.out)
                    .map_err(io::Error::other)?;
            }
        }
        if let Some(crc) = &mut self.crc {
            crc.update(&self.out);
        }
        Ok(())
    }

    fn footer(&mut self, text: &[u8]) -> Result<()> {
        self.out.clear();
        self.pos = 0;
        self.decoder.finish_into(&mut self.out)?;
        if let Some(crc) = &mut self.crc {
            crc.update(&self.out);
        }
        let typ = label(text, b"-----END ").and_then(BlockType::from_label);
        self.state = State::Done;
        ensure!(
            typ.is_some() && typ == self.typ,
            "armor ascii footer does not match header: {:?} != {typ:?}",
            self.typ
        );
        ensure!(
            !matches!(self.crc24_status(), ArmorCrc24Status::CheckedInvalid { .. }),
            "invalid crc24 checksum"
        );
        Ok(())
    }
}

impl<R: BufRead> Read for Dearmor<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.pos < self.out.len() {
                let available = self.out.get(self.pos..).unwrap_or_default();
                let n = available.len().min(buf.len());
                buf.get_mut(..n)
                    .unwrap_or_default()
                    .copy_from_slice(available.get(..n).unwrap_or_default());
                self.pos = self.pos.saturating_add(n);
                return Ok(n);
            }
            match self.state {
                State::Header => self.read_header().map_err(io::Error::other)?,
                State::Body => self.next_line()?,
                State::Done => return Ok(0),
            }
        }
    }
}
