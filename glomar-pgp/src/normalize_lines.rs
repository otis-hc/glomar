//! Normalizing line endings.

use std::borrow::Cow;
use std::io::{self, Read};

use crate::line_writer::LineBreak;

/// Rewrites every `\n` and `\r\n` of its source as one line break; a lone
/// `\r` is kept.
#[derive(Debug)]
pub struct NormalizedReader<R: Read> {
    source: R,
    line_break: LineBreak,
    pending_cr: bool,
    out: Vec<u8>,
    pos: usize,
    done: bool,
}

impl<R: Read> NormalizedReader<R> {
    /// Normalizes `source` to `line_break`.
    pub const fn new(source: R, line_break: LineBreak) -> Self {
        Self {
            source,
            line_break,
            pending_cr: false,
            out: Vec::new(),
            pos: 0,
            done: false,
        }
    }

    fn refill(&mut self) -> io::Result<()> {
        let mut chunk = [0; 4096];
        let n = self.source.read(&mut chunk)?;
        self.out.clear();
        self.pos = 0;
        if n == 0 {
            self.done = true;
            if std::mem::take(&mut self.pending_cr) {
                self.out.push(b'\r');
            }
            return Ok(());
        }
        let mut pending_cr = self.pending_cr;
        normalize_into(
            chunk.get(..n).unwrap_or_default(),
            self.line_break,
            &mut pending_cr,
            &mut self.out,
        );
        self.pending_cr = pending_cr;
        Ok(())
    }
}

impl<R: Read> Read for NormalizedReader<R> {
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

pub(crate) fn normalize_into(
    input: &[u8],
    line_break: LineBreak,
    pending_cr: &mut bool,
    out: &mut Vec<u8>,
) {
    for part in input.split_inclusive(|&b| b == b'\n') {
        if std::mem::take(pending_cr) && part != b"\n" {
            out.push(b'\r');
        }
        let line = part.strip_suffix(b"\n");
        let (ended, line) = (line.is_some(), line.unwrap_or(part));
        let text = line.strip_suffix(b"\r");
        *pending_cr = !ended && text.is_some();
        out.extend_from_slice(text.unwrap_or(line));
        if ended {
            out.extend_from_slice(line_break.as_ref());
        }
    }
}

/// `s` with its line endings normalized.
pub(crate) fn normalize_lines(s: &str, line_break: LineBreak) -> Cow<'_, str> {
    if !s.contains('\n') {
        return Cow::Borrowed(s);
    }
    let mut out = Vec::with_capacity(s.len());
    let mut pending_cr = false;
    normalize_into(s.as_bytes(), line_break, &mut pending_cr, &mut out);
    if pending_cr {
        out.push(b'\r');
    }
    // Only ASCII line breaks were replaced, so the result is still UTF-8.
    Cow::Owned(String::from_utf8(out).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pieces_normalize_as_the_whole() {
        for _ in 0..2000 {
            let text: String = (0..rand::random_range(0..24))
                .filter_map(|_| "a\r\n".chars().nth(rand::random_range(0..3)))
                .collect();
            let (mut out, mut pending_cr) = (Vec::new(), false);
            for piece in text.as_bytes().chunks(rand::random_range(1..8)) {
                normalize_into(piece, LineBreak::Crlf, &mut pending_cr, &mut out);
            }
            if pending_cr {
                out.push(b'\r');
            }
            let lf = text.replace("\r\n", "\n");
            assert_eq!(out, lf.replace('\n', "\r\n").as_bytes(), "{lf:?}");
        }
    }
}
