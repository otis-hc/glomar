//! Wrapping output into lines.

use std::io;

/// A line ending.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineBreak {
    /// `\r\n`.
    Crlf,
    /// `\n`.
    Lf,
    /// `\r`.
    Cr,
}

impl AsRef<[u8]> for LineBreak {
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::Crlf => b"\r\n",
            Self::Lf => b"\n",
            Self::Cr => b"\r",
        }
    }
}

/// Writes its input in lines of `N` octets (glomar: a const generic, not
/// a `typenum` length). A zero width makes writes fail with
/// [`io::ErrorKind::InvalidInput`].
#[derive(Debug)]
pub struct LineWriter<'a, W: io::Write, const N: usize> {
    w: &'a mut W,
    line_break: LineBreak,
    column: usize,
    finished: bool,
}

impl<'a, W: io::Write, const N: usize> LineWriter<'a, W, N> {
    /// Wraps `w`.
    pub const fn new(w: &'a mut W, line_break: LineBreak) -> Self {
        Self {
            w,
            line_break,
            column: 0,
            finished: false,
        }
    }

    /// Ends the last line, if it is not empty.
    ///
    /// # Errors
    ///
    /// If writing fails.
    pub fn finish(&mut self) -> io::Result<()> {
        if !self.finished && self.column > 0 {
            self.w.write_all(self.line_break.as_ref())?;
            self.column = 0;
        }
        self.finished = true;
        Ok(())
    }
}

impl<W: io::Write, const N: usize> io::Write for LineWriter<'_, W, N> {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if self.finished {
            return Err(io::Error::other("write after finish"));
        }
        if N == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "zero line width",
            ));
        }
        let mut rest = input;
        while !rest.is_empty() {
            let (line, tail) = rest.split_at(N.saturating_sub(self.column).min(rest.len()));
            self.w.write_all(line)?;
            self.column = self.column.saturating_add(line.len());
            if self.column >= N {
                self.w.write_all(self.line_break.as_ref())?;
                self.column = 0;
            }
            rest = tail;
        }
        Ok(input.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.w.flush()
    }
}
