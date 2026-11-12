//! Writing armor.

use std::io::Write;

use super::{BlockType, Crc24, Headers};
use crate::base64::Encoder;
use crate::errors::Result;
use crate::line_writer::{LineBreak, LineWriter};
use crate::ser::Serialize;

/// Writes `source` armored as `typ`, with `headers` and, if
/// `include_checksum`, the CRC-24 line.
///
/// # Errors
///
/// If serializing or writing fails.
pub fn write(
    source: &impl Serialize,
    typ: BlockType,
    writer: &mut impl Write,
    headers: Option<&Headers>,
    include_checksum: bool,
) -> Result<()> {
    write_header(writer, typ, headers)?;
    let mut crc = include_checksum.then(Crc24::default);
    {
        let mut lines = LineWriter::<_, 64>::new(writer.by_ref(), LineBreak::Lf);
        let mut encoder = Encoder::new(&mut lines);
        match crc.as_mut() {
            Some(crc) => source.to_writer(&mut Tee(crc, &mut encoder))?,
            None => source.to_writer(&mut encoder)?,
        }
        encoder.finish()?;
        lines.finish()?;
    }
    write_footer(writer, typ, crc)
}

pub(crate) fn write_header(
    writer: &mut impl Write,
    typ: BlockType,
    headers: Option<&Headers>,
) -> Result<()> {
    writeln!(writer, "-----BEGIN {typ}-----")?;
    for (key, values) in headers.into_iter().flatten() {
        for value in values {
            writeln!(writer, "{key}: {value}")?;
        }
    }
    writer.write_all(b"\n")?;
    Ok(writer.flush()?)
}

pub(crate) fn write_footer(
    writer: &mut impl Write,
    typ: BlockType,
    crc: Option<Crc24>,
) -> Result<()> {
    if let Some(crc) = crc {
        let [_, a, b, c] = crc.finish().to_be_bytes();
        writeln!(writer, "={}", crate::base64::encode(&[a, b, c]))?;
    }
    writeln!(writer, "-----END {typ}-----")?;
    Ok(())
}

/// Writes to both.
struct Tee<'a, A, B>(&'a mut A, &'a mut B);

impl<A: Write, B: Write> Write for Tee<'_, A, B> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.1.write(buf)?;
        self.0.write_all(buf.get(..n).unwrap_or_default())?;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()?;
        self.1.flush()
    }
}
