//! `Debug` output for public byte strings.

use core::fmt;

/// Formats as quoted lowercase hex.
pub(crate) struct Hex<'a>(pub(crate) &'a [u8]);

impl fmt::Debug for Hex<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("\"")?;
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))?;
        f.write_str("\"")
    }
}
