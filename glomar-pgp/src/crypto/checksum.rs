//! The checksums of secret keys and session keys (RFC 9580 §5.1, §5.5.3).

use std::fmt;
use std::io::Write;

use glomar::constant_time::verify_slices_are_equal;

use crate::errors::Result;

/// A checksum that did not match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChecksumMismatch;

impl fmt::Display for ChecksumMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("checksum mismatch")
    }
}

impl std::error::Error for ChecksumMismatch {}

/// SHA-1 input found to be a collision attack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sha1HashCollision;

impl fmt::Display for Sha1HashCollision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SHA-1 hash collision detected")
    }
}

impl std::error::Error for Sha1HashCollision {}

/// The two-octet sum of all octets, mod 65536.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SimpleChecksum(u16);

impl SimpleChecksum {
    /// The checksum, big-endian.
    #[must_use]
    pub const fn finalize(&self) -> [u8; 2] {
        self.0.to_be_bytes()
    }

    /// Writes the checksum.
    ///
    /// # Errors
    ///
    /// If writing fails.
    pub fn to_writer<W: Write>(&self, w: &mut W) -> std::io::Result<()> {
        w.write_all(&self.finalize())
    }
}

impl std::hash::Hasher for SimpleChecksum {
    fn finish(&self) -> u64 {
        self.0.into()
    }

    fn write(&mut self, bytes: &[u8]) {
        self.0 = bytes
            .iter()
            .fold(self.0, |sum, &b| sum.wrapping_add(b.into()));
    }
}

impl Write for SimpleChecksum {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        std::hash::Hasher::write(self, buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The simple checksum of `data`.
#[must_use]
pub fn calculate_simple(data: &[u8]) -> u16 {
    let mut sum = SimpleChecksum::default();
    std::hash::Hasher::write(&mut sum, data);
    sum.0
}

/// Checks `data` against the simple checksum `expected`, in constant time.
///
/// # Errors
///
/// [`ChecksumMismatch`] if it does not match.
pub fn simple(expected: [u8; 2], data: &[u8]) -> Result<(), ChecksumMismatch> {
    verify_slices_are_equal(&expected, &calculate_simple(data).to_be_bytes())
        .map_err(|_| ChecksumMismatch)
}

/// Writes the simple checksum of `data`.
///
/// # Errors
///
/// If writing fails.
pub fn simple_to_writer<W: Write>(data: &[u8], w: &mut W) -> std::io::Result<()> {
    w.write_all(&calculate_simple(data).to_be_bytes())
}

/// The SHA-1 of the concatenation of `data`, with collision detection.
///
/// # Errors
///
/// [`Sha1HashCollision`] if the input is a collision attack.
pub fn calculate_sha1<I, T>(data: I) -> Result<[u8; 20], Sha1HashCollision>
where
    I: IntoIterator<Item = T>,
    T: AsRef<[u8]>,
{
    let mut ctx = glomar::digest::Sha1CheckedContext::new();
    data.into_iter().for_each(|d| ctx.update(d.as_ref()));
    let digest = ctx.finish().map_err(|_| Sha1HashCollision)?;
    digest.as_ref().try_into().map_err(|_| Sha1HashCollision)
}
