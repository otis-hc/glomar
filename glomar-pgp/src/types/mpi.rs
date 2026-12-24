//! Multiprecision integers (RFC 9580 §3.2).

use std::io::{BufRead, Write};

use bytes::Bytes;

use crate::errors::Result;
use crate::parsing::Reader;
use crate::ser::Serialize;
use crate::util::{strip_leading_zeros, write_be_u16};

/// A big-endian unsigned integer with a bit-count prefix.
#[derive(Clone, PartialEq, Eq, Default, Hash)]
pub struct Mpi(Bytes);

impl std::fmt::Debug for Mpi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Mpi({})", crate::util::hex(&self.0))
    }
}

impl Mpi {
    /// The integer with big-endian octets `raw`.
    #[must_use]
    pub fn from_slice(raw: &[u8]) -> Self {
        Self(Bytes::copy_from_slice(strip_leading_zeros(raw)))
    }

    /// GnuPG's SOS (LibrePGP §3.2.2) of `raw`, used for its Ed448 and X448
    /// keys: leading zero octets are kept, and GnuPG's `sos_write` counts
    /// all bits of a zero first octet.
    pub(crate) fn sos(raw: &[u8]) -> Self {
        Self(Bytes::copy_from_slice(raw))
    }

    /// The length of the minimal big-endian encoding.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the integer is zero.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The bits in the integer.
    pub(crate) fn bit_len(&self) -> usize {
        self.0.first().map_or(0, |&first| {
            let bits = match first {
                0 => 8,
                _ => usize::try_from(u8::BITS.saturating_sub(first.leading_zeros())).unwrap_or(0),
            };
            self.0
                .len()
                .saturating_sub(1)
                .saturating_mul(8)
                .saturating_add(bits)
        })
    }

    /// Reads an MPI.
    ///
    /// # Errors
    ///
    /// If the input ends early or the bit count is not canonical.
    pub fn try_from_reader<B: BufRead>(mut r: B) -> Result<Self> {
        let mut len = [0; 2];
        r.read_exact(&mut len)?;
        let bits = u16::from_be_bytes(len);
        let mut body = vec![0; usize::from(bits).div_ceil(8)];
        r.read_exact(&mut body)?;
        Self::checked(bits, body.into(), false)
    }

    pub(crate) fn parse(r: &mut Reader) -> Result<Self> {
        Self::parse_with_sos(r, false)
    }

    /// GnuPG's native Ed448 and X448 fields can count a leading zero octet.
    pub(crate) fn parse_with_sos(r: &mut Reader, sos: bool) -> Result<Self> {
        let bits = r.be_u16("mpi length")?;
        let raw = r.take(usize::from(bits).div_ceil(8), "mpi")?;
        Self::checked(bits, raw, sos)
    }

    fn checked(bits: u16, raw: Bytes, sos: bool) -> Result<Self> {
        let mpi = Self(raw);
        ensure!(
            (sos || mpi.0.first() != Some(&0)) && mpi.bit_len() == usize::from(bits),
            "noncanonical MPI bit count"
        );
        Ok(mpi)
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for Mpi {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Serialize for Mpi {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        write_be_u16(w, u16::try_from(self.bit_len())?)?;
        Ok(w.write_all(&self.0)?)
    }

    fn write_len(&self) -> usize {
        self.0.len().saturating_add(2)
    }
}
