//! Small shared helpers.

use std::io::{self, BufRead, Read, Write};

use glomar::zeroize::Zeroizing;

use crate::errors::Result;

/// An enum of one-octet code points with a catch-all for the rest.
macro_rules! code_enum {
    (
        $(#[$meta:meta])*
        $vis:vis enum $name:ident {
            $($(#[$vmeta:meta])* $variant:ident = $value:literal,)+
            ; $(#[$ometa:meta])* $other:ident(u8),
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        $vis enum $name {
            $($(#[$vmeta])* $variant,)+
            $(#[$ometa])* $other(u8),
        }

        impl From<u8> for $name {
            fn from(value: u8) -> Self {
                match value {
                    $($value => Self::$variant,)+
                    other => Self::$other(other),
                }
            }
        }

        impl From<$name> for u8 {
            fn from(value: $name) -> Self {
                match value {
                    $($name::$variant => $value,)+
                    $name::$other(other) => other,
                }
            }
        }
    };
}

pub(crate) use code_enum;

pub(crate) fn read_buffered(reader: &mut impl BufRead, buf: &mut [u8]) -> io::Result<usize> {
    if buf.is_empty() {
        return Ok(0);
    }
    let n = reader.fill_buf()?.read(buf)?;
    reader.consume(n);
    Ok(n)
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(
        String::with_capacity(bytes.len().saturating_mul(2)),
        |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        },
    )
}

pub(crate) fn write_u8(w: &mut impl Write, value: u8) -> Result<()> {
    Ok(w.write_all(&[value])?)
}

pub(crate) fn write_be_u16(w: &mut impl Write, value: u16) -> Result<()> {
    Ok(w.write_all(&value.to_be_bytes())?)
}

pub(crate) fn write_be_u32(w: &mut impl Write, value: u32) -> Result<()> {
    Ok(w.write_all(&value.to_be_bytes())?)
}

/// A length that must fit a one-octet field.
pub(crate) fn u8_len(len: usize) -> Result<u8> {
    Ok(u8::try_from(len)?)
}

/// `bytes` with a one-octet length prefix.
pub(crate) fn write_u8_prefixed(w: &mut impl Write, bytes: &[u8]) -> Result<()> {
    write_u8(w, u8_len(bytes.len())?)?;
    Ok(w.write_all(bytes)?)
}

/// `bytes` without leading zero octets.
pub(crate) fn strip_leading_zeros(bytes: &[u8]) -> &[u8] {
    let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    bytes.get(start..).unwrap_or_default()
}

/// `bytes`, left-padded with zeros to `len` octets, if it fits.
pub(crate) fn left_pad(bytes: &[u8], len: usize) -> Option<Vec<u8>> {
    let bytes = strip_leading_zeros(bytes);
    let pad = len.checked_sub(bytes.len())?;
    let mut out = vec![0; pad];
    out.extend_from_slice(bytes);
    Some(out)
}

/// Makes room for `additional` octets, wiping the old allocation when `buf`
/// has to grow.
pub(crate) fn reserve_wiped(buf: &mut Zeroizing<Vec<u8>>, additional: usize) {
    let needed = buf.len().saturating_add(additional);
    if needed > buf.capacity() {
        let capacity = needed.max(buf.capacity().saturating_mul(2));
        let mut grown = Zeroizing::new(Vec::with_capacity(capacity));
        grown.extend_from_slice(buf);
        *buf = grown;
    }
}

/// Appends `data`, growing as [`reserve_wiped`].
pub(crate) fn extend_wiped(buf: &mut Zeroizing<Vec<u8>>, data: &[u8]) {
    reserve_wiped(buf, data.len());
    buf.extend_from_slice(data);
}

/// An array from a caller RNG.
pub(crate) fn random_array<const N: usize, R: rand_core::RngCore + ?Sized>(rng: &mut R) -> [u8; N] {
    let mut out = [0; N];
    rng.fill_bytes(&mut out);
    out
}
