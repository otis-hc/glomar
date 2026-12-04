//! AES key wrap (RFC 3394), for ECDH and X25519/X448 session keys.

use std::fmt;

use glomar::error::Unspecified;
use glomar::key_wrap::{AES_128, AES_192, AES_256, AesKek, KeyWrap};
// rPGP returns the zeroize crate's `Zeroizing`.
use zeroize::Zeroizing;

/// Why wrapping or unwrapping failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Data not a multiple of 8 octets, or shorter than 16 (24 to unwrap).
    #[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
    InvalidDataSize { size: usize },
    /// A key-encryption key not of 16, 24 or 32 octets.
    #[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
    InvalidKeySize { size: usize },
    /// The wrapped key failed its integrity check.
    #[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
    Unwrap { source: Unspecified },
    /// Wrapping failed.
    #[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
    Wrap { source: Unspecified },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDataSize { size } => write!(f, "invalid key wrap data size {size}"),
            Self::InvalidKeySize { size } => write!(f, "invalid key wrap key size {size}"),
            Self::Unwrap { .. } => f.write_str("key unwrap failed"),
            Self::Wrap { .. } => f.write_str("key wrap failed"),
        }
    }
}

impl std::error::Error for Error {}

fn kek(key: &[u8]) -> Result<AesKek, Error> {
    let cipher = match key.len() {
        16 => &AES_128,
        24 => &AES_192,
        32 => &AES_256,
        size => return Err(Error::InvalidKeySize { size }),
    };
    AesKek::new(cipher, key).map_err(|_| Error::InvalidKeySize { size: key.len() })
}

/// Wraps `data` under `key`.
///
/// # Errors
///
/// For a key or data of an unsuitable length.
pub fn wrap(key: &[u8], data: &[u8]) -> Result<Vec<u8>, Error> {
    if !data.len().is_multiple_of(8) || data.len() < 16 {
        return Err(Error::InvalidDataSize { size: data.len() });
    }
    let mut out = vec![0; data.len().saturating_add(8)];
    kek(key)?
        .wrap(data, &mut out)
        .map_err(|source| Error::Wrap { source })?;
    Ok(out)
}

/// Unwraps `data` under `key`.
///
/// # Errors
///
/// For a key or data of an unsuitable length, or a failed integrity check.
pub fn unwrap(key: &[u8], data: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    if !data.len().is_multiple_of(8) || data.len() < 24 {
        return Err(Error::InvalidDataSize { size: data.len() });
    }
    let mut out = Zeroizing::new(vec![0; data.len().saturating_sub(8)]);
    kek(key)?
        .unwrap(data, &mut out)
        .map_err(|source| Error::Unwrap { source })?;
    Ok(out)
}
