//! Key IDs and fingerprints (RFC 9580 §5.5.4).

use std::fmt;

use crate::errors::Result;
use crate::types::KeyVersion;
use crate::util::hex;

/// An eight-octet key ID.
#[derive(Clone, Copy, Hash, Eq, PartialEq)]
pub struct KeyId([u8; 8]);

impl KeyId {
    /// The all-zero ID of an anonymous recipient (RFC 9580 §5.1.1).
    pub const WILDCARD: Self = Self([0; 8]);

    /// The ID `id`.
    #[must_use]
    pub const fn new(id: [u8; 8]) -> Self {
        Self(id)
    }

    /// Whether this is [`Self::WILDCARD`].
    #[must_use]
    pub fn is_wildcard(&self) -> bool {
        *self == Self::WILDCARD
    }
}

impl From<[u8; 8]> for KeyId {
    fn from(id: [u8; 8]) -> Self {
        Self(id)
    }
}

impl AsRef<[u8]> for KeyId {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex(&self.0))
    }
}

impl fmt::Debug for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyId({})", hex(&self.0))
    }
}

/// A key fingerprint, by key version.
#[derive(Clone, Eq, Hash, PartialEq)]
pub enum Fingerprint {
    /// Version 2: MD5.
    V2([u8; 16]),
    /// Version 3: MD5.
    V3([u8; 16]),
    /// Version 4: SHA-1.
    V4([u8; 20]),
    /// Version 5: SHA-256.
    V5([u8; 32]),
    /// Version 6: SHA-256.
    V6([u8; 32]),
    /// Of an unknown version.
    Unknown(Box<[u8]>),
}

impl Fingerprint {
    /// The fingerprint `fp` of a `version` key.
    ///
    /// # Errors
    ///
    /// If `fp` has the wrong length for `version`.
    pub fn new(version: KeyVersion, fp: &[u8]) -> Result<Self> {
        let wrong = |_| {
            format_err!(
                "illegal fingerprint length {} for key version {version:?}",
                fp.len()
            )
        };
        Ok(match version {
            KeyVersion::V2 => Self::V2(fp.try_into().map_err(wrong)?),
            KeyVersion::V3 => Self::V3(fp.try_into().map_err(wrong)?),
            KeyVersion::V4 => Self::V4(fp.try_into().map_err(wrong)?),
            KeyVersion::V5 => Self::V5(fp.try_into().map_err(wrong)?),
            KeyVersion::V6 => Self::V6(fp.try_into().map_err(wrong)?),
            KeyVersion::Other(_) => Self::Unknown(fp.into()),
        })
    }

    /// The length in octets.
    #[must_use]
    pub fn len(&self) -> usize {
        self.as_bytes().len()
    }

    /// Always false: no fingerprint is empty, but clippy asks for it.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.as_bytes().is_empty()
    }

    /// The version of the key it identifies.
    #[must_use]
    pub const fn version(&self) -> Option<KeyVersion> {
        match self {
            Self::V2(_) => Some(KeyVersion::V2),
            Self::V3(_) => Some(KeyVersion::V3),
            Self::V4(_) => Some(KeyVersion::V4),
            Self::V5(_) => Some(KeyVersion::V5),
            Self::V6(_) => Some(KeyVersion::V6),
            Self::Unknown(_) => None,
        }
    }

    /// The octets.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::V2(fp) | Self::V3(fp) => fp,
            Self::V4(fp) => fp,
            Self::V5(fp) | Self::V6(fp) => fp,
            Self::Unknown(fp) => fp,
        }
    }

    /// The key ID: the fingerprint's last eight octets for v4, the first
    /// eight for v5 and v6 (RFC 9580 §5.5.4).
    pub(crate) fn key_id(&self) -> Option<KeyId> {
        let fp = self.as_bytes();
        let id = match self {
            Self::V4(_) => fp.get(fp.len().checked_sub(8)?..)?,
            Self::V5(_) | Self::V6(_) => fp.get(..8)?,
            _ => return None,
        };
        id.try_into().ok().map(KeyId)
    }
}

impl AsRef<[u8]> for Fingerprint {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex(self.as_bytes()))
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Fingerprint({})", hex(self.as_bytes()))
    }
}

impl fmt::LowerHex for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex(self.as_bytes()))
    }
}

impl fmt::UpperHex for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex(self.as_bytes()).to_ascii_uppercase())
    }
}
