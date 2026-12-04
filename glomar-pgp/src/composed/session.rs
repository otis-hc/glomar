//! Session keys.

use zeroize::{Zeroize, Zeroizing};

use crate::crypto::sym::SymmetricKeyAlgorithm;
use crate::secret::Secret;

/// A session key's octets, wiped on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct RawSessionKey(Secret<Vec<u8>>);

impl std::fmt::Debug for RawSessionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RawSessionKey(..)")
    }
}

impl RawSessionKey {
    /// The length in octets.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl AsRef<[u8]> for RawSessionKey {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl From<&[u8]> for RawSessionKey {
    fn from(value: &[u8]) -> Self {
        Self(Secret::new(value.to_vec()))
    }
}

impl From<Vec<u8>> for RawSessionKey {
    fn from(value: Vec<u8>) -> Self {
        Self(Secret::new(value))
    }
}

impl From<Zeroizing<Vec<u8>>> for RawSessionKey {
    fn from(mut value: Zeroizing<Vec<u8>>) -> Self {
        Self(Secret::new(core::mem::take(&mut *value)))
    }
}

impl Zeroize for RawSessionKey {
    fn zeroize(&mut self) {
        glomar::zeroize::Zeroize::zeroize(&mut self.0);
    }
}

/// A decrypted session key, by the packets it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
pub enum PlainSessionKey {
    /// From a v3 PKESK or a v4 SKESK: the cipher comes with the key.
    V3_4 {
        sym_alg: SymmetricKeyAlgorithm,
        key: RawSessionKey,
    },
    /// From a LibrePGP v5 SKESK.
    V5 { key: RawSessionKey },
    /// From a v6 PKESK or SKESK: SEIPDv2 names the cipher.
    V6 { key: RawSessionKey },
}

impl PlainSessionKey {
    /// The cipher, for v3 and v4 session keys.
    #[must_use]
    pub const fn sym_algorithm(&self) -> Option<SymmetricKeyAlgorithm> {
        match self {
            Self::V3_4 { sym_alg, .. } => Some(*sym_alg),
            Self::V5 { .. } | Self::V6 { .. } => None,
        }
    }
}

impl Zeroize for PlainSessionKey {
    fn zeroize(&mut self) {
        match self {
            Self::V3_4 { key, .. } | Self::V5 { key } | Self::V6 { key } => key.zeroize(),
        }
    }
}
