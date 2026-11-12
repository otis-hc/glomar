//! The deprecated Revocation Key subpacket's value (RFC 9580 §5.2.3.23).

use crate::crypto::public_key::PublicKeyAlgorithm;

/// A designated revoker.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RevocationKey {
    /// Whether the relationship is sensitive.
    pub class: RevocationKeyClass,
    /// The revoker's algorithm.
    pub algorithm: PublicKeyAlgorithm,
    /// The revoker's fingerprint.
    pub fingerprint: Vec<u8>,
}

/// The class octet of a [`RevocationKey`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RevocationKeyClass {
    /// 0x80.
    Default,
    /// 0xC0: not to be exported.
    Sensitive,
}

impl TryFrom<u8> for RevocationKeyClass {
    type Error = u8;

    fn try_from(value: u8) -> Result<Self, u8> {
        match value {
            0x80 => Ok(Self::Default),
            0xc0 => Ok(Self::Sensitive),
            other => Err(other),
        }
    }
}

impl From<RevocationKeyClass> for u8 {
    fn from(class: RevocationKeyClass) -> Self {
        match class {
            RevocationKeyClass::Default => 0x80,
            RevocationKeyClass::Sensitive => 0xc0,
        }
    }
}

impl RevocationKey {
    /// A revoker of `class` with `algorithm` and `fingerprint`.
    #[must_use]
    pub fn new(
        class: RevocationKeyClass,
        algorithm: PublicKeyAlgorithm,
        fingerprint: &[u8],
    ) -> Self {
        Self {
            class,
            algorithm,
            fingerprint: fingerprint.to_vec(),
        }
    }
}
