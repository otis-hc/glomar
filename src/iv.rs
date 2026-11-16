//! Initialization vectors. The API follows `aws-lc-rs::iv`.

use crate::error::Unspecified;
use core::fmt;

/// The length of a 128-bit IV, in bytes.
pub const IV_LEN_128_BIT: usize = 16;

/// The length of a 64-bit IV, in bytes, for the legacy 64-bit block
/// ciphers. Not in `aws-lc-rs`.
pub const IV_LEN_64_BIT: usize = 8;

/// An IV of `L` bytes.
#[derive(Clone, Copy)]
pub struct FixedLength<const L: usize>([u8; L]);

impl<const L: usize> FixedLength<L> {
    /// The length in bytes.
    #[must_use]
    pub const fn size(&self) -> usize {
        L
    }

    /// A random IV from the system random number generator.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the generator fails.
    pub fn new() -> Result<Self, Unspecified> {
        let mut iv = [0; L];
        crate::rand::fill_public(&mut iv)?;
        Ok(Self(iv))
    }
}

impl<const L: usize> From<[u8; L]> for FixedLength<L> {
    fn from(value: [u8; L]) -> Self {
        Self(value)
    }
}

impl<const L: usize> From<&[u8; L]> for FixedLength<L> {
    fn from(value: &[u8; L]) -> Self {
        Self(*value)
    }
}

impl<const L: usize> TryFrom<&[u8]> for FixedLength<L> {
    type Error = Unspecified;

    fn try_from(value: &[u8]) -> Result<Self, Unspecified> {
        value.try_into().map(Self).map_err(|_| Unspecified)
    }
}

impl<const L: usize> TryFrom<FixedLength<L>> for [u8; L] {
    type Error = Unspecified;

    /// Never fails; the `Result` matches `aws-lc-rs`.
    fn try_from(value: FixedLength<L>) -> Result<Self, Unspecified> {
        Ok(value.0)
    }
}

impl<const L: usize> AsRef<[u8; L]> for FixedLength<L> {
    fn as_ref(&self) -> &[u8; L] {
        &self.0
    }
}

impl<const L: usize> fmt::Debug for FixedLength<L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("FixedLength")
            .field(&crate::platform::hex::Hex(&self.0))
            .finish()
    }
}
