//! Error reporting.
//!
//! Errors deliberately carry no detail about *why* a cryptographic operation
//! failed, so they cannot act as an oracle.

use core::fmt;

/// An error with no details.
///
/// Returned by every operation whose failure reason must stay hidden, such as
/// AEAD decryption or signature verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unspecified;

impl fmt::Display for Unspecified {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Unspecified")
    }
}

impl core::error::Error for Unspecified {}

/// A key was rejected while being parsed or constructed.
///
/// Carries a static, non-secret description of the rejection reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyRejected(&'static str);

impl KeyRejected {
    /// The static description of why the key was rejected.
    #[must_use]
    pub const fn description_(&self) -> &'static str {
        self.0
    }

    // Same descriptions as `ring`.
    pub(crate) const fn invalid_component() -> Self {
        Self("InvalidComponent")
    }

    pub(crate) const fn invalid_encoding() -> Self {
        Self("InvalidEncoding")
    }

    pub(crate) const fn inconsistent_components() -> Self {
        Self("InconsistentComponents")
    }

    pub(crate) const fn wrong_algorithm() -> Self {
        Self("WrongAlgorithm")
    }

    pub(crate) const fn version_not_supported() -> Self {
        Self("VersionNotSupported")
    }

    pub(crate) const fn too_small() -> Self {
        Self("TooSmall")
    }

    pub(crate) const fn too_large() -> Self {
        Self("TooLarge")
    }

    pub(crate) const fn private_modulus_len_not_multiple_of_512_bits() -> Self {
        Self("PrivateModulusLenNotMultipleOf512Bits")
    }

    /// As `aws-lc-rs`: `TooSmall` or `TooLarge` unless `len == expected`.
    pub(crate) const fn check_len(len: usize, expected: usize) -> Result<(), Self> {
        if len < expected {
            Err(Self::too_small())
        } else if len > expected {
            Err(Self::too_large())
        } else {
            Ok(())
        }
    }
}

impl fmt::Display for KeyRejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl core::error::Error for KeyRejected {}

impl From<KeyRejected> for Unspecified {
    fn from(_: KeyRejected) -> Self {
        Self
    }
}

impl From<()> for Unspecified {
    fn from((): ()) -> Self {
        Self
    }
}

impl From<Unspecified> for () {
    fn from(_: Unspecified) -> Self {}
}

impl From<core::array::TryFromSliceError> for Unspecified {
    fn from(_: core::array::TryFromSliceError) -> Self {
        Self
    }
}

impl From<core::num::TryFromIntError> for Unspecified {
    fn from(_: core::num::TryFromIntError) -> Self {
        Self
    }
}

// Descriptions as in `aws-lc-rs`.
impl From<Unspecified> for KeyRejected {
    fn from(_: Unspecified) -> Self {
        Self("Unspecified")
    }
}

impl From<()> for KeyRejected {
    fn from((): ()) -> Self {
        Self("UnexpectedError")
    }
}

impl From<core::num::TryFromIntError> for KeyRejected {
    fn from(_: core::num::TryFromIntError) -> Self {
        Self("UnexpectedError")
    }
}
