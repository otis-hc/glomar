//! Integer serialization, API-compatible with `ring::io`.

/// A big-endian positive integer, non-empty and without leading zeros.
#[derive(Clone, Copy, Debug)]
pub struct Positive<'a>(&'a [u8]);

impl<'a> Positive<'a> {
    /// `bytes`, which the caller has checked is non-empty with no leading
    /// zero.
    pub(crate) const fn new_non_empty_without_leading_zeros(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    /// The value, most significant byte first, without leading zeros.
    #[must_use]
    pub const fn big_endian_without_leading_zero(&self) -> &'a [u8] {
        self.0
    }

    /// The most significant byte.
    #[must_use]
    pub fn first_byte(&self) -> u8 {
        self.0.first().copied().unwrap_or(0)
    }
}
