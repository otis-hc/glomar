//! Constant-time comparison, API-compatible with `ring::constant_time` and
//! `aws_lc_rs::constant_time`.

use crate::error::Unspecified;
use crate::platform::ct;

/// Whether `a == b`, in time independent of their contents but not of their
/// lengths.
///
/// # Errors
///
/// [`Unspecified`] if they differ.
///
/// # Example
///
/// ```
/// use tachyon_crypto::constant_time::verify_slices_are_equal;
///
/// assert!(verify_slices_are_equal(b"tag", b"tag").is_ok());
/// assert!(verify_slices_are_equal(b"tag", b"tah").is_err());
/// ```
pub fn verify_slices_are_equal(a: &[u8], b: &[u8]) -> Result<(), Unspecified> {
    let _dit = crate::platform::dit::enable();
    if ct::bytes_equal(a, b).declassify() {
        Ok(())
    } else {
        Err(Unspecified)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    #[test]
    fn equal_only_when_every_byte_and_the_length_match() {
        let a: Vec<u8> = (0..rand::random_range(1..100))
            .map(|_| rand::random())
            .collect();
        assert!(verify_slices_are_equal(&a, &a.clone()).is_ok());
        let mut flipped = a.clone();
        flipped[rand::random_range(0..a.len())] ^= 1 << rand::random_range(0..8);
        assert!(verify_slices_are_equal(&a, &flipped).is_err());
        assert!(verify_slices_are_equal(&a, &a[1..]).is_err());
    }
}
