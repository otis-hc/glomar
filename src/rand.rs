//! Cryptographically secure randomness from the operating system.
//!
//! # Example
//!
//! ```
//! use tachyon_crypto::rand::{self, SecureRandom, SystemRandom};
//!
//! let rng = SystemRandom::new();
//! let mut nonce = [0u8; 12];
//! rng.fill(&mut nonce)?;
//!
//! let key: [u8; 32] = rand::generate(&rng)?.expose();
//! # Ok::<(), tachyon_crypto::error::Unspecified>(())
//! ```

use crate::error::Unspecified;
use core::fmt;

/// A secure random number generator.
///
/// Sealed: only this crate's generators implement it, so a caller cannot
/// substitute a weak one.
pub trait SecureRandom: sealed::SecureRandom {
    /// Fills `dest` with random bytes.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the underlying source fails.
    fn fill(&self, dest: &mut [u8]) -> Result<(), Unspecified>;
}

impl<T: sealed::SecureRandom> SecureRandom for T {
    fn fill(&self, dest: &mut [u8]) -> Result<(), Unspecified> {
        self.fill_impl(dest)
    }
}

/// A value that can be built from random bytes, for use with [`generate`].
pub trait RandomlyConstructable: sealed::RandomlyConstructable {}

impl<T: sealed::RandomlyConstructable> RandomlyConstructable for T {}

/// A freshly generated random value.
///
/// Its `Debug` output does not reveal the value, and it is wiped on drop
/// (best effort) unless [`Random::expose`]d.
pub struct Random<T: RandomlyConstructable>(T);

impl<T: RandomlyConstructable> Random<T> {
    /// Returns the random value.
    pub fn expose(mut self) -> T {
        core::mem::replace(&mut self.0, T::zero())
    }
}

impl<T: RandomlyConstructable> Drop for Random<T> {
    fn drop(&mut self) {
        crate::platform::zeroize::Zeroize::zeroize(self.0.as_mut_bytes());
    }
}

impl<T: RandomlyConstructable> fmt::Debug for Random<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Random").finish_non_exhaustive()
    }
}

/// Generates a random value of type `T`.
///
/// # Errors
///
/// [`Unspecified`] if `rng` fails.
pub fn generate<T: RandomlyConstructable>(
    rng: &dyn SecureRandom,
) -> Result<Random<T>, Unspecified> {
    let mut value = T::zero();
    rng.fill(value.as_mut_bytes())?;
    Ok(Random(value))
}

/// Fills `dest` from [`SystemRandom`].
///
/// # Errors
///
/// [`Unspecified`] if the operating system source fails.
pub fn fill(dest: &mut [u8]) -> Result<(), Unspecified> {
    SystemRandom::new().fill(dest)
}

/// The operating system's CSPRNG, via `getrandom`.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemRandom(());

impl SystemRandom {
    /// Creates a handle to the operating system's CSPRNG.
    #[must_use]
    pub const fn new() -> Self {
        Self(())
    }
}

impl sealed::SecureRandom for SystemRandom {
    fn fill_impl(&self, dest: &mut [u8]) -> Result<(), Unspecified> {
        getrandom::fill(dest).map_err(|_| Unspecified)
    }
}

mod sealed {
    use crate::error::Unspecified;

    pub trait SecureRandom: core::fmt::Debug {
        fn fill_impl(&self, dest: &mut [u8]) -> Result<(), Unspecified>;
    }

    pub trait RandomlyConstructable: Sized {
        fn zero() -> Self;
        fn as_mut_bytes(&mut self) -> &mut [u8];
    }

    impl<const N: usize> RandomlyConstructable for [u8; N] {
        fn zero() -> Self {
            [0; N]
        }

        fn as_mut_bytes(&mut self) -> &mut [u8] {
            self.as_mut_slice()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn draws_are_independent() {
        let rng = SystemRandom::new();
        let a: [u8; 32] = generate(&rng).unwrap().expose();
        let mut b = [0u8; 32];
        fill(&mut b).unwrap();

        assert_ne!(a, [0; 32]);
        assert_ne!(a, b);
    }
}
