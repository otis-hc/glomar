//! Cryptographically secure randomness: [`SystemRandom`], the crate's
//! default, or a [`Drbg`] of your own.
//!
//! Every random value glomar draws itself (keys, nonces, IVs, blinding,
//! signature hedging) and every [`SystemRandom`] comes from one source:
//!
//! | Build | Default | Override, in the final binary only |
//! |---|---|---|
//! | `std` | Per-thread [`Drbg`], reseeded from the OS before every request | `--cfg glomar_rng="os"`: the OS CSPRNG directly |
//! | `no_std` | The OS CSPRNG directly | `--cfg glomar_rng="drbg"`: a fresh [`Drbg`] per call, slower since each collects about 5-8 ms of CPU jitter |
//!
//! [`Drbg`] is SP 800-90A `HMAC_DRBG` with SHA-512 and prediction
//! resistance, over-seeded from the OS and personalized with zero-credit
//! CPU jitter, machine identifiers and the caller's bytes
//! ([`Drbg::with_personalization`]).
//!
//! The OS CSPRNG is `getrandom`'s. Where there is none
//! (`wasm32-unknown-unknown`, bare metal), enable the `wasm-js` feature for
//! Web Crypto or register a
//! [custom backend](https://docs.rs/getrandom/latest/getrandom/#custom-backend).
//!
//! # Example
//!
//! ```
//! use glomar::rand::{self, SecureRandom, SystemRandom};
//!
//! let rng = SystemRandom::new();
//! let mut nonce = [0u8; 12];
//! rng.fill(&mut nonce)?;
//!
//! let key: [u8; 32] = rand::generate(&rng)?.expose();
//! # Ok::<(), glomar::error::Unspecified>(())
//! ```

use crate::error::Unspecified;
use crate::platform::stack::{self, scrubbed};
use core::fmt;

mod drbg;
pub(crate) mod hmac_drbg;
pub(crate) mod jitter;

pub use drbg::Drbg;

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

/// Scrubbed: the output is usually a key.
impl<T: sealed::SecureRandom> SecureRandom for T {
    fn fill(&self, dest: &mut [u8]) -> Result<(), Unspecified> {
        scrubbed::<{ stack::KEY }, _>(|| self.fill_impl(dest))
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

/// [`fill`] unscrubbed, for values public once drawn (nonces, IVs): a
/// prediction-resistant request leaves behind only its own output's
/// derivation.
pub(crate) fn fill_public(dest: &mut [u8]) -> Result<(), Unspecified> {
    sealed::SecureRandom::fill_impl(&SystemRandom::new(), dest)
}

/// The crate's default source, behind every random value it draws itself:
///
/// - with the `std` feature (the default), a [`Drbg`] per thread, created on
///   first use;
/// - without it, the operating system's CSPRNG, via `getrandom`.
///
/// The final binary can override either with `--cfg glomar_rng="os"`
/// (always the operating system) or `--cfg glomar_rng="drbg"` (without
/// `std`: a fresh [`Drbg`] per call, which collects jitter each time).
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemRandom(());

impl SystemRandom {
    /// Creates a handle to the default source.
    #[must_use]
    pub const fn new() -> Self {
        Self(())
    }
}

impl sealed::SecureRandom for SystemRandom {
    fn fill_impl(&self, dest: &mut [u8]) -> Result<(), Unspecified> {
        default_fill(dest)
    }
}

#[cfg(all(feature = "std", not(glomar_rng = "os")))]
fn default_fill(dest: &mut [u8]) -> Result<(), Unspecified> {
    std::thread_local! {
        static DRBG: core::cell::OnceCell<Drbg> = const { core::cell::OnceCell::new() };
    }
    // Once the thread's locals are destroyed, a one-off DRBG.
    DRBG.try_with(|cell| {
        let drbg = if let Some(drbg) = cell.get() {
            drbg
        } else {
            let fresh = Drbg::new()?;
            cell.get_or_init(|| fresh)
        };
        drbg.fill(dest)
    })
    .unwrap_or_else(|_| Drbg::new()?.fill(dest))
}

#[cfg(all(not(feature = "std"), glomar_rng = "drbg"))]
fn default_fill(dest: &mut [u8]) -> Result<(), Unspecified> {
    Drbg::new()?.fill(dest)
}

#[cfg(any(glomar_rng = "os", all(not(feature = "std"), not(glomar_rng = "drbg"))))]
fn default_fill(dest: &mut [u8]) -> Result<(), Unspecified> {
    os_fill(dest)
}

/// The operating system's CSPRNG.
fn os_fill(dest: &mut [u8]) -> Result<(), Unspecified> {
    getrandom::fill(dest).map_err(|_| Unspecified)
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
