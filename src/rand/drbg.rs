use super::ctr_drbg::{CtrDrbg, MAX_REQUEST, SEED_LEN};
use super::{os_fill, root, sealed};
use crate::error::Unspecified;
use crate::platform::stack::{self, scrubbed};
use crate::platform::zeroize::Zeroizing;
use core::cell::RefCell;
use core::fmt;

/// SP 800-90A Table 2's `max_additional_input_length` for the root's
/// `HMAC_DRBG`, 2^35 bits.
const MAX_PERSONALIZATION: u64 = 1 << 32;

/// `CTR_DRBG` with AES-256 (SP 800-90A Rev. 1 §10.2.1) at a 256-bit
/// security strength, with prediction resistance: a leaf of glomar's DRBG
/// tree (SP 800-90C §7).
///
/// - **Instantiation:** 384 bits from the process's root DRBG, which is
///   seeded once from both the operating system's CSPRNG and a CPU-jitter
///   entropy source with SP 800-90B health tests, each alone enough for
///   the full strength. The root stays secure while either source does.
/// - **Every request** reseeds with 384 fresh bits from the operating
///   system first (prediction resistance, SP 800-90A §9.3.1). A copy of the
///   state, e.g. in a `fork`ed child, cannot repeat the parent's output.
/// - **Self-tests:** known-answer tests of both DRBG mechanisms run once
///   per process, before the root's first instantiation.
///
/// Not [`Sync`]: give each thread its own. With `std`,
/// [`SystemRandom`](super::SystemRandom) keeps one per thread.
///
/// # Example
///
/// ```
/// use glomar::rand::{Drbg, SecureRandom};
///
/// let rng = Drbg::new()?;
/// let mut key = [0u8; 32];
/// rng.fill(&mut key)?;
/// # Ok::<(), glomar::error::Unspecified>(())
/// ```
pub struct Drbg(RefCell<CtrDrbg>);

impl Drbg {
    /// Instantiates a DRBG (SP 800-90A §9.1) with no caller personalization.
    ///
    /// The first in a process (with `std`; each one without) also
    /// instantiates the root, which collects CPU jitter for tens of
    /// milliseconds.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the operating system source fails, a self-test
    /// fails, or the jitter source fails its health tests. A cycle counter
    /// that barely varies (an emulated one, say) fails them every time; use
    /// `--cfg glomar_rng="os"` on such a host.
    pub fn new() -> Result<Self, Unspecified> {
        Self::with_personalization(&[])
    }

    /// Instantiates a DRBG with `personalization` mixed into its seed:
    /// anything that sets this instance apart, such as a host name, an
    /// installation or user ID, or a timestamp. It need not be secret and
    /// is credited with no entropy (SP 800-90A §8.7.1). It is the root's
    /// additional input for the request that seeds this DRBG.
    ///
    /// # Errors
    ///
    /// As [`Drbg::new`], or if `personalization` is longer than 2^32
    /// bytes.
    ///
    /// # Example
    ///
    /// ```
    /// use glomar::rand::{Drbg, SecureRandom};
    ///
    /// let rng = Drbg::with_personalization(b"build-server-7 / job 4211")?;
    /// let mut nonce = [0u8; 12];
    /// rng.fill(&mut nonce)?;
    /// # Ok::<(), glomar::error::Unspecified>(())
    /// ```
    pub fn with_personalization(personalization: &[u8]) -> Result<Self, Unspecified> {
        scrubbed::<{ stack::KEY }, _>(|| Self::instantiate(personalization))
    }

    fn instantiate(personalization: &[u8]) -> Result<Self, Unspecified> {
        if !u64::try_from(personalization.len()).is_ok_and(|len| len <= MAX_PERSONALIZATION) {
            return Err(Unspecified);
        }
        let mut seed = Zeroizing([0; SEED_LEN]);
        root::seed(&mut *seed, personalization)?;
        Ok(Self(RefCell::new(CtrDrbg::instantiate(&seed))))
    }
}

impl sealed::SecureRandom for Drbg {
    /// Each request with prediction resistance (SP 800-90A §9.3.1 steps 7
    /// and 8): reseed from the operating system, then generate.
    fn fill_impl(&self, dest: &mut [u8]) -> Result<(), Unspecified> {
        let mut drbg = self.0.try_borrow_mut().map_err(|_| Unspecified)?;
        dest.chunks_mut(MAX_REQUEST).try_for_each(|chunk| {
            let mut entropy = Zeroizing([0; SEED_LEN]);
            os_fill(&mut *entropy)?;
            drbg.reseed(&entropy);
            drbg.generate(chunk, None);
            Ok(())
        })
    }
}

impl fmt::Debug for Drbg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Drbg").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::super::SecureRandom;
    use super::*;

    /// Requests of any length, across the request limit, come out filled
    /// and never repeat between generators.
    #[test]
    fn fills_across_requests() {
        let personalization: [u8; 32] = rand::random();
        let a = Drbg::new().unwrap();
        let b = Drbg::with_personalization(&personalization).unwrap();
        let len = rand::random_range(MAX_REQUEST + 1..3 * MAX_REQUEST);
        let (mut x, mut y) = (std::vec![0; len], std::vec![0; len]);
        a.fill(&mut x).unwrap();
        b.fill(&mut y).unwrap();
        assert_ne!(x, y);
        assert!(x.chunks(64).all(|c| c.iter().any(|&b| b != 0)));
    }
}
