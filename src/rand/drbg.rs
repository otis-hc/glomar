use super::hmac_drbg::HmacDrbg;
use super::{jitter, os_fill, sealed};
use crate::digest;
use crate::error::Unspecified;
use crate::platform::stack::{self, scrubbed};
use crate::platform::zeroize::Zeroize;
use core::cell::RefCell;
use core::fmt;

/// Entropy input: twice the 256-bit security strength (SP 800-90A §8.6.3
/// allows more), as margin should the OS source fall short of full entropy.
const ENTROPY: usize = 64;

/// Twice the `s / 2` bits of nonce SP 800-90A §8.6.7 asks for.
const NONCE: usize = 32;

/// SP 800-90A Table 2's `max_number_of_bits_per_request`, 2^19 bits.
const MAX_REQUEST: usize = 1 << 16;

/// SP 800-90A Table 2's `max_personalization_string_length`, 2^35 bits.
const MAX_PERSONALIZATION: u64 = 1 << 32;

/// Raw jitter samples at instantiation.
const JITTER_SAMPLES: usize = 256;

/// `HMAC_DRBG` with SHA-512 (SP 800-90A Rev. 1 §10.1.2) at a 256-bit
/// security strength, with prediction resistance, seeded from the operating
/// system's CSPRNG and hedged with CPU timing jitter.
///
/// - **Instantiation:** 512 bits of entropy input and a 256-bit nonce from
///   [`SystemRandom`](super::SystemRandom), twice what SP 800-90A requires.
/// - **Every request** reseeds with 512 fresh bits from the operating system
///   first (prediction resistance, §9.3.1). A copy of the state, e.g. in a
///   `fork`ed child, cannot repeat the parent's output.
/// - **Personalization string** (§8.7.1): raw CPU-jitter samples where there
///   is a cycle counter (x86, x86-64, `AArch64`), the counter's value, stack
///   and static addresses (ASLR), the x86 CPUID signature and brand string,
///   then the caller's [`with_personalization`](Self::with_personalization)
///   bytes.
///
/// Only the operating system's bytes are credited with entropy. The rest can
/// add unpredictability and makes instances distinct, but never lowers the
/// security strength.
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
pub struct Drbg(RefCell<HmacDrbg>);

impl Drbg {
    /// Instantiates a DRBG (SP 800-90A §9.1) with no caller personalization.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the operating system source fails.
    pub fn new() -> Result<Self, Unspecified> {
        Self::with_personalization(&[])
    }

    /// Instantiates a DRBG with `personalization` appended to its
    /// personalization string: anything that sets this instance apart, such
    /// as a host name, an installation or user ID, or a timestamp. It need
    /// not be secret and is credited with no entropy (SP 800-90A §8.7.1).
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the operating system source fails, or
    /// `personalization` is longer than 2^32 bytes.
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
        let mut seed = [0; ENTROPY + NONCE];
        let mut jitter = Jitter::collect();
        let mut machine = machine(core::ptr::from_ref(&seed).addr());
        let drbg = os_fill(&mut seed).map(|()| {
            let (entropy, nonce) = seed.split_at(ENTROPY);
            HmacDrbg::instantiate(
                &digest::SHA512,
                &[entropy, nonce, jitter.as_bytes(), &machine, personalization],
            )
        });
        seed.zeroize();
        jitter.0.zeroize();
        machine.zeroize();
        drbg.map(|drbg| Self(RefCell::new(drbg)))
    }
}

/// One request with prediction resistance (SP 800-90A §9.3.1 steps 7 and
/// 8): reseed from the operating system, then generate.
fn generate(drbg: &mut HmacDrbg, out: &mut [u8]) -> Result<(), Unspecified> {
    let mut entropy = [0; ENTROPY];
    let filled = os_fill(&mut entropy);
    if filled.is_ok() {
        drbg.reseed(&entropy, &[]);
        drbg.generate(out, &[]);
    }
    entropy.zeroize();
    filled
}

impl sealed::SecureRandom for Drbg {
    fn fill_impl(&self, dest: &mut [u8]) -> Result<(), Unspecified> {
        let mut drbg = self.0.try_borrow_mut().map_err(|_| Unspecified)?;
        dest.chunks_mut(MAX_REQUEST)
            .try_for_each(|chunk| generate(&mut drbg, chunk))
    }
}

impl fmt::Debug for Drbg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Drbg").finish_non_exhaustive()
    }
}

/// Raw jitter samples as bytes; empty without a cycle counter.
struct Jitter([u8; JITTER_SAMPLES * 8], usize);

impl Jitter {
    fn collect() -> Self {
        let mut samples = [0; JITTER_SAMPLES];
        let mut bytes = [0; JITTER_SAMPLES * 8];
        if !jitter::samples(&mut samples) {
            return Self(bytes, 0);
        }
        for (chunk, sample) in bytes.as_chunks_mut::<8>().0.iter_mut().zip(samples) {
            *chunk = sample.to_le_bytes();
        }
        samples.zeroize();
        Self(bytes, JITTER_SAMPLES * 8)
    }

    fn as_bytes(&self) -> &[u8] {
        self.0.get(..self.1).unwrap_or_default()
    }
}

/// Three 64-bit words, then [`cpu_id`]'s 14 registers.
const MACHINE_LEN: usize = 3 * 8 + 14 * 4;

/// What sets this process and machine apart, without system calls: the
/// cycle counter, the `stack` address and a static's (both moved by ASLR),
/// and the CPU's identity. Zero where unavailable.
fn machine(stack: usize) -> [u8; MACHINE_LEN] {
    let mut out = [0; MACHINE_LEN];
    let static_addr = core::ptr::from_ref(&digest::SHA512).addr();
    let [stack, static_addr] =
        [stack, static_addr].map(|addr| u64::try_from(addr).unwrap_or_default());
    if let Some((head, cpu)) = out.split_first_chunk_mut::<24>() {
        let words = [jitter::counter(), stack, static_addr];
        for (chunk, word) in head.as_chunks_mut::<8>().0.iter_mut().zip(words) {
            *chunk = word.to_le_bytes();
        }
        cpu_id(cpu);
    }
    out
}

/// CPUID leaf 1's signature and initial APIC ID (`EAX`, `EBX`), and the
/// brand string (leaves `0x8000_0002` to `0x8000_0004`) where reported.
#[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), not(miri)))]
fn cpu_id(out: &mut [u8]) {
    use crate::platform::simd::arch::__cpuid;

    let leaf1 = __cpuid(1);
    let brand = (__cpuid(0x8000_0000).eax >= 0x8000_0004)
        .then(|| {
            (0x8000_0002..=0x8000_0004).flat_map(|leaf| {
                let r = __cpuid(leaf);
                [r.eax, r.ebx, r.ecx, r.edx]
            })
        })
        .into_iter()
        .flatten();
    let regs = [leaf1.eax, leaf1.ebx].into_iter().chain(brand);
    for (chunk, reg) in out.as_chunks_mut::<4>().0.iter_mut().zip(regs) {
        *chunk = reg.to_le_bytes();
    }
}

#[cfg(not(all(any(target_arch = "x86", target_arch = "x86_64"), not(miri))))]
const fn cpu_id(_: &mut [u8]) {}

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
