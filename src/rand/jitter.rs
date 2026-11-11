//! The CPU-jitter entropy source (SP 800-90B). Its noise source is how
//! long a fixed walk over a memory block takes, read from the CPU's cycle
//! counter, after jitterentropy (Müller, "CPU Time Jitter Based
//! Non-Physical True Random Number Generator"). Every raw sample passes the
//! approved health tests (§4.4), then SHA-512, a vetted conditioning
//! function (§3.1.5.1.1), compresses the samples into [`entropy`]'s output.
//!
//! Each sample is credited with `1 / SAMPLES_PER_BIT` bits of min-entropy,
//! a fraction of what `ea_non_iid` measured on every machine in
//! `SECURITY.md`. An output takes `512 + 64` credited bits, so its 512 bits
//! have full entropy (SP 800-90C §2.6, item 11).
//!
//! Every call starts the health tests afresh and releases nothing until all
//! its samples pass: its first 1024 samples are the start-up test (§4.3,
//! item 4), and each call is an on-demand test (item 5). A failure fails the
//! call; the next one starts over.

use crate::digest;
use crate::error::Unspecified;
use crate::platform::ct::Choice;
use core::sync::atomic::{AtomicU8, Ordering::Relaxed};

/// Bytes of full-entropy output.
pub(crate) const OUTPUT_LEN: usize = 64;

/// Raw samples per credited bit: `H = 1/4`.
pub(crate) const SAMPLES_PER_BIT: u32 = 4;

/// Raw samples per output: `8 × OUTPUT_LEN + 64` credited bits.
const SAMPLES: u32 = (8 * 64 + 64) * SAMPLES_PER_BIT;

/// The health tests' false-positive rate: `α = 2^-30` (§4.3, item 3).
const ALPHA_LOG2: u32 = 30;

/// Repetition count test cutoff (§4.4.1): `1 + ⌈-log2(α) / H⌉`.
const RCT_CUTOFF: u32 = 1 + ALPHA_LOG2 * SAMPLES_PER_BIT;

/// Adaptive proportion test window for a non-binary source (§4.4.2).
const APT_WINDOW: u32 = 512;

/// Adaptive proportion test cutoff: `1 + CRITBINOM(W, 2^-H, 1 - α)`
/// (§4.4.2), checked by `tests::apt_cutoff`.
const APT_CUTOFF: u32 = 477;

/// Larger than most L1 data caches, so the walk's timing depends on cache
/// state. A power of two: a `u16` indexes it.
const MEMORY_LEN: usize = 1 << 16;

/// Memory updates per sample. Walks must span many counter steps: AMD EPYC
/// 9R45's TSC moves 26 ticks at a time, and at 256 updates one delta covered
/// 90% of samples. See `SECURITY.md` for the measurements.
pub(crate) const ACCESSES: usize = 1 << 14;

/// The walked memory. Its contents never matter; relaxed atomics make
/// concurrent walks sound and compile to plain loads and stores.
static MEMORY: [AtomicU8; MEMORY_LEN] = [const { AtomicU8::new(0) }; MEMORY_LEN];

/// Whether this target has a cycle counter, and so this source.
pub(crate) const AVAILABLE: bool = cfg!(all(
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64"
    ),
    not(miri)
));

/// Fills `out` with 512 bits of full entropy.
///
/// # Errors
///
/// [`Unspecified`] if a health test fails or the source is not
/// [`AVAILABLE`]; `out` is then untouched.
pub(crate) fn entropy(out: &mut [u8; OUTPUT_LEN]) -> Result<(), Unspecified> {
    if !AVAILABLE {
        return Err(Unspecified);
    }
    let mut health = Health::new();
    let mut conditioner = digest::Context::new(&digest::SHA512);
    let mut walk = Walk::new();
    for _ in 0..SAMPLES {
        let sample = walk.sample(ACCESSES);
        health.test(sample)?;
        conditioner.update(&sample.to_le_bytes());
    }
    let digest = conditioner.finish();
    out.iter_mut()
        .zip(digest.as_ref())
        .for_each(|(o, &b)| *o = b);
    Ok(())
}

/// Fills `out` with raw samples of `accesses` updates each, for SP 800-90B
/// assessment. Returns `false`, leaving `out` unspecified, where there is
/// no cycle counter.
#[cfg(glomar_audit)]
pub(crate) fn samples(out: &mut [u64], accesses: usize) -> bool {
    if !AVAILABLE {
        return false;
    }
    let mut walk = Walk::new();
    for sample in out {
        *sample = walk.sample(accesses);
    }
    true
}

/// Whether `samples` pass the health tests, for `tools/ct-audit`.
#[cfg(glomar_audit)]
pub(crate) fn health_passes(samples: impl IntoIterator<Item = u64>) -> bool {
    let mut health = Health::new();
    samples
        .into_iter()
        .all(|sample| health.test(sample).is_ok())
}

/// The noise source.
struct Walk {
    previous: u64,
    /// xorshift64 (Marsaglia) picks addresses, defeating the prefetcher. It
    /// adds no entropy; seeding it from the counter only varies the walk.
    state: u64,
}

impl Walk {
    fn new() -> Self {
        let previous = counter();
        Self {
            previous,
            state: previous | 1,
        }
    }

    /// The cycle-counter delta across one walk of `accesses` updates.
    fn sample(&mut self, accesses: usize) -> u64 {
        for _ in 0..accesses {
            self.state ^= self.state << 13;
            self.state ^= self.state >> 7;
            self.state ^= self.state << 17;
            let [a, b, ..] = self.state.to_le_bytes();
            if let Some(byte) = MEMORY.get(usize::from(u16::from_le_bytes([a, b]))) {
                byte.store(byte.load(Relaxed).wrapping_add(1), Relaxed);
            }
        }
        let now = counter();
        let delta = now.wrapping_sub(self.previous);
        self.previous = now;
        delta
    }
}

/// SP 800-90B §4.4's two approved tests, on secret samples without
/// branching on them: only the verdict is public.
struct Health {
    /// The last sample, and how many times in a row it has come.
    repeated: u64,
    repeats: u32,
    /// The sample opening the current window, its count, and the window's
    /// length so far.
    proportion: u64,
    occurrences: u32,
    seen: u32,
}

impl Health {
    const fn new() -> Self {
        Self {
            repeated: 0,
            repeats: 0,
            proportion: 0,
            occurrences: 0,
            seen: APT_WINDOW,
        }
    }

    fn test(&mut self, sample: u64) -> Result<(), Unspecified> {
        let same = mask(Choice::is_zero(sample ^ self.repeated));
        self.repeats = (self.repeats & same).wrapping_add(1);
        self.repeated = sample;

        if self.seen == APT_WINDOW {
            (self.proportion, self.occurrences, self.seen) = (sample, 0, 0);
        }
        let same = Choice::is_zero(sample ^ self.proportion).bit();
        self.occurrences = self.occurrences.wrapping_add(u32::from(same));
        self.seen = self.seen.wrapping_add(1);

        let failed = reached(self.repeats, RCT_CUTOFF) | reached(self.occurrences, APT_CUTOFF);
        if Choice::from_bit(failed).declassify() {
            return Err(Unspecified);
        }
        Ok(())
    }
}

/// `0xffff_ffff` if `choice`, else 0.
fn mask(choice: Choice) -> u32 {
    u32::from(choice.bit()).wrapping_neg()
}

/// 1 if `count >= cutoff`, for counts and cutoffs under 2^31.
const fn reached(count: u32, cutoff: u32) -> u8 {
    let [low, ..] = (cutoff.wrapping_sub(1).wrapping_sub(count) >> 31).to_le_bytes();
    low
}

/// The cycle counter; 0 without one.
#[cfg(all(target_arch = "x86_64", not(miri)))]
pub(crate) fn counter() -> u64 {
    #[allow(unsafe_code, reason = "_rdtsc is an unsafe intrinsic")]
    // SAFETY: RDTSC exists on every x86 CPU Rust targets and touches no memory.
    let tsc = unsafe { core::arch::x86_64::_rdtsc() };
    tsc
}

#[cfg(all(target_arch = "x86", not(miri)))]
pub(crate) fn counter() -> u64 {
    #[allow(unsafe_code, reason = "_rdtsc is an unsafe intrinsic")]
    // SAFETY: RDTSC exists on every x86 CPU Rust targets and touches no memory.
    let tsc = unsafe { core::arch::x86::_rdtsc() };
    tsc
}

/// The virtual counter: readable at EL0 on Linux, Windows and Apple
/// platforms. Its frequency varies widely (24 MHz on Apple M1, 1 GHz from
/// Armv8.6), so its samples carry less jitter there.
#[cfg(all(target_arch = "aarch64", not(miri)))]
pub(crate) fn counter() -> u64 {
    let value: u64;
    #[allow(unsafe_code, reason = "no intrinsic reads CNTVCT_EL0")]
    // SAFETY: reads a system register; no memory or stack access.
    unsafe {
        core::arch::asm!(
            "mrs {}, cntvct_el0",
            out(reg) value,
            options(nomem, nostack, preserves_flags),
        );
    }
    value
}

#[cfg(any(
    miri,
    not(any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64"))
))]
pub(crate) const fn counter() -> u64 {
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `APT_CUTOFF` is the smallest `C` with `P(B >= C) <= α` for
    /// `B ~ Binomial(W, 2^-H)`, in log space: the terms underflow `f64`.
    #[test]
    fn apt_cutoff() {
        let w = f64::from(APT_WINDOW);
        let p = (-1.0 / f64::from(SAMPLES_PER_BIT)).exp2();
        let ln_pmf = |k: u32| {
            let k = f64::from(k);
            let ln_choose: f64 = (1..=APT_WINDOW)
                .map(f64::from)
                .take_while(|&i| i <= k)
                .map(|i| ((w - k + i) / i).ln())
                .sum();
            ln_choose + k * p.ln() + (w - k) * (1.0 - p).ln()
        };
        let tail = |c: u32| (c..=APT_WINDOW).map(|k| ln_pmf(k).exp()).sum::<f64>();
        let alpha = (-f64::from(ALPHA_LOG2)).exp2();
        let cutoff = (1..=APT_WINDOW).find(|&c| tail(c) <= alpha).unwrap();
        assert_eq!(cutoff, APT_CUTOFF);
    }

    /// The tests pass this machine's source, and catch one stuck on a value
    /// (RCT) or returning it 15 times in 16 (APT).
    #[test]
    fn health() {
        let mut out = [0; OUTPUT_LEN];
        assert_eq!(entropy(&mut out).is_ok(), AVAILABLE);
        if AVAILABLE {
            assert_ne!(out, [0; OUTPUT_LEN]);
        }

        let stuck: u64 = rand::random();
        let mut health = Health::new();
        let passed = (0..SAMPLES).take_while(|_| health.test(stuck).is_ok());
        assert_eq!(passed.count(), usize::try_from(RCT_CUTOFF - 1).unwrap());

        let mut health = Health::new();
        let passed = (0..APT_WINDOW).take_while(|&i| {
            let sample = if i & 15 == 15 { rand::random() } else { stuck };
            health.test(sample).is_ok()
        });
        assert!(passed.count() < usize::try_from(APT_WINDOW).unwrap());
    }
}
