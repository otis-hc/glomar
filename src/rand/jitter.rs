//! CPU execution-time jitter: how long a fixed walk over a memory block
//! takes, read from the CPU's cycle counter. The idea is jitterentropy's
//! (Müller, "CPU Time Jitter Based Non-Physical True Random Number
//! Generator").
//!
//! A hypervisor controls the counter, and SP 800-90B's estimates hold only
//! for the setup measured, so [`super::Drbg`] credits it with no entropy and
//! feeds it only as personalization and additional input (SP 800-90A §8.7).
//! `tools/jitter-dump` records [`samples`] for SP 800-90B's `ea_non_iid` and
//! `ea_restart`; health tests (§4.4) belong with any entropy claim made from
//! those results.

use core::sync::atomic::{AtomicU8, Ordering::Relaxed};

/// Larger than most L1 data caches, so the walk's timing depends on cache
/// state. A power of two: a `u16` indexes it.
const MEMORY_LEN: usize = 1 << 16;

/// Memory updates per sample. Walks must span many counter steps: AMD EPYC
/// 9R45's TSC moves 26 ticks at a time, and at 256 updates one delta covered
/// 90% of samples. See `SECURITY.md` for the measurements.
const ACCESSES: usize = 1 << 14;

/// The walked memory. Its contents never matter; relaxed atomics make
/// concurrent walks sound and compile to plain loads and stores.
static MEMORY: [AtomicU8; MEMORY_LEN] = [const { AtomicU8::new(0) }; MEMORY_LEN];

/// Fills `out` with raw noise samples: the cycle-counter delta across one
/// walk each. Returns `false`, leaving `out` unspecified, where there is no
/// cycle counter.
pub(crate) fn samples(out: &mut [u64]) -> bool {
    if !HAS_COUNTER {
        return false;
    }
    let mut previous = counter();
    // xorshift64 (Marsaglia) picks addresses, defeating the prefetcher. It
    // adds no entropy; seeding it from the counter only varies the walk.
    let mut state = previous | 1;
    for sample in out {
        for _ in 0..ACCESSES {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let [a, b, ..] = state.to_le_bytes();
            if let Some(byte) = MEMORY.get(usize::from(u16::from_le_bytes([a, b]))) {
                byte.store(byte.load(Relaxed).wrapping_add(1), Relaxed);
            }
        }
        let now = counter();
        *sample = now.wrapping_sub(previous);
        previous = now;
    }
    true
}

const HAS_COUNTER: bool = cfg!(all(
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64"
    ),
    not(miri)
));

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

    /// Wherever there is a counter, the walk's duration varies. A coarse
    /// counter (`AArch64`'s, from 24 MHz) may read 0 for some walks.
    #[test]
    fn samples_vary() {
        let mut out = [0; 1024];
        assert_eq!(samples(&mut out), HAS_COUNTER);
        if !HAS_COUNTER {
            return;
        }
        assert!(out.iter().any(|&delta| delta != out[0]));
    }
}
