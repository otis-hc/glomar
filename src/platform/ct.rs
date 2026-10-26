//! Constant-time primitives.
//!
//! Secrets flow through [`Choice`] (a 0/1 byte) and masks, never through
//! `bool` or `if`. [`barrier`] hides a value's origin from LLVM, which
//! otherwise may turn mask arithmetic back into a branch (as clang did to
//! Kyber, "Clangover").

/// Returns `value` unchanged, opaque to the optimiser.
#[inline]
fn barrier(mut value: u64) -> u64 {
    #[cfg(all(not(miri), target_pointer_width = "64"))]
    #[allow(
        unsafe_code,
        reason = "the optimisation barrier is an empty inline asm block"
    )]
    // SAFETY: an empty asm block that only claims to read and write one
    // register; it touches no memory, stack or flags.
    unsafe {
        core::arch::asm!("/* {0} */", inout(reg) value, options(pure, nomem, nostack, preserves_flags));
    }
    #[cfg(all(not(miri), not(target_pointer_width = "64")))]
    {
        // A `u64` needs two registers here.
        let [l0, l1, l2, l3, h0, h1, h2, h3] = value.to_le_bytes();
        let (mut low, mut high) = (
            u32::from_le_bytes([l0, l1, l2, l3]),
            u32::from_le_bytes([h0, h1, h2, h3]),
        );
        #[allow(
            unsafe_code,
            reason = "the optimisation barrier is an empty inline asm block"
        )]
        // SAFETY: an empty asm block that only claims to read and write two
        // registers; it touches no memory, stack or flags.
        unsafe {
            core::arch::asm!(
                "/* {0} {1} */",
                inout(reg) low,
                inout(reg) high,
                options(pure, nomem, nostack, preserves_flags),
            );
        }
        value = u64::from(high) << 32 | u64::from(low);
    }
    #[cfg(miri)]
    {
        value = core::hint::black_box(value);
    }
    value
}

/// A secret bit, 0 or 1.
#[derive(Clone, Copy)]
pub(crate) struct Choice(u8);

impl Choice {
    /// `bit` should be 0 or 1; only its low bit is kept, so [`Self::mask`]
    /// is always `0` or `0xff`.
    #[inline]
    pub(crate) fn from_bit(bit: u8) -> Self {
        let [low, ..] = barrier(u64::from(bit & 1)).to_le_bytes();
        Self(low)
    }

    /// 1 if `a == b`.
    #[inline]
    pub(crate) fn equal(a: u8, b: u8) -> Self {
        // Only `a ^ b == 0` borrows into the top bit.
        let [low, ..] = (u64::from(a ^ b).wrapping_sub(1) >> 63).to_le_bytes();
        Self::from_bit(low)
    }

    /// 1 if `x == 0`. `x` passes the barrier first: when it is an OR of
    /// words, LLVM otherwise fuses the test into a vector `movmskps`.
    #[inline]
    pub(crate) fn is_zero(x: u64) -> Self {
        let x = barrier(x);
        let [low, ..] = (((x | x.wrapping_neg()) >> 63) ^ 1).to_le_bytes();
        Self::from_bit(low)
    }

    pub(crate) const fn bit(self) -> u8 {
        self.0
    }

    /// `0xff` if 1, else `0`.
    pub(crate) const fn mask(self) -> u8 {
        0u8.wrapping_sub(self.0)
    }
}

/// 1 if `a == b`. The lengths are public; unequal lengths give 0.
pub(crate) fn bytes_equal(a: &[u8], b: &[u8]) -> Choice {
    let diff = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    let same = Choice::equal(diff, 0);
    if a.len() == b.len() {
        same
    } else {
        Choice::from_bit(0)
    }
}

/// Zeroes `bytes` unless `keep` is 1, without branching on it.
pub(crate) fn keep_or_wipe(bytes: &mut [u8], keep: Choice) {
    let mask = keep.mask();
    for b in bytes {
        *b &= mask;
    }
}

/// Constant-time selection.
pub(crate) trait Select: Copy {
    /// `b` if `choice` is 1, else `a`.
    fn select(a: &Self, b: &Self, choice: Choice) -> Self;

    /// Swaps `a` and `b` if `choice` is 1.
    fn swap(a: &mut Self, b: &mut Self, choice: Choice) {
        let (x, y) = (Self::select(a, b, choice), Self::select(b, a, choice));
        *a = x;
        *b = y;
    }
}

/// `x`, hidden from the optimiser so the loop around it stays scalar: LLVM
/// otherwise vectorises strided lane accesses into gathers, which are not in
/// Intel's DOIT list and leak through Gather Data Sampling.
#[inline]
pub(crate) fn opaque(x: u64) -> u64 {
    barrier(x)
}

/// Whether every byte of `bytes` is zero, without data-dependent branches.
///
/// The result is meant to be public (e.g. "reject this key").
#[inline]
pub(crate) fn is_zero(bytes: &[u8]) -> bool {
    let acc = bytes.iter().fold(0u64, |acc, &b| acc | u64::from(b));
    barrier(acc) == 0
}
