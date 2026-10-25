//! Best-effort wiping of secrets (see SECURITY.md: copies in registers and
//! spilled stack slots are not wiped).

use core::sync::atomic::{Ordering, compiler_fence};

pub(crate) trait Zeroize {
    fn zeroize(&mut self);
}

impl Zeroize for [u8] {
    fn zeroize(&mut self) {
        for byte in self {
            overwrite(byte, 0);
        }
    }
}

impl<const N: usize> Zeroize for [u8; N] {
    fn zeroize(&mut self) {
        self.as_mut_slice().zeroize();
    }
}

impl<const N: usize> Zeroize for [u64; N] {
    fn zeroize(&mut self) {
        for limb in self {
            overwrite(limb, 0);
        }
    }
}

/// Overwrites `target` with `value` in a way the optimiser may not remove.
pub(crate) fn overwrite<T: Copy>(target: &mut T, value: T) {
    #[allow(
        unsafe_code,
        reason = "volatile writes keep the compiler from eliding the wipe"
    )]
    // SAFETY: `target` is a valid, aligned, exclusive reference, and `T: Copy`
    // has no destructor to skip.
    unsafe {
        core::ptr::write_volatile(target, value);
    };
    compiler_fence(Ordering::SeqCst);
}
