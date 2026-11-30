//! Wiping secrets (see SECURITY.md: copies in registers and dead stack are
//! [`super::stack`]'s).

use core::ops::{Deref, DerefMut};

/// Zeroes `bytes` (a `memset`, or `memory.fill` on WebAssembly), then keeps
/// the stores with [`asm::retain`](super::asm::retain).
pub(crate) fn zero(bytes: &mut [u8]) {
    if bytes.is_empty() {
        return;
    }
    bytes.fill(0);
    super::asm::retain(bytes.as_ptr());
}

/// Overwrites `target` with `value` in a way the optimiser may not remove:
/// one volatile store of the whole value (vector stores for arrays), on
/// every target. An ordinary store plus the asm barrier would free LLVM to
/// reschedule the SIMD kernels around it, onto instructions asm-audit has
/// not checked. LLVM lowers the store of a large array (240 bytes, not 128)
/// to a call to `memcpy`: in a hot path, wipe it an element at a time.
pub(crate) fn overwrite<T: Copy>(target: &mut T, value: T) {
    #[allow(
        unsafe_code,
        reason = "volatile writes keep the compiler from eliding the wipe"
    )]
    // SAFETY: `target` is a valid, aligned, exclusive reference, and `T: Copy`
    // has no destructor to skip.
    unsafe {
        core::ptr::write_volatile(target, value);
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

pub(crate) trait Zeroize {
    fn zeroize(&mut self);
}

impl Zeroize for [u8] {
    fn zeroize(&mut self) {
        zero(self);
    }
}

impl<const N: usize> Zeroize for [u8; N] {
    fn zeroize(&mut self) {
        zero(self);
    }
}

impl<const N: usize> Zeroize for [u64; N] {
    fn zeroize(&mut self) {
        overwrite(self, [0; N]);
    }
}

impl<const N: usize> Zeroize for Option<[u8; N]> {
    /// A `None` too: its payload is uninitialised, so a move fills it with
    /// stale stack.
    fn zeroize(&mut self) {
        self.get_or_insert([0; N]).zeroize();
    }
}

/// `T`, wiped on drop. Not `Copy`, so it is never duplicated implicitly.
///
/// Kernel states (hash, AES, Keccak, POLYVAL) wipe in their own `Drop`
/// with [`overwrite`] instead, which asm-audit relies on.
pub(crate) struct Zeroizing<T: Zeroize>(pub(crate) T);

impl<T: Zeroize> Drop for Zeroizing<T> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl<T: Zeroize + Clone> Clone for Zeroizing<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T: Zeroize> Deref for Zeroizing<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T: Zeroize> DerefMut for Zeroizing<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// `zero` clears every byte of any slice of a buffer, and no other.
    #[kani::proof]
    fn zero_clears_exactly_its_slice() {
        let before: [u8; 8] = kani::any();
        let (from, to): (usize, usize) = (kani::any(), kani::any());
        kani::assume(from <= to && to <= 8);
        let mut buf = before;
        if let Some(slice) = buf.get_mut(from..to) {
            zero(slice);
        }
        for (i, (byte, old)) in buf.iter().zip(before).enumerate() {
            assert!(*byte == if (from..to).contains(&i) { 0 } else { old });
        }
    }

    #[kani::proof]
    fn overwrite_writes_exactly_its_value() {
        let (mut target, value): ([u64; 4], [u64; 4]) = (kani::any(), kani::any());
        overwrite(&mut target, value);
        assert!(target == value);
    }

    /// A `None` too, whose payload a move fills with stale stack.
    #[kani::proof]
    fn option_zeroizes_to_zeros() {
        let mut value: Option<[u8; 8]> = kani::any();
        value.zeroize();
        assert!(value == Some([0; 8]));
    }
}
