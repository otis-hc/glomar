//! Best-effort wiping of secrets (see SECURITY.md: copies in registers are
//! not wiped, and dead stack is [`super::stack`]'s). The stores are kept by
//! [`super::barrier`].

use core::ops::{Deref, DerefMut};

pub(crate) use super::barrier::overwrite;

pub(crate) trait Zeroize {
    fn zeroize(&mut self);
}

impl Zeroize for [u8] {
    fn zeroize(&mut self) {
        super::barrier::zero(self);
    }
}

impl<const N: usize> Zeroize for [u8; N] {
    fn zeroize(&mut self) {
        super::barrier::zero(self);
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
