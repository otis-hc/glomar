//! Byte views for the Kani proofs of the SIMD moves.

/// `value`'s bytes as memory holds them.
pub(crate) fn bytes<T, const N: usize>(value: &T) -> [u8; N] {
    const { assert!(size_of::<T>() == N) };
    #[allow(unsafe_code, reason = "reads a value's bytes")]
    // SAFETY: reads the `N` bytes of `value`; integer arrays and vectors have
    // no padding.
    unsafe {
        core::ptr::from_ref(value)
            .cast::<[u8; N]>()
            .read_unaligned()
    }
}

/// The `T` whose bytes are `bytes`.
pub(crate) fn from_bytes<T, const N: usize>(bytes: [u8; N]) -> T {
    const { assert!(size_of::<T>() == N) };
    #[allow(unsafe_code, reason = "builds a vector from its bytes")]
    // SAFETY: `T` is a vector, valid for every bit pattern, of `N` bytes.
    unsafe {
        core::ptr::from_ref(&bytes).cast::<T>().read_unaligned()
    }
}
