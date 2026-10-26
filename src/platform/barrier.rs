//! The optimiser barriers under `ct` and `zeroize`.
//!
//! Where Rust has stable inline asm, each is an empty `asm!` block: LLVM
//! cannot see through it. Elsewhere (e.g. WebAssembly, PowerPC, MIPS,
//! SPARC), and under Miri, they are volatile accesses: LLVM may not assume
//! what a volatile read returns, nor drop a volatile write, but nothing
//! checks the machine code there (SECURITY.md).

#[cfg(all(
    not(miri),
    any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "arm64ec",
        target_arch = "riscv32",
        target_arch = "riscv64",
        target_arch = "loongarch64",
        target_arch = "s390x",
    )
))]
mod imp {
    /// Returns `value` unchanged, opaque to the optimiser.
    #[cfg(target_pointer_width = "64")]
    #[inline]
    pub(crate) fn value(mut value: u64) -> u64 {
        #[allow(
            unsafe_code,
            reason = "the optimisation barrier is an empty inline asm block"
        )]
        // SAFETY: an empty asm block that only claims to read and write one
        // register; it touches no memory, stack or flags.
        unsafe {
            core::arch::asm!("/* {0} */", inout(reg) value, options(pure, nomem, nostack, preserves_flags));
        }
        value
    }

    /// Returns `value` unchanged, opaque to the optimiser.
    #[cfg(not(target_pointer_width = "64"))]
    #[inline]
    pub(crate) fn value(value: u64) -> u64 {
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
        u64::from(high) << 32 | u64::from(low)
    }

    /// Zeroes `bytes` (a `memset` or vector stores, not a volatile store per
    /// byte), then [`retain`].
    pub(crate) fn zero(bytes: &mut [u8]) {
        bytes.fill(0);
        retain(bytes.as_ptr());
    }

    /// Keeps every store to `*ptr` before it: an empty asm block that may
    /// read memory through `ptr`, so those stores are not dead (`BoringSSL`'s
    /// `OPENSSL_cleanse`).
    #[inline]
    fn retain(ptr: *const u8) {
        #[allow(unsafe_code, reason = "the wipe barrier is an empty inline asm block")]
        // SAFETY: an empty asm block that reads one register; it writes no
        // memory, stack or flags.
        unsafe {
            core::arch::asm!("/* {0} */", in(reg) ptr, options(readonly, nostack, preserves_flags));
        }
    }
}

#[cfg(not(all(
    not(miri),
    any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "arm64ec",
        target_arch = "riscv32",
        target_arch = "riscv64",
        target_arch = "loongarch64",
        target_arch = "s390x",
    )
)))]
mod imp {
    use super::overwrite;

    /// Returns `value` unchanged, through a volatile read.
    #[inline]
    pub(crate) fn value(value: u64) -> u64 {
        #[allow(unsafe_code, reason = "a volatile read is the barrier without asm")]
        // SAFETY: reads the local `value`, valid and aligned.
        unsafe {
            core::ptr::read_volatile(&raw const value)
        }
    }

    /// Zeroes `bytes` through volatile writes, one byte at a time.
    pub(crate) fn zero(bytes: &mut [u8]) {
        for byte in bytes {
            overwrite(byte, 0);
        }
    }
}

pub(crate) use imp::{value, zero};

/// Overwrites `target` with `value` in a way the optimiser may not remove:
/// one volatile store of the whole value (vector stores for arrays), on
/// every target. An ordinary store plus the asm barrier would free LLVM to
/// reschedule the SIMD kernels around it, onto instructions asm-audit has
/// not checked.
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
