//! Every inline `asm!` of the library but Valgrind's client requests
//! (`super::valgrind`, audit builds only). Each block touches only the
//! registers and memory it declares, and `tools/gate asm-audit` checks the
//! machine code around it.
//!
//! The optimiser barriers are empty `asm!` blocks where Rust has stable
//! inline asm. Elsewhere (e.g. WebAssembly, PowerPC, MIPS, SPARC) they fall
//! back to what the `zeroize` crate relies on: volatile reads, and wipes
//! made of volatile writes, which Rust guarantees are not removed
//! (SECURITY.md); [`clobber`] to `black_box` and a compiler fence, which
//! are best effort.

#[cfg(target_arch = "aarch64")]
mod aarch64;
pub(crate) mod s2n;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
mod x86;

#[cfg(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "android", target_vendor = "apple")
))]
pub(crate) use aarch64::dit;
#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_feature = "neon"
))]
pub(crate) use aarch64::sm;
#[cfg(target_arch = "aarch64")]
pub(crate) use aarch64::{clear_vector_registers, counter, wipe_stack};
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub(crate) use x86::{clear_vector_registers, counter, wipe_stack};
#[cfg(target_feature = "sse2")]
pub(crate) use x86::{opaque128, opaque256, opaque512};

/// The stack pointer of the function this expands in: a macro, as a
/// function would read its own.
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
macro_rules! stack_pointer {
    () => {{
        let sp: usize;
        #[allow(unsafe_code, reason = "reads the stack pointer")]
        // SAFETY: copies one register.
        unsafe {
            #[cfg(target_arch = "x86_64")]
            core::arch::asm!("mov {}, rsp", out(reg) sp, options(nomem, nostack, preserves_flags));
            #[cfg(target_arch = "x86")]
            core::arch::asm!("mov {}, esp", out(reg) sp, options(nomem, nostack, preserves_flags));
            #[cfg(target_arch = "aarch64")]
            core::arch::asm!("mov {}, sp", out(reg) sp, options(nomem, nostack, preserves_flags));
        }
        sp
    }};
}
/// Elsewhere: an address just below the frame this expands in (on
/// WebAssembly, in the shadow stack). Not a local of that frame, which may
/// hold live locals below it.
#[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
macro_rules! stack_pointer {
    () => {
        $crate::platform::asm::below_caller()
    };
}
pub(crate) use stack_pointer;

/// The address of a local of this call's own frame, which lies below its
/// caller's.
#[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
#[inline(never)]
pub(crate) fn below_caller() -> usize {
    let here = 0u8;
    core::ptr::from_ref(core::hint::black_box(&here)).addr()
}

#[cfg(any(
    target_arch = "x86",
    target_arch = "x86_64",
    target_arch = "arm",
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "riscv32",
    target_arch = "riscv64",
    target_arch = "loongarch64",
    target_arch = "s390x",
))]
mod barrier {
    /// Returns `value` unchanged, opaque to the optimiser.
    #[cfg(target_pointer_width = "64")]
    #[inline]
    pub(crate) fn value(mut value: u64) -> u64 {
        #[allow(unsafe_code, reason = "an empty asm block")]
        // SAFETY: claims to read and write one register; touches no memory,
        // stack or flags.
        unsafe {
            core::arch::asm!("/* {0} */", inout(reg) value, options(pure, nomem, nostack, preserves_flags));
        }
        value
    }

    /// Returns `value` unchanged, opaque to the optimiser. A `u64` needs
    /// two registers here.
    #[cfg(not(target_pointer_width = "64"))]
    #[inline]
    pub(crate) fn value(value: u64) -> u64 {
        let [l0, l1, l2, l3, h0, h1, h2, h3] = value.to_le_bytes();
        let (mut low, mut high) = (
            u32::from_le_bytes([l0, l1, l2, l3]),
            u32::from_le_bytes([h0, h1, h2, h3]),
        );
        #[allow(unsafe_code, reason = "an empty asm block")]
        // SAFETY: claims to read and write two registers; touches no memory,
        // stack or flags.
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

    /// As far as the optimiser knows, reads and rewrites `value`, so it is
    /// reloaded afterwards and nothing known about it before carries over.
    #[inline]
    pub(crate) fn clobber<T: ?Sized>(value: &mut T) {
        let ptr = core::ptr::from_mut(value).cast::<u8>();
        #[allow(unsafe_code, reason = "an empty asm block")]
        // SAFETY: reads one register; claims to touch memory but touches
        // no stack or flags.
        unsafe {
            core::arch::asm!("/* {0} */", in(reg) ptr, options(nostack, preserves_flags));
        }
    }

    /// Sets every element of `slice` to `value`, then keeps the stores: the
    /// asm may read memory through `slice`'s pointer, so they are not dead
    /// (`BoringSSL`'s `OPENSSL_cleanse`).
    #[inline]
    pub(crate) fn fill<T: Copy>(slice: &mut [T], value: T) {
        slice.fill(value);
        let ptr = slice.as_ptr();
        #[allow(unsafe_code, reason = "an empty asm block")]
        // SAFETY: reads one register; writes no memory, stack or flags.
        unsafe {
            core::arch::asm!("/* {0} */", in(reg) ptr, options(readonly, nostack, preserves_flags));
        }
    }
}

#[cfg(not(any(
    target_arch = "x86",
    target_arch = "x86_64",
    target_arch = "arm",
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "riscv32",
    target_arch = "riscv64",
    target_arch = "loongarch64",
    target_arch = "s390x",
)))]
mod barrier {
    /// Returns `value` unchanged, through a volatile read.
    #[inline]
    pub(crate) fn value(value: u64) -> u64 {
        #[allow(unsafe_code, reason = "a volatile read is the barrier without asm")]
        // SAFETY: reads the local `value`, valid and aligned.
        unsafe {
            core::ptr::read_volatile(&raw const value)
        }
    }

    /// [`black_box`](core::hint::black_box) on `value`'s address, then a
    /// compiler fence: the best effort without asm.
    #[inline]
    pub(crate) fn clobber<T: ?Sized>(value: &mut T) {
        core::hint::black_box(value);
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }

    /// Sets every element of `slice` to `value`, a volatile write each, as
    /// the `zeroize` crate wipes.
    #[inline]
    pub(crate) fn fill<T: Copy>(slice: &mut [T], value: T) {
        for element in slice {
            #[allow(unsafe_code, reason = "volatile writes are the barrier without asm")]
            // SAFETY: `element` is a valid, aligned, exclusive reference, and
            // `T: Copy` has no destructor to skip.
            unsafe {
                core::ptr::write_volatile(element, value);
            }
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}

pub(crate) use barrier::{clobber, fill, value};
