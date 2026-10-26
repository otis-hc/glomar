//! Arm's Data Independent Timing (`FEAT_DIT`): while `PSTATE.DIT` is set, the
//! listed data-processing instructions take time independent of their
//! operands (Arm ARM, "`PSTATE.DIT`"). `AArch64` cores need not guarantee that
//! otherwise, so every operation on secrets holds the guard from [`enable`], which sets
//! DIT and restores the caller's value on drop, as `BoringSSL` and `aws-lc` do.
//!
//! Set where the OS reports `FEAT_DIT`: `HWCAP_DIT` on Linux and Android, and
//! on every Apple silicon Mac. Elsewhere, and on other architectures, the
//! guard does nothing.

#[cfg(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "android", target_os = "macos"),
    not(miri)
))]
mod imp {
    /// `DIT` is `S3_3_C4_C2_5`; the flag is bit 24. Spelled by encoding so
    /// the assembler needs no `+dit`.
    const DIT: u64 = 1 << 24;

    /// `!Send`: `PSTATE.DIT` is per thread, so the guard must drop on the
    /// thread that set it.
    #[must_use]
    pub(crate) struct Guard {
        restore: bool,
        _thread: core::marker::PhantomData<*const ()>,
    }

    pub(crate) fn enable() -> Guard {
        let restore = supported() && !read();
        if restore {
            write(DIT);
        }
        Guard {
            restore,
            _thread: core::marker::PhantomData,
        }
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            if self.restore {
                write(0);
            }
        }
    }

    fn read() -> bool {
        let value: u64;
        #[allow(unsafe_code, reason = "reads PSTATE.DIT")]
        // SAFETY: an MRS of DIT, which `supported` confirmed exists; it reads
        // one system register into one general register.
        unsafe {
            core::arch::asm!("mrs {0}, s3_3_c4_c2_5", out(reg) value, options(nostack, preserves_flags));
        }
        value & DIT != 0
    }

    /// Without `nomem`, the write is also a compiler barrier: secret
    /// operations are not moved out from between the two writes.
    fn write(value: u64) {
        #[allow(unsafe_code, reason = "writes PSTATE.DIT")]
        // SAFETY: an MSR of DIT, which `supported` confirmed exists; it
        // changes only PSTATE.DIT, not the condition flags.
        unsafe {
            core::arch::asm!("msr s3_3_c4_c2_5, {0}", in(reg) value, options(nostack, preserves_flags));
        }
    }

    #[cfg(target_os = "macos")]
    const fn supported() -> bool {
        // Every Apple silicon core implements FEAT_DIT.
        true
    }

    /// `getauxval(AT_HWCAP) & HWCAP_DIT`, cached.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn supported() -> bool {
        use core::sync::atomic::{AtomicU8, Ordering};
        const AT_HWCAP: core::ffi::c_ulong = 16;
        const HWCAP_DIT: core::ffi::c_ulong = 1 << 24;
        const UNKNOWN: u8 = 0;
        const YES: u8 = 1;
        const NO: u8 = 2;
        static CACHE: AtomicU8 = AtomicU8::new(UNKNOWN);

        #[allow(unsafe_code, reason = "declares libc's getauxval")]
        unsafe extern "C" {
            /// Any argument is valid; unknown ones return 0.
            safe fn getauxval(kind: core::ffi::c_ulong) -> core::ffi::c_ulong;
        }

        let mut state = CACHE.load(Ordering::Relaxed);
        if state == UNKNOWN {
            state = if getauxval(AT_HWCAP) & HWCAP_DIT == 0 {
                NO
            } else {
                YES
            };
            CACHE.store(state, Ordering::Relaxed);
        }
        state == YES
    }
}

#[cfg(not(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "android", target_os = "macos"),
    not(miri)
)))]
mod imp {
    #[must_use]
    pub(crate) struct Guard;

    pub(crate) const fn enable() -> Guard {
        Guard
    }
}

pub(crate) use imp::enable;
