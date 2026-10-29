//! Runtime feature detection: CPUID on x86, `AT_HWCAP` on `AArch64` Linux
//! and Android.

/// Feature bits; each needs every CPU flag and OS-enabled register state
/// that the code behind it relies on.
#[allow(dead_code, reason = "only x86 tiers detect features")]
pub(super) mod bits {
    pub(in crate::platform::cpu) const AES: u32 = 1 << 0; // AES-NI, SSSE3
    pub(in crate::platform::cpu) const CLMUL: u32 = 1 << 1; // PCLMULQDQ, SSSE3
    pub(in crate::platform::cpu) const AVX2: u32 = 1 << 2; // AVX, AVX2, YMM state
    pub(in crate::platform::cpu) const VAES: u32 = 1 << 3;
    pub(in crate::platform::cpu) const VPCLMUL: u32 = 1 << 4; // VPCLMULQDQ
    pub(in crate::platform::cpu) const AVX512: u32 = 1 << 5; // AVX-512 F and BW, AVX2, ZMM and opmask state
    pub(in crate::platform::cpu) const SHA: u32 = 1 << 6; // SHA-NI, SSE4.1, SSSE3
    pub(in crate::platform::cpu) const SHA512: u32 = 1 << 7;
    pub(in crate::platform::cpu) const BMI1: u32 = 1 << 8;
    pub(in crate::platform::cpu) const SSSE3: u32 = 1 << 9; // SSSE3, SSE2
    pub(in crate::platform::cpu) const AVX: u32 = 1 << 10; // AVX, YMM state
    pub(in crate::platform::cpu) const BMI2: u32 = 1 << 11;
}

/// `AT_HWCAP` bits (Linux `arch/arm64/include/uapi/asm/hwcap.h`), grouped
/// as Rust's target features group them: `aes` is AES and PMULL, `sha2` is
/// SHA-1 and SHA-256, `sha3` is SHA-3 and SHA-512 (and implies `sha2`).
#[allow(dead_code, reason = "only AArch64 tiers detect these")]
pub(super) mod arm {
    const FP: u64 = 1 << 0;
    const ASIMD: u64 = 1 << 1;
    pub(in crate::platform::cpu) const NEON: u64 = FP | ASIMD;
    pub(in crate::platform::cpu) const AES: u64 = NEON | 1 << 3 | 1 << 4;
    pub(in crate::platform::cpu) const SHA2: u64 = NEON | 1 << 5 | 1 << 6;
    pub(in crate::platform::cpu) const SHA3: u64 = SHA2 | 1 << 17 | 1 << 21;
}

/// The kernel's `AT_HWCAP`, read once; also for DIT (`platform::dit`).
#[cfg(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "android"),
    not(miri)
))]
pub(crate) fn hwcap() -> u64 {
    use core::sync::atomic::{AtomicU64, Ordering};
    const AT_HWCAP: core::ffi::c_ulong = 16;
    // Marks "read"; masked off the kernel's value, so a future HWCAP bit 63
    // is only lost, never misread.
    const READ: u64 = 1 << 63;
    static CACHE: AtomicU64 = AtomicU64::new(0);

    #[allow(unsafe_code, reason = "declares libc's getauxval")]
    unsafe extern "C" {
        /// Any argument is valid; unknown ones return 0.
        safe fn getauxval(kind: core::ffi::c_ulong) -> core::ffi::c_ulong;
    }

    let mut hwcap = CACHE.load(Ordering::Relaxed);
    if hwcap & READ == 0 {
        hwcap = (getauxval(AT_HWCAP) & !READ) | READ;
        CACHE.store(hwcap, Ordering::Relaxed);
    }
    hwcap & !READ
}

/// Whether the kernel reports every feature in `bits`.
#[cfg(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "android"),
    not(tachyon_static_dispatch),
    not(miri)
))]
pub(super) fn detected(bits: u64) -> bool {
    hwcap() & bits == bits
}

/// Whether CPUID reports every feature in `bits`.
#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    not(tachyon_static_dispatch),
    not(miri)
))]
pub(super) fn detected(bits: u32) -> bool {
    runtime::detected(bits)
}

/// CPUID-based detection, cached after the first call.
#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    not(tachyon_static_dispatch),
    not(miri)
))]
mod runtime {
    use super::bits::{
        AES, AVX, AVX2, AVX512, BMI1, BMI2, CLMUL, SHA, SHA512, SSSE3, VAES, VPCLMUL,
    };

    const DETECTED: u32 = 1 << 31;

    pub(super) fn detected(bits: u32) -> bool {
        use core::sync::atomic::{AtomicU32, Ordering};
        static CACHE: AtomicU32 = AtomicU32::new(0);

        let mut features = CACHE.load(Ordering::Relaxed);
        if features & DETECTED == 0 {
            features = detect() | DETECTED;
            CACHE.store(features, Ordering::Relaxed);
        }
        features & bits == bits
    }

    /// CPU flags and OS register state, per the Intel SDM (Vol. 2A, CPUID;
    /// Vol. 1, §13.3 and §15.2 on XCR0). Never inlined: CPUID stays in this
    /// module, where tools/asm-audit.py allows its XCHG.
    #[cold]
    #[inline(never)]
    fn detect() -> u32 {
        use crate::platform::simd::arch::{__cpuid, __cpuid_count, CpuidResult};

        let bit = |reg: u32, n: u32| (reg >> n) & 1 == 1;
        let none = CpuidResult {
            eax: 0,
            ebx: 0,
            ecx: 0,
            edx: 0,
        };
        let leaf1 = __cpuid(1);
        let leaf7 = if __cpuid(0).eax >= 7 {
            __cpuid_count(7, 0)
        } else {
            none
        };
        // Leaf 7's EAX is its highest subleaf.
        let leaf7_1 = if leaf7.eax >= 1 {
            __cpuid_count(7, 1)
        } else {
            none
        };

        #[allow(unsafe_code, reason = "calls the XSAVE-enabled XGETBV wrapper")]
        let xcr0 = if bit(leaf1.ecx, 27) {
            // SAFETY: CPUID.1:ECX.OSXSAVE[27] says the OS enabled XSAVE/XGETBV.
            unsafe { xgetbv0() }
        } else {
            0
        };
        // XMM and YMM state; then opmask, ZMM_Hi256 and Hi16_ZMM state.
        let os_avx = xcr0 & 0b110 == 0b110;
        let os_avx512 = os_avx && xcr0 & 0b1110_0000 == 0b1110_0000;

        // SSE2 is not baseline on 32-bit x86; every tier builds on it.
        let sse2 = bit(leaf1.edx, 26);
        let ssse3 = sse2 && bit(leaf1.ecx, 9);
        let sse41 = bit(leaf1.ecx, 19);
        let avx = os_avx && bit(leaf1.ecx, 28);
        let avx2 = avx && bit(leaf7.ebx, 5);
        // The 512-bit tiers fall back to their AVX2 code for short tails.
        let avx512 = avx2 && os_avx512 && bit(leaf7.ebx, 16) && bit(leaf7.ebx, 30);

        let mut features = 0;
        for (on, feature) in [
            (ssse3 && bit(leaf1.ecx, 25), AES),
            (bit(leaf1.ecx, 1) && ssse3, CLMUL),
            (avx, AVX),
            (avx2, AVX2),
            (bit(leaf7.ecx, 9), VAES),
            (bit(leaf7.ecx, 10), VPCLMUL),
            (avx512, AVX512),
            (bit(leaf7.ebx, 29) && ssse3 && sse41, SHA),
            (bit(leaf7_1.eax, 0), SHA512),
            (bit(leaf7.ebx, 3), BMI1),
            (bit(leaf7.ebx, 8), BMI2),
            (ssse3, SSSE3),
        ] {
            if on {
                features |= feature;
            }
        }
        features
    }

    #[target_feature(enable = "xsave")]
    fn xgetbv0() -> u64 {
        #[allow(unsafe_code, reason = "_xgetbv is an unsafe intrinsic")]
        // SAFETY: XCR0 exists whenever XSAVE is enabled, which the caller checked.
        unsafe {
            crate::platform::simd::arch::_xgetbv(0)
        }
    }
}
