//! Runtime feature detection: CPUID on x86, `AT_HWCAP` on `AArch64` Linux
//! and Android.

/// One bit per Rust target feature `families!` names. A bit is set only when
/// the CPU and OS support the feature and everything rustc enables with it
/// (see `rustc --print cfg -C target-feature=+...`), so a tier's bits come
/// from its feature list alone.
#[allow(dead_code, reason = "only x86 tiers detect features")]
pub(super) mod bits {
    pub(in crate::platform::cpu) const AES: u32 = 1 << 0;
    pub(in crate::platform::cpu) const PCLMULQDQ: u32 = 1 << 1;
    pub(in crate::platform::cpu) const SSSE3: u32 = 1 << 2;
    pub(in crate::platform::cpu) const SSE41: u32 = 1 << 3;
    pub(in crate::platform::cpu) const AVX: u32 = 1 << 4;
    pub(in crate::platform::cpu) const AVX2: u32 = 1 << 5;
    pub(in crate::platform::cpu) const AVX512F: u32 = 1 << 6;
    pub(in crate::platform::cpu) const AVX512BW: u32 = 1 << 7;
    pub(in crate::platform::cpu) const VAES: u32 = 1 << 8;
    pub(in crate::platform::cpu) const VPCLMULQDQ: u32 = 1 << 9;
    pub(in crate::platform::cpu) const SHA: u32 = 1 << 10;
    pub(in crate::platform::cpu) const BMI1: u32 = 1 << 11;
    pub(in crate::platform::cpu) const BMI2: u32 = 1 << 12;
    pub(in crate::platform::cpu) const AVX512VL: u32 = 1 << 13;
    pub(in crate::platform::cpu) const GFNI: u32 = 1 << 14;
    pub(in crate::platform::cpu) const ADX: u32 = 1 << 15;
}

/// `AT_HWCAP` bits (Linux `arch/arm64/include/uapi/asm/hwcap.h`), grouped
/// as Rust's target features group them: `aes` is AES and PMULL, `sha2` is
/// SHA-1 and SHA-256, `sha3` is SHA-3 and SHA-512 (and implies `sha2`),
/// `sm4` is SM3 and SM4.
#[allow(dead_code, reason = "only AArch64 tiers detect these")]
pub(super) mod arm {
    const FP: u64 = 1 << 0;
    const ASIMD: u64 = 1 << 1;
    pub(in crate::platform::cpu) const NEON: u64 = FP | ASIMD;
    pub(in crate::platform::cpu) const AES: u64 = NEON | 1 << 3 | 1 << 4;
    pub(in crate::platform::cpu) const SHA2: u64 = NEON | 1 << 5 | 1 << 6;
    pub(in crate::platform::cpu) const SHA3: u64 = SHA2 | 1 << 17 | 1 << 21;
    pub(in crate::platform::cpu) const SM4: u64 = NEON | 1 << 18 | 1 << 19;
}

/// The detection bit of a target feature; any other feature fails to compile.
#[rustfmt::skip]
#[allow(unused_macros, unused_macro_rules, reason = "only runtime detection expands this, per architecture")]
macro_rules! feature_bit {
    (x86 "aes") => { $crate::platform::cpu::detect::bits::AES };
    (x86 "pclmulqdq") => { $crate::platform::cpu::detect::bits::PCLMULQDQ };
    (x86 "ssse3") => { $crate::platform::cpu::detect::bits::SSSE3 };
    (x86 "sse4.1") => { $crate::platform::cpu::detect::bits::SSE41 };
    (x86 "avx") => { $crate::platform::cpu::detect::bits::AVX };
    (x86 "avx2") => { $crate::platform::cpu::detect::bits::AVX2 };
    (x86 "avx512f") => { $crate::platform::cpu::detect::bits::AVX512F };
    (x86 "avx512bw") => { $crate::platform::cpu::detect::bits::AVX512BW };
    (x86 "avx512vl") => { $crate::platform::cpu::detect::bits::AVX512VL };
    (x86 "vaes") => { $crate::platform::cpu::detect::bits::VAES };
    (x86 "vpclmulqdq") => { $crate::platform::cpu::detect::bits::VPCLMULQDQ };
    (x86 "sha") => { $crate::platform::cpu::detect::bits::SHA };
    (x86 "bmi1") => { $crate::platform::cpu::detect::bits::BMI1 };
    (x86 "bmi2") => { $crate::platform::cpu::detect::bits::BMI2 };
    (x86 "gfni") => { $crate::platform::cpu::detect::bits::GFNI };
    (x86 "adx") => { $crate::platform::cpu::detect::bits::ADX };
    (arm "neon") => { $crate::platform::cpu::detect::arm::NEON };
    (arm "aes") => { $crate::platform::cpu::detect::arm::AES };
    (arm "sha2") => { $crate::platform::cpu::detect::arm::SHA2 };
    (arm "sha3") => { $crate::platform::cpu::detect::arm::SHA3 };
    (arm "sm4") => { $crate::platform::cpu::detect::arm::SM4 };
    (x64 $feature:tt) => { $crate::platform::cpu::detect::feature_bit!(x86 $feature) };
    (a64 $feature:tt) => { $crate::platform::cpu::detect::feature_bit!(arm $feature) };
}
#[allow(unused_imports, reason = "unused where detection is compiled out")]
pub(super) use feature_bit;

/// The kernel's `AT_HWCAP`, read once; also for DIT (`platform::dit`).
#[cfg(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "android")
))]
pub(crate) fn hwcap() -> u64 {
    use crate::platform::auxv;
    use core::sync::atomic::{AtomicU64, Ordering};
    // Marks "read"; masked off the kernel's value, so a future HWCAP bit 63
    // is only lost, never misread.
    const READ: u64 = 1 << 63;
    static CACHE: AtomicU64 = AtomicU64::new(0);

    let mut hwcap = CACHE.load(Ordering::Relaxed);
    if hwcap & READ == 0 {
        let reported = u64::try_from(auxv::get(auxv::HWCAP)).unwrap_or(0);
        hwcap = (reported & !READ) | READ;
        CACHE.store(hwcap, Ordering::Relaxed);
    }
    hwcap & !READ
}

/// Whether the kernel reports every feature in `bits`.
#[cfg(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "android"),
    not(glomar_static_dispatch),
))]
pub(super) fn detected(bits: u64) -> bool {
    hwcap() & bits == bits
}

/// Whether CPUID reports every feature in `bits`.
#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    not(glomar_static_dispatch),
))]
pub(super) fn detected(bits: u32) -> bool {
    runtime::detected(bits)
}

/// CPUID-based detection, cached after the first call.
#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    not(glomar_static_dispatch),
))]
mod runtime {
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

    /// Never inlined: CPUID stays in this module, where tools/asm-audit.py
    /// allows its XCHG.
    #[cold]
    #[inline(never)]
    fn detect() -> u32 {
        use crate::platform::simd::arch::__cpuid_count;

        let cpuid = |leaf, subleaf| {
            let r = __cpuid_count(leaf, subleaf);
            [r.eax, r.ebx, r.ecx, r.edx]
        };
        let xcr0 = || {
            #[allow(unsafe_code, reason = "calls the XSAVE-enabled XGETBV wrapper")]
            // SAFETY: `features` reads XCR0 only where CPUID reports XSAVE
            // and OSXSAVE, as XGETBV requires (proven in `super::verify`).
            unsafe {
                xgetbv0()
            }
        };
        super::features(cpuid, xcr0)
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

/// CPUID's registers, by their index in what [`features`] takes.
#[cfg(any(
    kani,
    all(
        any(target_arch = "x86", target_arch = "x86_64"),
        not(glomar_static_dispatch)
    )
))]
pub(super) mod reg {
    pub(in crate::platform::cpu) const EAX: usize = 0;
    pub(in crate::platform::cpu) const EBX: usize = 1;
    pub(in crate::platform::cpu) const ECX: usize = 2;
    pub(in crate::platform::cpu) const EDX: usize = 3;
}

/// The [`bits`] CPUID (`cpuid(leaf, subleaf)`, as `[EAX, EBX, ECX, EDX]`)
/// and XCR0 (`xcr0()`, called only where XGETBV may run) report, per the
/// Intel SDM (Vol. 2A, CPUID; Vol. 1, §13.3 and §15.2 on XCR0). The CPU's
/// at runtime; any values at all in `super::verify`, as a hypervisor or
/// emulator may report.
#[cfg(any(
    kani,
    all(
        any(target_arch = "x86", target_arch = "x86_64"),
        not(glomar_static_dispatch)
    )
))]
pub(super) fn features(cpuid: impl Fn(u32, u32) -> [u32; 4], xcr0: impl FnOnce() -> u64) -> u32 {
    use bits::{
        ADX, AES, AVX, AVX2, AVX512BW, AVX512F, AVX512VL, BMI1, BMI2, GFNI, PCLMULQDQ, SHA, SSE41,
        SSSE3, VAES, VPCLMULQDQ,
    };
    use reg::{EAX, EBX, ECX, EDX};

    let bit = |reg: u32, n: u32| (reg >> n) & 1 == 1;
    // A leaf above the highest returns the highest's data: read only those
    // that exist.
    let max = cpuid(0, 0)[EAX];
    let leaf = |n| if max >= n { cpuid(n, 0) } else { [0; 4] };
    let (leaf1, leaf7) = (leaf(1), leaf(7));

    // XGETBV raises #UD without XSAVE or OSXSAVE (CR4.OSXSAVE).
    let xcr0 = if bit(leaf1[ECX], 26) && bit(leaf1[ECX], 27) {
        xcr0()
    } else {
        0
    };
    // XMM and YMM state; then opmask, ZMM_Hi256 and Hi16_ZMM state.
    let os_avx = xcr0 & 0b110 == 0b110;
    let os_avx512 = os_avx && xcr0 & 0b1110_0000 == 0b1110_0000;

    // SSE2 is not baseline on 32-bit x86; every tier builds on it.
    let sse2 = bit(leaf1[EDX], 25) && bit(leaf1[EDX], 26);
    let ssse3 = sse2 && bit(leaf1[ECX], 0) && bit(leaf1[ECX], 9);
    let sse41 = ssse3 && bit(leaf1[ECX], 19);
    let avx = sse41 && bit(leaf1[ECX], 20) && os_avx && bit(leaf1[ECX], 28);
    let avx2 = avx && bit(leaf7[EBX], 5);
    let fma_f16c = bit(leaf1[ECX], 12) && bit(leaf1[ECX], 29);
    let avx512f = avx2 && fma_f16c && os_avx512 && bit(leaf7[EBX], 16);
    let aes = sse2 && bit(leaf1[ECX], 25);
    let pclmulqdq = sse2 && bit(leaf1[ECX], 1);

    let mut features = 0;
    for (on, feature) in [
        (aes, AES),
        (pclmulqdq, PCLMULQDQ),
        (ssse3, SSSE3),
        (sse41, SSE41),
        (avx, AVX),
        (avx2, AVX2),
        (avx512f, AVX512F),
        (avx512f && bit(leaf7[EBX], 30), AVX512BW),
        (avx512f && bit(leaf7[EBX], 31), AVX512VL),
        (avx2 && aes && bit(leaf7[ECX], 9), VAES),
        (avx && pclmulqdq && bit(leaf7[ECX], 10), VPCLMULQDQ),
        (sse2 && bit(leaf7[EBX], 29), SHA),
        (bit(leaf7[EBX], 3), BMI1),
        (bit(leaf7[EBX], 8), BMI2),
        (bit(leaf7[EBX], 19), ADX),
        (sse2 && bit(leaf7[ECX], 8), GFNI),
    ] {
        if on {
            features |= feature;
        }
    }
    features
}
