//! Choosing hardware or software implementations.
//!
//! Each implementation tier is a token type. A tier the build can never use
//! (because the target guarantees a better one, or runtime detection is off) is
//! an uninhabited enum, so every path through it is removed at compile time:
//!
//! - A feature the target enables (e.g. `-C target-cpu=native`) is used
//!   unconditionally; the tiers below it are not compiled in.
//! - Any other feature is detected once at runtime: with CPUID on x86, and
//!   on `AArch64` Linux and Android with the kernel's `AT_HWCAP`. Elsewhere
//!   (e.g. macOS, whose targets enable every feature used here) only target
//!   features count.
//! - `--cfg tachyon_static_dispatch` turns runtime detection off: only what
//!   the target enables is used, and the detection code is not compiled in.
//!
//! Miri cannot run CPUID or read the auxiliary vector, so under Miri only
//! target features count.
//!
//! A family lists its tiers best first, each with its architecture (`x86`
//! or `arm`), the target features that guarantee it and the feature bits
//! that detect it, then its software floor. [`family!`] derives the rest: a
//! tier is possible unless a better one is guaranteed, and the fallback is
//! the best guaranteed tier, else software.

/// Declares the tier tokens of one family and the family enum. A tier's
/// `static` predicate must imply its features on the current architecture.
macro_rules! family {
    (
        $(#[$doc:meta])* $family:ident [$($detects:ident),+] {
            $($(#[$tdoc:meta])* $tier:ident: $arch:ident static($($static:tt)*), detect($bits:expr);)+
            _ => $soft:ident;
        }
    ) => {
        family!(@tiers [] $({ $(#[$tdoc])* $tier $arch ($($static)*) ($bits) })+);

        /// The portable implementation.
        #[cfg(not(any($(all($($static)*)),+)))]
        #[derive(Clone, Copy)]
        pub(crate) struct $soft(());

        /// The portable implementation.
        #[cfg(any($(all($($static)*)),+))]
        #[derive(Clone, Copy)]
        pub(crate) enum $soft {}

        impl $soft {
            #[cfg(not(any($(all($($static)*)),+)))]
            pub(crate) const fn get() -> Option<Self> {
                Some(Self(()))
            }

            #[cfg(any($(all($($static)*)),+))]
            pub(crate) const fn get() -> Option<Self> {
                None
            }
        }

        $(#[$doc])*
        #[derive(Clone, Copy)]
        pub(crate) enum $family {
            $($tier($tier),)+
            $soft($soft),
        }

        family!(@get $family [$($detects),+] {
            $(
                if let Some(token) = $tier::get() {
                    return Self::$tier(token);
                }
            )+
            if let Some(token) = $soft::get() {
                return Self::$soft(token);
            }
            Self::FLOOR
        });

        family!(@floor $family [] $({ $tier ($($static)*) })+ ; $soft);
    };

    // `get` runs detection where one of the family's architectures does.
    (@get $family:ident [x86] { $($body:tt)* }) => {
        family!(@get $family (all(any(target_arch = "x86", target_arch = "x86_64"), not(tachyon_static_dispatch), not(miri))) { $($body)* });
    };
    (@get $family:ident [x86, arm] { $($body:tt)* }) => {
        family!(@get $family (any(all(any(target_arch = "x86", target_arch = "x86_64"), not(tachyon_static_dispatch), not(miri)), all(target_arch = "aarch64", any(target_os = "linux", target_os = "android"), not(tachyon_static_dispatch), not(miri)))) { $($body)* });
    };
    (@get $family:ident ($($rt:tt)*) { $($body:tt)* }) => {
        impl $family {
            /// The best tier available.
            #[cfg($($rt)*)]
            pub(crate) fn get() -> Self {
                $($body)*
            }

            /// The best tier available, known at compile time.
            #[cfg(not($($rt)*))]
            pub(crate) const fn get() -> Self {
                $($body)*
            }
        }
    };

    (@tiers [$($better:tt)*]) => {};
    // Each architecture's runtime detection, when it is compiled in.
    (@tiers [$($better:tt)*] { $(#[$doc:meta])* $tier:ident x86 ($($static:tt)*) ($bits:expr) } $($rest:tt)*) => {
        family!(@tier [$($better)*] (all(any(target_arch = "x86", target_arch = "x86_64"), not(tachyon_static_dispatch), not(miri))) { $(#[$doc])* $tier ($($static)*) ($bits) } $($rest)*);
    };
    (@tiers [$($better:tt)*] { $(#[$doc:meta])* $tier:ident arm ($($static:tt)*) ($bits:expr) } $($rest:tt)*) => {
        family!(@tier [$($better)*] (all(target_arch = "aarch64", any(target_os = "linux", target_os = "android"), not(tachyon_static_dispatch), not(miri))) { $(#[$doc])* $tier ($($static)*) ($bits) } $($rest)*);
    };
    (@tier [$($better:tt)*] ($($rt:tt)*) { $(#[$doc:meta])* $tier:ident ($($static:tt)*) ($bits:expr) } $($rest:tt)*) => {
        $(#[$doc])*
        #[cfg(all(not(any($($better)*)), any(all($($static)*), $($rt)*)))]
        #[derive(Clone, Copy)]
        pub(crate) struct $tier(());

        $(#[$doc])*
        #[cfg(not(all(not(any($($better)*)), any(all($($static)*), $($rt)*))))]
        #[derive(Clone, Copy)]
        pub(crate) enum $tier {}

        impl $tier {
            #[cfg(all(not(any($($better)*)), $($rt)*))]
            pub(crate) fn get() -> Option<Self> {
                (cfg!(all($($static)*)) || detected($bits)).then_some(Self(()))
            }

            #[cfg(all(not(any($($better)*)), all($($static)*), not($($rt)*)))]
            pub(crate) const fn get() -> Option<Self> {
                Some(Self(()))
            }

            #[cfg(not(all(not(any($($better)*)), any(all($($static)*), $($rt)*))))]
            pub(crate) const fn get() -> Option<Self> {
                None
            }
        }

        family!(@tiers [$($better)* all($($static)*),] $($rest)*);
    };

    (@floor $family:ident [$($better:tt)*] ; $soft:ident) => {
        impl $family {
            #[cfg(not(any($($better)*)))]
            const FLOOR: Self = Self::$soft($soft(()));
        }
    };
    (@floor $family:ident [$($better:tt)*] { $tier:ident ($($static:tt)*) } $($rest:tt)*) => {
        impl $family {
            #[cfg(all(not(any($($better)*)), $($static)*))]
            const FLOOR: Self = Self::$tier($tier(()));
        }
        family!(@floor $family [$($better)* all($($static)*),] $($rest)*);
    };
}

family!(
    /// AES.
    AesTier [x86, arm] {
        /// VAES on 512-bit registers.
        Vaes512: x86 static(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "aes", target_feature = "ssse3", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "vaes"),
            detect(bits::AES | bits::AVX512 | bits::VAES);
        /// VAES on 256-bit registers.
        Vaes256: x86 static(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "aes", target_feature = "ssse3", target_feature = "avx2", target_feature = "vaes"),
            detect(bits::AES | bits::AVX2 | bits::VAES);
        /// AES-NI with AVX's three-operand encoding: no register copies
        /// for the destructive SSE forms.
        AesNiAvx: x86 static(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "aes", target_feature = "ssse3", target_feature = "avx"),
            detect(bits::AES | bits::AVX);
        /// AES-NI, one 128-bit block per instruction, with SSSE3 (which every
        /// AES-NI CPU has) for byte shuffles.
        AesNi: x86 static(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "aes", target_feature = "ssse3"),
            detect(bits::AES);
        /// The Armv8 Cryptographic Extension: AESE, AESD, AESMC, AESIMC.
        ArmAes: arm static(target_arch = "aarch64", target_feature = "aes"),
            detect(arm::AES);
        // Bitsliced AES.
        _ => SoftAes;
    }
);

family!(
    /// GHASH and POLYVAL's carry-less multiplication.
    ClmulTier [x86, arm] {
        /// VPCLMULQDQ on 512-bit registers.
        Vpclmul512: x86 static(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "pclmulqdq", target_feature = "ssse3", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "vpclmulqdq"),
            detect(bits::CLMUL | bits::AVX512 | bits::VPCLMUL);
        /// VPCLMULQDQ on 256-bit registers.
        Vpclmul256: x86 static(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "pclmulqdq", target_feature = "ssse3", target_feature = "avx2", target_feature = "vpclmulqdq"),
            detect(bits::CLMUL | bits::AVX2 | bits::VPCLMUL);
        /// PCLMULQDQ on 128-bit registers.
        Clmul: x86 static(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "pclmulqdq", target_feature = "ssse3"),
            detect(bits::CLMUL);
        /// PMULL and PMULL2 (64 x 64-bit carry-less products).
        Pmull: arm static(target_arch = "aarch64", target_feature = "aes"),
            detect(arm::AES);
        // Carry-less multiplication with integer multiplies.
        _ => SoftClmul;
    }
);

family!(
    /// SHA-1.
    Sha1Tier [x86, arm] {
        /// SHA-NI (SHA1RNDS4, SHA1NEXTE, SHA1MSG1, SHA1MSG2).
        Sha1Ni: x86 static(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "sha", target_feature = "sse4.1"),
            detect(bits::SHA);
        /// SHA1C, SHA1P, SHA1M, SHA1H, SHA1SU0, SHA1SU1.
        ArmSha1: arm static(target_arch = "aarch64", target_feature = "sha2"),
            detect(arm::SHA2);
        // Portable compression.
        _ => SoftSha1;
    }
);

family!(
    /// SHA-224 and SHA-256.
    Sha256Tier [x86, arm] {
        /// SHA-NI (SHA256RNDS2, SHA256MSG1, SHA256MSG2).
        ShaNi: x86 static(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "sha", target_feature = "sse4.1"),
            detect(bits::SHA);
        /// The message schedule of two blocks in AVX2 registers, the rounds
        /// with BMI2's RORX and BMI1's ANDN.
        Sha256Avx2: x86 static(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"),
            detect(bits::AVX2 | bits::BMI1 | bits::BMI2);
        /// SHA256H, SHA256H2, SHA256SU0, SHA256SU1.
        ArmSha256: arm static(target_arch = "aarch64", target_feature = "sha2"),
            detect(arm::SHA2);
        // Portable compression.
        _ => SoftSha256;
    }
);

family!(
    /// SHA-384, SHA-512 and SHA-512/t.
    Sha512Tier [x86, arm] {
        /// The SHA512 extension (VSHA512RNDS2, VSHA512MSG1, VSHA512MSG2).
        Sha512Ni: x86 static(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "sha512", target_feature = "avx2"),
            detect(bits::SHA512 | bits::AVX2);
        /// As `Sha256Avx2`.
        Sha512Avx2: x86 static(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"),
            detect(bits::AVX2 | bits::BMI1 | bits::BMI2);
        /// `FEAT_SHA512`: SHA512H, SHA512H2, SHA512SU0, SHA512SU1.
        ArmSha512: arm static(target_arch = "aarch64", target_feature = "sha3"),
            detect(arm::SHA3);
        // Portable compression.
        _ => SoftSha512;
    }
);

family!(
    /// One Keccak-f[1600] permutation.
    KeccakScalarTier [x86] {
        /// ANDN for χ's `!a & b`.
        KeccakBmi1: x86 static(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "bmi1"),
            detect(bits::BMI1);
        _ => SoftKeccakScalar;
    }
);

family!(
    /// Several Keccak-f[1600] permutations at once.
    KeccakTier [x86, arm] {
        /// Eight states in 512-bit registers.
        KeccakAvx512: x86 static(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "avx512f"),
            detect(bits::AVX512);
        /// Four states in 256-bit registers.
        KeccakAvx2: x86 static(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "avx2"),
            detect(bits::AVX2);
        /// Two states in 128-bit registers, with `FEAT_SHA3`'s EOR3, RAX1,
        /// XAR and BCAX.
        KeccakSha3: arm static(target_arch = "aarch64", target_feature = "sha3"),
            detect(arm::SHA3);
        // One state at a time.
        _ => SoftKeccak;
    }
);

family!(
    /// ML-KEM's polynomial arithmetic, a row of sixteen 16-bit coefficients
    /// a register.
    MlKemTier [x86] {
        /// A row per 256-bit register.
        MlKemAvx2: x86 static(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "avx2"),
            detect(bits::AVX2);
        // Portable rows, which LLVM vectorises.
        _ => SoftMlKem;
    }
);

family!(
    /// `ChaCha20` keystream, several blocks at once, a block per 32-bit lane.
    ChaChaTier [x86, arm] {
        /// Sixteen blocks in 512-bit registers.
        ChaChaAvx512: x86 static(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "avx512f"),
            detect(bits::AVX512);
        /// Eight blocks in 256-bit registers.
        ChaChaAvx2: x86 static(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "avx2"),
            detect(bits::AVX2);
        /// Four blocks in 128-bit registers, with PSHUFB for the byte rotations.
        ChaChaSsse3: x86 static(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "ssse3"),
            detect(bits::SSSE3);
        /// Four blocks in 128-bit Advanced SIMD registers.
        ChaChaNeon: arm static(target_arch = "aarch64", target_feature = "neon"),
            detect(arm::NEON);
        // One block at a time.
        _ => SoftChaCha;
    }
);

/// BMI2 and ADX (MULX, ADCX, ADOX), which s2n-bignum's x86-64 code uses
/// unless it takes the `_alt` form.
#[cfg(all(
    target_arch = "x86_64",
    any(target_os = "linux", target_os = "android"),
    not(miri)
))]
#[derive(Clone, Copy)]
pub(crate) struct Adx(());

#[cfg(all(
    target_arch = "x86_64",
    any(target_os = "linux", target_os = "android"),
    not(miri)
))]
impl Adx {
    #[cfg(not(tachyon_static_dispatch))]
    pub(crate) fn get() -> Option<Self> {
        (cfg!(all(target_feature = "bmi2", target_feature = "adx")) || detected(bits::ADX))
            .then_some(Self(()))
    }

    #[cfg(tachyon_static_dispatch)]
    pub(crate) const fn get() -> Option<Self> {
        if cfg!(all(target_feature = "bmi2", target_feature = "adx")) {
            Some(Self(()))
        } else {
            None
        }
    }
}

/// Feature bits; each needs every CPU flag and OS-enabled register state
/// that the code behind it relies on.
#[allow(dead_code, reason = "only x86 tiers detect features")]
mod bits {
    pub(super) const AES: u32 = 1 << 0; // AES-NI, SSSE3
    pub(super) const CLMUL: u32 = 1 << 1; // PCLMULQDQ, SSSE3
    pub(super) const AVX2: u32 = 1 << 2; // AVX, AVX2, YMM state
    pub(super) const VAES: u32 = 1 << 3;
    pub(super) const VPCLMUL: u32 = 1 << 4; // VPCLMULQDQ
    pub(super) const AVX512: u32 = 1 << 5; // AVX-512 F and BW, AVX2, ZMM and opmask state
    pub(super) const SHA: u32 = 1 << 6; // SHA-NI, SSE4.1, SSSE3
    pub(super) const SHA512: u32 = 1 << 7;
    pub(super) const ADX: u32 = 1 << 8; // BMI2, ADX
    pub(super) const BMI1: u32 = 1 << 9;
    pub(super) const SSSE3: u32 = 1 << 10; // SSSE3, SSE2
    pub(super) const AVX: u32 = 1 << 11; // AVX, YMM state
    pub(super) const BMI2: u32 = 1 << 12;
}

/// `AT_HWCAP` bits (Linux `arch/arm64/include/uapi/asm/hwcap.h`), grouped
/// as Rust's target features group them: `aes` is AES and PMULL, `sha2` is
/// SHA-1 and SHA-256, `sha3` is SHA-3 and SHA-512 (and implies `sha2`).
#[allow(dead_code, reason = "only AArch64 tiers detect these")]
mod arm {
    const FP: u64 = 1 << 0;
    const ASIMD: u64 = 1 << 1;
    pub(super) const NEON: u64 = FP | ASIMD;
    pub(super) const AES: u64 = NEON | 1 << 3 | 1 << 4;
    pub(super) const SHA2: u64 = NEON | 1 << 5 | 1 << 6;
    pub(super) const SHA3: u64 = SHA2 | 1 << 17 | 1 << 21;
}

/// Whether the kernel reports every feature in `bits`; `AT_HWCAP` is read
/// once.
#[cfg(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "android"),
    not(tachyon_static_dispatch),
    not(miri)
))]
fn detected(bits: u64) -> bool {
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
    hwcap & bits == bits
}

/// Whether CPUID reports every feature in `bits`.
#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    not(tachyon_static_dispatch),
    not(miri)
))]
fn detected(bits: u32) -> bool {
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
        ADX, AES, AVX, AVX2, AVX512, BMI1, BMI2, CLMUL, SHA, SHA512, SSSE3, VAES, VPCLMUL,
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
            (bit(leaf7.ebx, 8) && bit(leaf7.ebx, 19), ADX),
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
