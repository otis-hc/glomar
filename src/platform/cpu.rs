//! Choosing hardware or software implementations.
//!
//! Each implementation tier is a token type. A tier the build can never use
//! (because the target guarantees a better one, or runtime detection is off) is
//! an uninhabited enum, so every path through it is removed at compile time:
//!
//! - A feature the target enables (e.g. `-C target-cpu=native`) is used
//!   unconditionally; the tiers below it are not compiled in.
//! - Any other feature is detected once at runtime with CPUID.
//! - `--cfg tachyon_static_dispatch` turns runtime detection off: only what
//!   the target enables is used, and the detection code is not compiled in.
//!
//! Miri cannot run CPUID, so under Miri only target features count.
//!
//! A family lists its tiers best first, each with the target features that
//! guarantee it and the CPUID bits that detect it, then its software floor.
//! [`family!`] derives the rest: a tier is possible unless a better one is
//! guaranteed, and the fallback is the best guaranteed tier, else software.

/// Declares the tier tokens of one family and the family enum. A tier's
/// `static` predicate must imply its features on the current architecture.
macro_rules! family {
    (
        $(#[$doc:meta])* $family:ident {
            $($(#[$tdoc:meta])* $tier:ident: static($($static:tt)*), detect($bits:expr);)+
            _ => $soft:ident;
        }
    ) => {
        family!(@tiers [] $({ $(#[$tdoc])* $tier ($($static)*) ($bits) })+);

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

        impl $family {
            /// The best tier available.
            #[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), not(tachyon_static_dispatch), not(miri)))]
            pub(crate) fn get() -> Self {
                $(
                    if let Some(token) = $tier::get() {
                        return Self::$tier(token);
                    }
                )+
                if let Some(token) = $soft::get() {
                    return Self::$soft(token);
                }
                Self::FLOOR
            }

            /// The best tier available, known at compile time.
            #[cfg(not(all(any(target_arch = "x86", target_arch = "x86_64"), not(tachyon_static_dispatch), not(miri))))]
            pub(crate) const fn get() -> Self {
                $(
                    if let Some(token) = $tier::get() {
                        return Self::$tier(token);
                    }
                )+
                if let Some(token) = $soft::get() {
                    return Self::$soft(token);
                }
                Self::FLOOR
            }
        }

        family!(@floor $family [] $({ $tier ($($static)*) })+ ; $soft);
    };

    (@tiers [$($better:tt)*]) => {};
    (@tiers [$($better:tt)*] { $(#[$doc:meta])* $tier:ident ($($static:tt)*) ($bits:expr) } $($rest:tt)*) => {
        $(#[$doc])*
        #[cfg(all(not(any($($better)*)), any(all($($static)*), all(any(target_arch = "x86", target_arch = "x86_64"), not(tachyon_static_dispatch), not(miri)))))]
        #[derive(Clone, Copy)]
        pub(crate) struct $tier(());

        $(#[$doc])*
        #[cfg(not(all(not(any($($better)*)), any(all($($static)*), all(any(target_arch = "x86", target_arch = "x86_64"), not(tachyon_static_dispatch), not(miri))))))]
        #[derive(Clone, Copy)]
        pub(crate) enum $tier {}

        impl $tier {
            #[cfg(all(not(any($($better)*)), any(all($($static)*), all(any(target_arch = "x86", target_arch = "x86_64"), not(tachyon_static_dispatch), not(miri))), all(any(target_arch = "x86", target_arch = "x86_64"), not(tachyon_static_dispatch), not(miri))))]
            pub(crate) fn get() -> Option<Self> {
                (cfg!(all($($static)*)) || detected($bits)).then_some(Self(()))
            }

            #[cfg(all(not(any($($better)*)), all($($static)*), not(all(any(target_arch = "x86", target_arch = "x86_64"), not(tachyon_static_dispatch), not(miri)))))]
            pub(crate) const fn get() -> Option<Self> {
                Some(Self(()))
            }

            #[cfg(not(all(not(any($($better)*)), any(all($($static)*), all(any(target_arch = "x86", target_arch = "x86_64"), not(tachyon_static_dispatch), not(miri))))))]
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
    AesTier {
        /// VAES on 512-bit registers.
        Vaes512: static(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "aes", target_feature = "ssse3", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "vaes"),
            detect(bits::AES | bits::AVX512 | bits::VAES);
        /// VAES on 256-bit registers.
        Vaes256: static(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "aes", target_feature = "ssse3", target_feature = "avx2", target_feature = "vaes"),
            detect(bits::AES | bits::AVX2 | bits::VAES);
        /// AES-NI, one 128-bit block per instruction, with SSSE3 (which every
        /// AES-NI CPU has) for byte shuffles.
        AesNi: static(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "aes", target_feature = "ssse3"),
            detect(bits::AES);
        // Bitsliced AES.
        _ => SoftAes;
    }
);

family!(
    /// GHASH and POLYVAL's carry-less multiplication.
    ClmulTier {
        /// VPCLMULQDQ on 512-bit registers.
        Vpclmul512: static(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "pclmulqdq", target_feature = "ssse3", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "vpclmulqdq"),
            detect(bits::CLMUL | bits::AVX512 | bits::VPCLMUL);
        /// VPCLMULQDQ on 256-bit registers.
        Vpclmul256: static(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "pclmulqdq", target_feature = "ssse3", target_feature = "avx2", target_feature = "vpclmulqdq"),
            detect(bits::CLMUL | bits::AVX2 | bits::VPCLMUL);
        /// PCLMULQDQ on 128-bit registers.
        Clmul: static(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "pclmulqdq", target_feature = "ssse3"),
            detect(bits::CLMUL);
        // Carry-less multiplication with integer multiplies.
        _ => SoftClmul;
    }
);

family!(
    /// SHA-1.
    Sha1Tier {
        /// SHA-NI (SHA1RNDS4, SHA1NEXTE, SHA1MSG1, SHA1MSG2).
        Sha1Ni: static(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "sha", target_feature = "sse4.1"),
            detect(bits::SHA);
        // Portable compression.
        _ => SoftSha1;
    }
);

family!(
    /// SHA-224 and SHA-256.
    Sha256Tier {
        /// SHA-NI (SHA256RNDS2, SHA256MSG1, SHA256MSG2).
        ShaNi: static(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "sha", target_feature = "sse4.1"),
            detect(bits::SHA);
        // Portable compression.
        _ => SoftSha256;
    }
);

family!(
    /// SHA-384, SHA-512 and SHA-512/t.
    Sha512Tier {
        /// The SHA512 extension (VSHA512RNDS2, VSHA512MSG1, VSHA512MSG2).
        Sha512Ni: static(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "sha512", target_feature = "avx2"),
            detect(bits::SHA512 | bits::AVX2);
        // Portable compression.
        _ => SoftSha512;
    }
);

family!(
    /// One Keccak-f[1600] permutation.
    KeccakScalarTier {
        /// ANDN for χ's `!a & b`.
        KeccakBmi1: static(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "bmi1"),
            detect(bits::BMI1);
        _ => SoftKeccakScalar;
    }
);

family!(
    /// Several Keccak-f[1600] permutations at once.
    KeccakTier {
        /// Eight states in 512-bit registers.
        KeccakAvx512: static(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "avx512f"),
            detect(bits::AVX512);
        /// Four states in 256-bit registers.
        KeccakAvx2: static(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "avx2"),
            detect(bits::AVX2);
        // One state at a time.
        _ => SoftKeccak;
    }
);

family!(
    /// `ChaCha20` keystream, several blocks at once, a block per 32-bit lane.
    ChaChaTier {
        /// Sixteen blocks in 512-bit registers.
        ChaChaAvx512: static(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "avx512f"),
            detect(bits::AVX512);
        /// Eight blocks in 256-bit registers.
        ChaChaAvx2: static(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "avx2"),
            detect(bits::AVX2);
        /// Four blocks in 128-bit registers, with PSHUFB for the byte rotations.
        ChaChaSsse3: static(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "ssse3"),
            detect(bits::SSSE3);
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
    pub(super) const AVX512: u32 = 1 << 5; // AVX-512 F and BW, ZMM and opmask state
    pub(super) const SHA: u32 = 1 << 6; // SHA-NI, SSE4.1, SSSE3
    pub(super) const SHA512: u32 = 1 << 7;
    pub(super) const ADX: u32 = 1 << 8; // BMI2, ADX
    pub(super) const BMI1: u32 = 1 << 9;
    pub(super) const SSSE3: u32 = 1 << 10; // SSSE3, SSE2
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
    use super::bits::{ADX, AES, AVX2, AVX512, BMI1, CLMUL, SHA, SHA512, SSSE3, VAES, VPCLMUL};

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
    /// Vol. 1, §13.3 and §15.2 on XCR0).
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
        let (leaf7, leaf7_1) = if __cpuid(0).eax >= 7 {
            (__cpuid_count(7, 0), __cpuid_count(7, 1))
        } else {
            (none, none)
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
        let avx2 = os_avx && bit(leaf1.ecx, 28) && bit(leaf7.ebx, 5);
        let avx512 = os_avx512 && bit(leaf7.ebx, 16) && bit(leaf7.ebx, 30);

        let mut features = 0;
        for (on, feature) in [
            (ssse3 && bit(leaf1.ecx, 25), AES),
            (bit(leaf1.ecx, 1) && ssse3, CLMUL),
            (avx2, AVX2),
            (bit(leaf7.ecx, 9), VAES),
            (bit(leaf7.ecx, 10), VPCLMUL),
            (avx512, AVX512),
            (bit(leaf7.ebx, 29) && ssse3 && sse41, SHA),
            (bit(leaf7_1.eax, 0), SHA512),
            (bit(leaf7.ebx, 8) && bit(leaf7.ebx, 19), ADX),
            (bit(leaf7.ebx, 3), BMI1),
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
