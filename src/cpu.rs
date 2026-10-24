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

/// Declares a tier token: a unit struct if `possible`, else uninhabited.
/// `get` returns it when the target enables `static` or CPUID reports every
/// feature in `detect`.
macro_rules! tier {
    ($(#[$doc:meta])* $name:ident, possible: ($($possible:tt)*), static: ($($static:tt)*), detect: $bits:expr) => {
        $(#[$doc])*
        #[cfg($($possible)*)]
        #[derive(Clone, Copy)]
        pub(crate) struct $name(());

        $(#[$doc])*
        #[cfg(not($($possible)*))]
        #[derive(Clone, Copy)]
        pub(crate) enum $name {}

        impl $name {
            #[cfg($($possible)*)]
            pub(crate) fn get() -> Option<Self> {
                #[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), not(tachyon_static_dispatch), not(miri)))]
                let available = cfg!($($static)*) || runtime::detected($bits);
                #[cfg(not(all(any(target_arch = "x86", target_arch = "x86_64"), not(tachyon_static_dispatch), not(miri))))]
                let available = cfg!($($static)*);
                available.then_some(Self(()))
            }

            #[cfg(not($($possible)*))]
            pub(crate) const fn get() -> Option<Self> {
                None
            }
        }
    };
}

// Runtime detection is allowed: `all(any(target_arch = "x86", target_arch = "x86_64"),
// not(tachyon_static_dispatch), not(miri))`. Target-enabled tiers below spell
// out their features, matching what the corresponding code enables.

tier!(
    /// Bitsliced AES.
    SoftAes,
    possible: (not(all(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "aes"))),
    static: (all()),
    detect: 0
);
tier!(
    /// AES-NI, one 128-bit block per instruction.
    AesNi,
    possible: (all(
        any(target_arch = "x86", target_arch = "x86_64"),
        not(all(target_feature = "aes", target_feature = "avx2", target_feature = "vaes")),
        not(all(target_feature = "aes", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "vaes")),
        any(target_feature = "aes", all(not(tachyon_static_dispatch), not(miri))),
    )),
    static: (target_feature = "aes"),
    detect: runtime::AES
);
tier!(
    /// VAES on 256-bit registers.
    Vaes256,
    possible: (all(
        any(target_arch = "x86", target_arch = "x86_64"),
        not(all(target_feature = "aes", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "vaes")),
        any(
            all(target_feature = "aes", target_feature = "avx2", target_feature = "vaes"),
            all(not(tachyon_static_dispatch), not(miri)),
        ),
    )),
    static: (all(target_feature = "aes", target_feature = "avx2", target_feature = "vaes")),
    detect: runtime::AES | runtime::AVX2 | runtime::VAES
);
tier!(
    /// VAES on 512-bit registers.
    Vaes512,
    possible: (all(
        any(target_arch = "x86", target_arch = "x86_64"),
        any(
            all(target_feature = "aes", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "vaes"),
            all(not(tachyon_static_dispatch), not(miri)),
        ),
    )),
    static: (all(target_feature = "aes", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "vaes")),
    detect: runtime::AES | runtime::AVX512 | runtime::VAES
);

tier!(
    /// Carry-less multiplication with integer multiplies.
    SoftClmul,
    possible: (not(all(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "pclmulqdq", target_feature = "ssse3"))),
    static: (all()),
    detect: 0
);
tier!(
    /// PCLMULQDQ on 128-bit registers.
    Clmul,
    possible: (all(
        any(target_arch = "x86", target_arch = "x86_64"),
        not(all(target_feature = "pclmulqdq", target_feature = "avx2", target_feature = "vpclmulqdq")),
        not(all(target_feature = "pclmulqdq", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "vpclmulqdq")),
        any(
            all(target_feature = "pclmulqdq", target_feature = "ssse3"),
            all(not(tachyon_static_dispatch), not(miri)),
        ),
    )),
    static: (all(target_feature = "pclmulqdq", target_feature = "ssse3")),
    detect: runtime::CLMUL
);
tier!(
    /// VPCLMULQDQ on 256-bit registers.
    Vpclmul256,
    possible: (all(
        any(target_arch = "x86", target_arch = "x86_64"),
        not(all(target_feature = "pclmulqdq", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "vpclmulqdq")),
        any(
            all(target_feature = "pclmulqdq", target_feature = "avx2", target_feature = "vpclmulqdq"),
            all(not(tachyon_static_dispatch), not(miri)),
        ),
    )),
    static: (all(target_feature = "pclmulqdq", target_feature = "avx2", target_feature = "vpclmulqdq")),
    detect: runtime::CLMUL | runtime::AVX2 | runtime::VPCLMUL
);
tier!(
    /// VPCLMULQDQ on 512-bit registers.
    Vpclmul512,
    possible: (all(
        any(target_arch = "x86", target_arch = "x86_64"),
        any(
            all(target_feature = "pclmulqdq", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "vpclmulqdq"),
            all(not(tachyon_static_dispatch), not(miri)),
        ),
    )),
    static: (all(target_feature = "pclmulqdq", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "vpclmulqdq")),
    detect: runtime::CLMUL | runtime::AVX512 | runtime::VPCLMUL
);

tier!(
    /// Portable SHA-224/256 compression.
    SoftSha256,
    possible: (not(all(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "sha", target_feature = "sse4.1"))),
    static: (all()),
    detect: 0
);
tier!(
    /// SHA-NI (SHA256RNDS2, SHA256MSG1, SHA256MSG2).
    ShaNi,
    possible: (all(
        any(target_arch = "x86", target_arch = "x86_64"),
        any(all(target_feature = "sha", target_feature = "sse4.1"), all(not(tachyon_static_dispatch), not(miri))),
    )),
    static: (all(target_feature = "sha", target_feature = "sse4.1")),
    detect: runtime::SHA
);
tier!(
    /// Portable SHA-384/512 compression.
    SoftSha512,
    possible: (not(all(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "sha512", target_feature = "avx2"))),
    static: (all()),
    detect: 0
);
tier!(
    /// The SHA512 extension (VSHA512RNDS2, VSHA512MSG1, VSHA512MSG2).
    Sha512Ni,
    possible: (all(
        any(target_arch = "x86", target_arch = "x86_64"),
        any(all(target_feature = "sha512", target_feature = "avx2"), all(not(tachyon_static_dispatch), not(miri))),
    )),
    static: (all(target_feature = "sha512", target_feature = "avx2")),
    detect: runtime::SHA512 | runtime::AVX2
);

#[cfg(target_arch = "x86_64")]
tier!(
    /// BMI2 and ADX (MULX, ADCX, ADOX), which s2n-bignum's x86-64 code uses
    /// unless it takes the `_alt` form.
    Adx,
    possible: (all(
        target_arch = "x86_64",
        any(target_os = "linux", target_os = "android"),
        not(miri),
        any(all(target_feature = "bmi2", target_feature = "adx"), not(tachyon_static_dispatch)),
    )),
    static: (all(target_feature = "bmi2", target_feature = "adx")),
    detect: runtime::ADX
);

/// One implementation per family, best first.
macro_rules! pick {
    ($family:ident { $($tier:ident),+ }) => {
        #[derive(Clone, Copy)]
        pub(crate) enum $family {
            $($tier($tier),)+
        }

        impl $family {
            /// The best tier available. The last tier is always available
            /// when the earlier ones are not.
            pub(crate) fn get() -> Self {
                pick!(@try $family, $($tier),+)
            }
        }
    };
    (@try $family:ident, $last:ident) => {
        match $last::get() {
            Some(token) => $family::$last(token),
            None => $family::FLOOR,
        }
    };
    (@try $family:ident, $first:ident, $($rest:ident),+) => {
        match $first::get() {
            Some(token) => $family::$first(token),
            None => pick!(@try $family, $($rest),+),
        }
    };
}

pick!(AesTier {
    Vaes512,
    Vaes256,
    AesNi,
    SoftAes
});
pick!(ClmulTier {
    Vpclmul512,
    Vpclmul256,
    Clmul,
    SoftClmul
});
pick!(Sha256Tier { ShaNi, SoftSha256 });
pick!(Sha512Tier {
    Sha512Ni,
    SoftSha512
});

/// The lowest tier of each family that the build always has: software, or
/// the best tier the target guarantees. `pick!` falls back to it.
impl AesTier {
    #[cfg(not(all(
        any(target_arch = "x86", target_arch = "x86_64"),
        target_feature = "aes"
    )))]
    const FLOOR: Self = Self::SoftAes(SoftAes(()));
    #[cfg(all(
        any(target_arch = "x86", target_arch = "x86_64"),
        target_feature = "aes",
        not(all(target_feature = "avx2", target_feature = "vaes")),
        not(all(
            target_feature = "avx512f",
            target_feature = "avx512bw",
            target_feature = "vaes"
        )),
    ))]
    const FLOOR: Self = Self::AesNi(AesNi(()));
    #[cfg(all(
        any(target_arch = "x86", target_arch = "x86_64"),
        target_feature = "aes",
        target_feature = "avx2",
        target_feature = "vaes",
        not(all(target_feature = "avx512f", target_feature = "avx512bw")),
    ))]
    const FLOOR: Self = Self::Vaes256(Vaes256(()));
    #[cfg(all(
        any(target_arch = "x86", target_arch = "x86_64"),
        target_feature = "aes",
        target_feature = "avx512f",
        target_feature = "avx512bw",
        target_feature = "vaes",
    ))]
    const FLOOR: Self = Self::Vaes512(Vaes512(()));
}

impl ClmulTier {
    #[cfg(not(all(
        any(target_arch = "x86", target_arch = "x86_64"),
        target_feature = "pclmulqdq",
        target_feature = "ssse3"
    )))]
    const FLOOR: Self = Self::SoftClmul(SoftClmul(()));
    #[cfg(all(
        any(target_arch = "x86", target_arch = "x86_64"),
        target_feature = "pclmulqdq",
        target_feature = "ssse3",
        not(all(target_feature = "avx2", target_feature = "vpclmulqdq")),
        not(all(
            target_feature = "avx512f",
            target_feature = "avx512bw",
            target_feature = "vpclmulqdq"
        )),
    ))]
    const FLOOR: Self = Self::Clmul(Clmul(()));
    #[cfg(all(
        any(target_arch = "x86", target_arch = "x86_64"),
        target_feature = "pclmulqdq",
        target_feature = "ssse3",
        target_feature = "avx2",
        target_feature = "vpclmulqdq",
        not(all(target_feature = "avx512f", target_feature = "avx512bw")),
    ))]
    const FLOOR: Self = Self::Vpclmul256(Vpclmul256(()));
    #[cfg(all(
        any(target_arch = "x86", target_arch = "x86_64"),
        target_feature = "pclmulqdq",
        target_feature = "ssse3",
        target_feature = "avx512f",
        target_feature = "avx512bw",
        target_feature = "vpclmulqdq",
    ))]
    const FLOOR: Self = Self::Vpclmul512(Vpclmul512(()));
}

impl Sha256Tier {
    #[cfg(not(all(
        any(target_arch = "x86", target_arch = "x86_64"),
        target_feature = "sha",
        target_feature = "sse4.1"
    )))]
    const FLOOR: Self = Self::SoftSha256(SoftSha256(()));
    #[cfg(all(
        any(target_arch = "x86", target_arch = "x86_64"),
        target_feature = "sha",
        target_feature = "sse4.1"
    ))]
    const FLOOR: Self = Self::ShaNi(ShaNi(()));
}

impl Sha512Tier {
    #[cfg(not(all(
        any(target_arch = "x86", target_arch = "x86_64"),
        target_feature = "sha512",
        target_feature = "avx2"
    )))]
    const FLOOR: Self = Self::SoftSha512(SoftSha512(()));
    #[cfg(all(
        any(target_arch = "x86", target_arch = "x86_64"),
        target_feature = "sha512",
        target_feature = "avx2"
    ))]
    const FLOOR: Self = Self::Sha512Ni(Sha512Ni(()));
}

/// CPUID-based detection, cached after the first call.
#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    not(tachyon_static_dispatch),
    not(miri)
))]
mod runtime {
    // Feature bits; each needs every CPU flag and OS-enabled register state
    // that the code behind it relies on.
    pub(super) const AES: u32 = 1 << 0; // AES-NI
    pub(super) const CLMUL: u32 = 1 << 1; // PCLMULQDQ, SSSE3
    pub(super) const AVX2: u32 = 1 << 2; // AVX, AVX2, YMM state
    pub(super) const VAES: u32 = 1 << 3;
    pub(super) const VPCLMUL: u32 = 1 << 4; // VPCLMULQDQ
    pub(super) const AVX512: u32 = 1 << 5; // AVX-512 F and BW, ZMM and opmask state
    pub(super) const SHA: u32 = 1 << 6; // SHA-NI, SSE4.1, SSSE3
    pub(super) const SHA512: u32 = 1 << 7;
    pub(super) const ADX: u32 = 1 << 8; // BMI2, ADX
    pub(super) const DETECTED: u32 = 1 << 31;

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
        use crate::simd::arch::{__cpuid, __cpuid_count, CpuidResult};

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
            (sse2 && bit(leaf1.ecx, 25), AES),
            (bit(leaf1.ecx, 1) && ssse3, CLMUL),
            (avx2, AVX2),
            (bit(leaf7.ecx, 9), VAES),
            (bit(leaf7.ecx, 10), VPCLMUL),
            (avx512, AVX512),
            (bit(leaf7.ebx, 29) && ssse3 && sse41, SHA),
            (bit(leaf7_1.eax, 0), SHA512),
            (bit(leaf7.ebx, 8) && bit(leaf7.ebx, 19), ADX),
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
            crate::simd::arch::_xgetbv(0)
        }
    }
}
