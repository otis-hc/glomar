//! Choosing hardware or software implementations.
//!
//! Each tier is a [`cpu_dispatch::Cpu`] token for its target features, or
//! [`Never`] where it can't run. `families!` lists every tier once, best
//! first: its architecture, its target features and what `crate::cpu`
//! reports. A family's `get` takes the first tier whose token exists, else
//! software:
//!
//! - A feature the target enables (e.g. `-C target-cpu=native`) is used
//!   unconditionally.
//! - Any other is detected once at runtime: with CPUID on x86, on `AArch64`
//!   Linux and Android with the kernel's `AT_HWCAP`, and on `AArch64` Windows,
//!   Apple platforms, FreeBSD and OpenBSD with `std`. Elsewhere only target
//!   features count.
//! - `--cfg glomar_static_dispatch` disables runtime tier selection: only what
//!   the target enables is used.
//! - `--cfg glomar_audit` builds (`tools/ct-audit`) take the tier at the
//!   audit level instead, 0 for the best, so each tier runs under Valgrind.
//!
//! [`kernel!`] enters a tier's target features through cpu-dispatch, whose
//! Kani proofs cover detection, so this module has no `unsafe`.

use crate::cpu::{Accel, Backend};
#[cfg(any(
    target_feature = "sse2",
    all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon"
    )
))]
use cpu_dispatch::Cpu;

/// A tier on a target it can't run on: it has no token.
#[derive(Clone, Copy)]
pub(crate) struct Never(pub(crate) core::convert::Infallible);

impl Never {
    #[cfg(any(test, not(glomar_static_dispatch)))]
    pub(crate) const fn get() -> Option<Self> {
        None
    }

    #[cfg(glomar_static_dispatch)]
    pub(crate) const fn target() -> Option<Self> {
        None
    }
}

/// A token for a tier, or for a wider one: what [`kernel!`] functions take,
/// narrowed to their own tier at compile time.
#[cfg(any(
    target_feature = "sse2",
    all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon"
    )
))]
pub(crate) trait Token: Copy {
    fn narrow<const G: u64>(self) -> Cpu<G>;
}

#[cfg(any(
    target_feature = "sse2",
    all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon"
    )
))]
impl<const F: u64> Token for Cpu<F> {
    #[inline]
    fn narrow<const G: u64>(self) -> Cpu<G> {
        Self::narrow(self)
    }
}

/// Declares every tier family, the public report of each in `crate::cpu`,
/// and the [`kernel!`] macro that enters a tier's target features. `$d` is a
/// `$`, which `kernel!`'s own metavariables need.
macro_rules! families {
    ($d:tt $(
        $(#[$doc:meta])* $family:ident $report:ident $label:literal {
            $(
                $(#[$tdoc:meta])*
                $tier:ident: $arch:ident [$($feature:literal),+] $name:literal $accel:ident;
            )+
            _ => $soft:ident $soft_name:literal;
        }
    )+) => {
        $(
            $(#[$doc])*
            #[derive(Clone, Copy)]
            pub(crate) enum $family {
                $($tier($tier),)+
                $soft($soft),
            }

            $(tier!($arch $(#[$tdoc])* $tier [$($feature),+]);)+

            /// The portable implementation.
            #[derive(Clone, Copy)]
            pub(crate) struct $soft;

            impl $family {
                detected! { [$($arch)+]
                    {
                        /// The best tier available.
                        pub(crate) fn get() -> Self {
                            $(
                                if let Some(token) = $tier::get() {
                                    return Self::$tier(token);
                                }
                            )+
                            Self::$soft($soft)
                        }
                    }
                    {
                        /// Software: no tier is compiled for this target.
                        pub(crate) const fn get() -> Self {
                            $(
                                if let Some(token) = $tier::get() {
                                    return Self::$tier(token);
                                }
                            )+
                            Self::$soft($soft)
                        }
                    }
                }

                /// The best tier the target enables.
                #[cfg(all(glomar_static_dispatch, not(glomar_audit)))]
                pub(crate) const fn get() -> Self {
                    $(
                        if let Some(token) = $tier::target() {
                            return Self::$tier(token);
                        }
                    )+
                    Self::$soft($soft)
                }

                pub(crate) const fn backend(self) -> Backend {
                    match self {
                        $(Self::$tier(_) => Backend::new($name, Accel::$accel),)+
                        Self::$soft(_) => Backend::new($soft_name, Accel::Software),
                    }
                }

                /// The tier at [`audit_level`] among [`Self::tiers`], or
                /// software past them: so `tools/ct-audit` runs each one.
                #[cfg(glomar_audit)]
                pub(crate) fn get() -> Self {
                    Self::tiers().nth(audit_level()).unwrap_or(Self::$soft($soft))
                }

                /// Every tier this build and CPU can run, best first, then
                /// software.
                #[cfg(glomar_audit)]
                fn tiers() -> impl Iterator<Item = Self> {
                    // `match`, not `map(Self::$tier)`: no constructor
                    // function for each tier that has no token here.
                    #[cfg(not(glomar_static_dispatch))]
                    let tiers = [$(match $tier::get() { Some(t) => Some(Self::$tier(t)), None => None }),+];
                    #[cfg(glomar_static_dispatch)]
                    let tiers = [$(match $tier::target() { Some(t) => Some(Self::$tier(t)), None => None }),+];
                    tiers.into_iter().flatten().chain([Self::$soft($soft)])
                }

                /// Every tier this build and CPU can run, for tests.
                #[cfg(test)]
                #[allow(dead_code, reason = "ML-KEM and ML-DSA test their one tier directly")]
                pub(crate) fn available() -> std::vec::Vec<Self> {
                    [$($tier::get().map(Self::$tier),)+ Some(Self::$soft($soft))]
                        .into_iter()
                        .flatten()
                        .collect()
                }
            }
        )+

        /// The most tiers any family runs on this build and CPU: audit
        /// levels 0 up to it run them all.
        #[cfg(glomar_audit)]
        pub(crate) fn audit_levels() -> usize {
            [$($family::tiers().count()),+].into_iter().max().unwrap_or(1)
        }

        /// The public report, re-exported by `crate::cpu`.
        #[allow(
            clippy::missing_const_for_fn,
            reason = "const only where detection is compiled out; the API must not depend on it"
        )]
        pub(crate) mod report {
            use super::*;

            $(
                $(#[$doc])*
                #[must_use]
                pub fn $report() -> Backend {
                    $family::get().backend()
                }
            )+

            /// Every primitive above with its backend, for logs and diagnostics.
            /// More primitives may appear in any release.
            pub fn backends() -> impl Iterator<Item = (&'static str, Backend)> {
                [$(($label, $report()),)+].into_iter()
            }
        }

        /// Defines a function that runs its body with a tier's target
        /// features, taking a [`Token`] of the tier, or of a wider one, as
        /// its first argument (`Tier =>`), or a pair of them (`A + B =>`).
        ///
        /// ```ignore
        /// cpu::kernel! { AesNi + Clmul =>
        ///     fn gcm(keys: &Keys, blocks: &mut [Block]) -> u128 { ... }
        /// }
        /// gcm((aes_token, clmul_token), &keys, blocks);
        /// ```
        #[cfg(any(target_feature = "sse2", all(target_arch = "aarch64", target_endian = "little", target_feature = "neon")))]
        #[allow(unused_macro_rules, reason = "each architecture enters only its own tiers")]
        macro_rules! kernel {
            $($(
                ([$d($d acc:literal),*] $tier + $d($d rest:tt)*) => {
                    $crate::platform::cpu::kernel! { [$d($d acc,)* $($feature),+] $d($d rest)* }
                };
                ([$d($d acc:literal),*] $tier => $d($d item:tt)*) => {
                    $crate::platform::cpu::kernel! { @emit [$d($d acc,)* $($feature),+] $d($d item)* }
                };
            )+)+
            (@emit $d features:tt [$d tier:ident] $d($d item:tt)*) => {
                $crate::platform::cpu::kernel! {
                    @fn $d features (cpu: impl $crate::platform::cpu::Token) cpu.narrow(),
                    $d($d item)*
                }
            };
            (@emit $d features:tt [$d a:ident, $d b:ident] $d($d item:tt)*) => {
                $crate::platform::cpu::kernel! {
                    @fn $d features
                    ((a, b): (impl $crate::platform::cpu::Token, impl $crate::platform::cpu::Token))
                    {
                        let a: $crate::platform::cpu::$d a = a.narrow();
                        let b: $crate::platform::cpu::$d b = b.narrow();
                        a.join(b)
                    },
                    $d($d item)*
                }
            };
            (@fn [$d($d feature:literal),+] ($d($d token:tt)*) $d enter:expr,
                $d(#[$d attr:meta])*
                $d vis:vis fn $d name:ident $d(<$d(const $d n:ident: usize),+>)?
                ($d($d arg:ident: $d ty:ty),* $d(,)?) $d(-> $d ret:ty)?
                $d body:block
            ) => {
                $d(#[$d attr])*
                $d vis fn $d name $d(<$d(const $d n: usize),+>)?(
                    $d($d token)*,
                    $d($d arg: $d ty),*
                ) $d(-> $d ret)? {
                    ::cpu_dispatch::kernel! { $d($d feature),+ =>
                        #[inline]
                        fn kernel $d(<$d(const $d n: usize),+>)?($d($d arg: $d ty),*) $d(-> $d ret)? $d body
                    }
                    kernel $d(::<$d($d n),+>)?($d enter, $d($d arg),*)
                }
            };
            ($d first:ident $d(+ $d more:ident)* => $d($d item:tt)*) => {
                $crate::platform::cpu::kernel! {
                    [] $d first $d(+ $d more)* => [$d first $d(, $d more)*] $d($d item)*
                }
            };
        }

        #[cfg(any(target_feature = "sse2", all(target_arch = "aarch64", target_endian = "little", target_feature = "neon")))]
        pub(crate) use kernel;
    };
}

/// Passes `$cb!` the `cfg` predicate under which an architecture's tiers
/// are compiled, after `$pre`.
macro_rules! arch {
    (x86 => $cb:ident! { $($pre:tt)* } $($post:tt)*) => {
        $cb! { $($pre)* (target_feature = "sse2") $($post)* }
    };
    (arm => $cb:ident! { $($pre:tt)* } $($post:tt)*) => {
        $cb! { $($pre)* (all(target_arch = "aarch64", target_endian = "little", target_feature = "neon")) $($post)* }
    };
    (x86_64 => $cb:ident! { $($pre:tt)* } $($post:tt)*) => {
        $cb! { $($pre)* (all(target_arch = "x86_64", target_feature = "sse2")) $($post)* }
    };
    // x86-64 and little-endian `AArch64` with 64-bit pointers on Unix other
    // than Apple's (ELF: Mach-O lacks the table relocations): s2n-bignum's
    // (System V and AAPCS64, whose stack below the stack pointer holds
    // nothing live).
    (x64 => $cb:ident! { $($pre:tt)* } $($post:tt)*) => {
        $cb! { $($pre)* (all(target_arch = "x86_64", target_feature = "sse2", unix, not(target_vendor = "apple"), target_pointer_width = "64")) $($post)* }
    };
    (a64 => $cb:ident! { $($pre:tt)* } $($post:tt)*) => {
        $cb! { $($pre)* (all(target_arch = "aarch64", target_endian = "little", target_pointer_width = "64", unix, not(target_vendor = "apple"))) $($post)* }
    };
}

pub(crate) use arch;

/// A tier's token type where its architecture is compiled, else [`Never`].
macro_rules! tier {
    (@ ($($cfg:tt)*) $(#[$doc:meta])* $tier:ident [$($feature:literal),+]) => {
        $(#[$doc])*
        #[cfg($($cfg)*)]
        pub(crate) type $tier = Cpu<{ cpu_dispatch::features!($($feature),+) }>;

        $(#[$doc])*
        #[cfg(not($($cfg)*))]
        pub(crate) type $tier = Never;
    };
    // SIMD128 is compiled in or absent: no detection (`super::simd128`).
    (wasm $(#[$doc:meta])* $tier:ident [$($feature:literal),+]) => {
        $(#[$doc])*
        #[cfg(all(target_arch = "wasm32", any(target_feature = "simd128", feature = "wasm-simd")))]
        pub(crate) type $tier = super::simd128::Simd128;

        $(#[$doc])*
        #[cfg(not(all(target_arch = "wasm32", any(target_feature = "simd128", feature = "wasm-simd"))))]
        pub(crate) type $tier = Never;
    };
    ($arch:ident $($rest:tt)*) => {
        arch!($arch => tier! { @ } $($rest)*);
    };
}

/// The first items where any of the architectures' tiers are detected at
/// runtime, else the second (`const`, as nothing is detected).
macro_rules! detected {
    // Nothing to detect on wasm.
    (@ [$($cfg:tt)*] [wasm $($archs:ident)*] $($rest:tt)*) => {
        detected! { @ [$($cfg)*] [$($archs)*] $($rest)* }
    };
    (@ [$($cfg:tt)*] [$arch:ident $($archs:ident)*] $($rest:tt)*) => {
        arch!($arch => detected! { @ [$($cfg)*] } [$($archs)*] $($rest)*);
    };
    (@ [$($cfg:tt)*] ($($new:tt)*) [$($archs:ident)*] $($rest:tt)*) => {
        detected! { @ [$($cfg)* $($new)*,] [$($archs)*] $($rest)* }
    };
    (@ [$($cfg:tt)*] [] { $($runtime:tt)* } { $($const:tt)* }) => {
        #[cfg(all(any($($cfg)*), not(glomar_static_dispatch), not(glomar_audit)))]
        $($runtime)*
        #[cfg(all(not(any($($cfg)*)), not(glomar_static_dispatch), not(glomar_audit)))]
        $($const)*
    };
    ([$($arch:ident)+] $($rest:tt)*) => {
        detected! { @ [] [$($arch)+] $($rest)* }
    };
}

families!($
    /// AES, for every AES-based algorithm.
    AesTier aes "AES" {
        /// VAES on 512-bit registers.
        Vaes512: x86 ["aes", "ssse3", "avx512f", "avx512bw", "vaes"] "VAES (512-bit)" Hardware;
        /// VAES on 256-bit registers.
        Vaes256: x86 ["aes", "ssse3", "avx2", "vaes"] "VAES (256-bit)" Hardware;
        /// AES-NI with AVX's three-operand encoding: no register copies
        /// for the destructive SSE forms.
        AesNiAvx: x86 ["aes", "ssse3", "avx"] "AES-NI (AVX)" Hardware;
        /// AES-NI, one 128-bit block per instruction, with SSE4.2 (which every
        /// AES-NI CPU has) for byte shuffles and 64-bit compares.
        AesNi: x86 ["aes", "ssse3", "sse4.2"] "AES-NI" Hardware;
        /// The Armv8 Cryptographic Extension: AESE, AESD, AESMC, AESIMC.
        ArmAes: arm ["aes"] "Armv8 AES" Hardware;
        // Bitsliced AES.
        _ => SoftAes "bitsliced";
    }

    /// GHASH and POLYVAL: the authenticators of AES-GCM and AES-GCM-SIV.
    ClmulTier ghash "GHASH/POLYVAL" {
        /// VPCLMULQDQ on 512-bit registers.
        Vpclmul512: x86 ["pclmulqdq", "ssse3", "avx512f", "avx512bw", "vpclmulqdq"]
            "VPCLMULQDQ (512-bit)" Hardware;
        /// VPCLMULQDQ on 256-bit registers.
        Vpclmul256: x86 ["pclmulqdq", "ssse3", "avx2", "vpclmulqdq"]
            "VPCLMULQDQ (256-bit)" Hardware;
        /// PCLMULQDQ on 128-bit registers.
        Clmul: x86 ["pclmulqdq", "ssse3"] "PCLMULQDQ" Hardware;
        /// PMULL and PMULL2 (64 x 64-bit carry-less products).
        Pmull: arm ["aes"] "PMULL" Hardware;
        // Carry-less multiplication with integer multiplies.
        _ => SoftClmul "integer multiply";
    }

    /// `ChaCha20`, `XChaCha20` and `XSalsa20`.
    ChaChaTier chacha20 "ChaCha20" {
        /// Sixteen blocks in 512-bit registers.
        ChaChaAvx512: x86 ["avx512f", "avx512bw"] "AVX-512" Extension;
        /// Eight blocks in 256-bit registers.
        ChaChaAvx2: x86 ["avx2"] "AVX2" Extension;
        /// Four blocks in 128-bit registers, with PSHUFB for the byte rotations.
        ChaChaSsse3: x86 ["ssse3"] "SSSE3" Extension;
        /// Four blocks in 128-bit Advanced SIMD registers.
        ChaChaNeon: arm ["neon"] "Advanced SIMD" Extension;
        /// Four blocks in WebAssembly's 128-bit registers.
        ChaChaSimd128: wasm ["simd128"] "SIMD128" Extension;
        // One block at a time.
        _ => SoftChaCha "portable";
    }

    /// Poly1305.
    Poly1305Tier poly1305 "Poly1305" {
        /// Eight blocks in 512-bit registers, in 26-bit limbs.
        Poly1305Avx512: x86 ["avx512f"] "AVX-512" Extension;
        /// Four blocks in 256-bit registers, in 26-bit limbs.
        Poly1305Avx2: x86 ["avx2"] "AVX2" Extension;
        /// Two blocks in 128-bit registers, in 26-bit limbs.
        Poly1305Sse2: x86 ["sse2"] "SSE2" Extension;
        /// Two blocks in 128-bit Advanced SIMD registers, in 26-bit limbs.
        Poly1305Neon: arm ["neon"] "Advanced SIMD" Extension;
        /// Two blocks in WebAssembly's 128-bit registers, in 26-bit limbs.
        Poly1305Simd128: wasm ["simd128"] "SIMD128" Extension;
        // fiat-crypto's 64-bit arithmetic, one block at a time.
        _ => SoftPoly1305 "portable";
    }

    /// SHA-1.
    Sha1Tier sha1 "SHA-1" {
        /// SHA-NI (SHA1RNDS4, SHA1NEXTE, SHA1MSG1, SHA1MSG2).
        Sha1Ni: x86 ["sha", "sse4.1"] "SHA-NI" Hardware;
        /// The message schedule of two blocks in AVX2 registers, the rounds
        /// with BMI2's RORX and BMI1's ANDN.
        Sha1Avx2: x86 ["avx2", "bmi1", "bmi2"] "AVX2 + BMI2" Extension;
        /// As AVX2, one block at a time in 128-bit registers. x86-64
        /// only: x86's seven general registers spill, and it loses to the
        /// portable rounds.
        Sha1Ssse3: x86_64 ["ssse3"] "SSSE3" Extension;
        /// SHA1C, SHA1P, SHA1M, SHA1H, SHA1SU0, SHA1SU1.
        ArmSha1: arm ["sha2"] "Armv8 SHA-1" Hardware;
        // Portable compression.
        _ => SoftSha1 "portable";
    }

    /// SHA-224 and SHA-256.
    Sha256Tier sha256 "SHA-256" {
        /// SHA-NI (SHA256RNDS2, SHA256MSG1, SHA256MSG2).
        ShaNi: x86 ["sha", "sse4.1"] "SHA-NI" Hardware;
        /// The message schedule of two blocks in AVX2 registers, the rounds
        /// with BMI2's RORX and BMI1's ANDN.
        Sha256Avx2: x86 ["avx2", "bmi1", "bmi2"] "AVX2 + BMI2" Extension;
        /// As AVX2, one block at a time in 128-bit registers.
        Sha256Ssse3: x86 ["ssse3"] "SSSE3" Extension;
        /// SHA256H, SHA256H2, SHA256SU0, SHA256SU1.
        ArmSha256: arm ["sha2"] "Armv8 SHA-256" Hardware;
        // Portable compression.
        _ => SoftSha256 "portable";
    }

    /// SHA-384, SHA-512, SHA-512/224 and SHA-512/256.
    Sha512Tier sha512 "SHA-512" {
        /// As `Sha256Avx2`.
        Sha512Avx2: x86 ["avx2", "bmi1", "bmi2"] "AVX2 + BMI2" Extension;
        /// As `Sha256Ssse3`.
        Sha512Ssse3: x86 ["ssse3"] "SSSE3" Extension;
        /// `FEAT_SHA512`: SHA512H, SHA512H2, SHA512SU0, SHA512SU1.
        ArmSha512: arm ["sha3"] "Armv8 SHA-512" Hardware;
        // Portable compression.
        _ => SoftSha512 "portable";
    }

    /// SHA-256 and SHA-512 eight hashes at a time, of messages of one
    /// length: SLH-DSA's batched hash calls.
    Sha2LanesTier sha2_lanes "SHA-2 (eight lanes)" {
        /// A word of eight SHA-256 or four SHA-512 lanes per 256-bit
        /// register.
        Sha2LanesAvx2: x86 ["avx2"] "AVX2" Extension;
        /// A word of four SHA-256 or two SHA-512 lanes per 128-bit
        /// register, where the single-hash tier is SSSE3 or software.
        Sha2LanesSse2: x86 ["sse2"] "SSE2" Extension;
        // A lane at a time, on the single-hash tiers.
        _ => SoftSha2Lanes "one lane at a time";
    }

    /// SM3.
    Sm3Tier sm3 "SM3" {
        /// The portable rounds with BMI2's RORX and BMI1's ANDN.
        Sm3Bmi2: x86 ["bmi1", "bmi2"] "BMI2" Extension;
        /// SM3SS1, SM3TT1A/B, SM3TT2A/B, SM3PARTW1/2.
        ArmSm3: arm ["sm4"] "Armv8 SM3" Hardware;
        // Portable compression.
        _ => SoftSm3 "portable";
    }

    /// Streebog.
    StreebogTier streebog "Streebog" {
        /// The state in a 512-bit register: the S-box as two VPERMI2B, the
        /// matrix as eight GF2P8AFFINEQB.
        StreebogGfni512: x86 ["gfni", "avx512f", "avx512bw", "avx512vbmi"] "GFNI + AVX-512 VBMI" Hardware;
        /// The state and key schedule in four 256-bit registers, PSHUFB for
        /// the S-box and the matrix.
        StreebogAvx2: x86 ["avx2"] "AVX2" Extension;
        /// The same in eight 128-bit registers.
        StreebogSsse3: x86 ["ssse3"] "SSSE3" Extension;
        /// The same in eight Advanced SIMD registers, through TBL.
        StreebogNeon: arm ["neon"] "Advanced SIMD" Extension;
        // The S-box bitsliced, the matrix on the bytes of words.
        _ => SoftStreebog "bitsliced";
    }

    /// Kuznyechik.
    KuznyechikTier kuznyechik "Kuznyechik" {
        /// Four blocks per 512-bit register: the S-box as two VPERMI2B, the
        /// linear layer as sixteen GF2P8MULB.
        KuznyechikGfni512: x86 ["gfni", "avx512f", "avx512bw", "avx512vbmi"] "GFNI + AVX-512 VBMI" Hardware;
        /// Thirty-two blocks byte-sliced in 256-bit registers, PSHUFB for
        /// the S-box and the linear layer.
        KuznyechikAvx2: x86 ["avx2"] "AVX2" Extension;
        /// Sixteen blocks byte-sliced in 128-bit registers.
        KuznyechikSsse3: x86 ["ssse3"] "SSSE3" Extension;
        /// Sixteen blocks byte-sliced in Advanced SIMD registers, through
        /// TBL.
        KuznyechikNeon: arm ["neon"] "Advanced SIMD" Extension;
        // Eight blocks byte-sliced, the S-box bitsliced.
        _ => SoftKuznyechik "bitsliced";
    }

    /// Magma.
    MagmaTier magma "Magma" {
        /// Sixteen blocks in two 512-bit registers, a word to each dword:
        /// VPERMB for the S-boxes, VPROLD for the rotation.
        MagmaAvx512: x86 ["avx512f", "avx512bw", "avx512vbmi"] "AVX-512 VBMI" Extension;
        /// Thirty-two blocks byte-sliced in 256-bit registers, PSHUFB for
        /// the S-boxes.
        MagmaAvx2: x86 ["avx2"] "AVX2" Extension;
        /// Sixteen blocks byte-sliced in 128-bit registers.
        MagmaSsse3: x86 ["ssse3"] "SSSE3" Extension;
        /// Sixteen blocks byte-sliced in Advanced SIMD registers, through
        /// TBL.
        MagmaNeon: arm ["neon"] "Advanced SIMD" Extension;
        // Eight blocks, the S-boxes bitsliced.
        _ => SoftMagma "bitsliced";
    }

    /// SM4: the S-box is AES's inversion between two affine maps, so the
    /// AES and GFNI instructions compute it.
    Sm4Tier sm4 "SM4" {
        /// Sixteen blocks in 512-bit registers, the S-box as two GF2P8AFFINE.
        Sm4Gfni512: x86 ["gfni", "avx512f", "avx512bw"] "GFNI (512-bit)" Hardware;
        /// Eight blocks in 256-bit registers, the S-box as two GF2P8AFFINE.
        Sm4Gfni256: x86 ["gfni", "avx2"] "GFNI (256-bit)" Hardware;
        /// Eight blocks in 256-bit registers, the S-box through VAES's
        /// AESENCLAST.
        Sm4VaesAvx2: x86 ["aes", "avx2", "vaes"] "VAES (256-bit)" Hardware;
        /// Eight blocks in 256-bit registers, the S-box through AESENCLAST
        /// on each half.
        Sm4AesNiAvx2: x86 ["aes", "avx2"] "AES-NI + AVX2" Hardware;
        /// Four blocks in 128-bit registers, the S-box through AESENCLAST.
        Sm4AesNi: x86 ["aes", "ssse3"] "AES-NI" Hardware;
        /// SM4E and SM4EKEY.
        ArmSm4: arm ["sm4"] "Armv8 SM4" Hardware;
        /// Eight blocks in four NEON registers per four, the S-box through
        /// AESE between TBL lookups.
        ArmAesSm4: arm ["aes"] "NEON + AES" Hardware;
        // Bitsliced, through AES's S-box circuit.
        _ => SoftSm4 "bitsliced";
    }

    /// ARIA: its S-boxes are AES's, its inverse and affine maps of them.
    AriaTier aria "ARIA" {
        /// Sixty-four blocks byte-sliced in 512-bit registers, the S-boxes
        /// as GF2P8AFFINEINVQB, after GF2P8AFFINEQB for the inverse ones.
        AriaGfni512: x86 ["gfni", "avx512f", "avx512bw"] "GFNI (512-bit)" Hardware;
        /// Thirty-two blocks byte-sliced in 256-bit registers, through GFNI.
        AriaGfni256: x86 ["gfni", "avx2"] "GFNI (256-bit)" Hardware;
        /// Thirty-two blocks byte-sliced in 256-bit registers, VAES's
        /// AESENCLAST and AESDECLAST.
        AriaVaesAvx2: x86 ["aes", "avx2", "vaes"] "VAES (256-bit)" Hardware;
        /// Thirty-two blocks byte-sliced in 256-bit registers, AESENCLAST
        /// and AESDECLAST on each half.
        AriaAesNiAvx2: x86 ["aes", "avx2"] "AES-NI + AVX2" Hardware;
        /// Sixteen blocks byte-sliced in 128-bit registers.
        AriaAesNi: x86 ["aes", "ssse3"] "AES-NI" Hardware;
        /// Sixteen blocks byte-sliced in NEON registers, AESE and AESD
        /// between TBL lookups.
        ArmAesAria: arm ["aes"] "NEON + AES" Hardware;
        // Bitsliced, through AES's S-box circuit.
        _ => SoftAria "bitsliced";
    }

    /// SEED: its S-boxes are affine maps of AES's.
    SeedTier seed "SEED" {
        /// Sixteen blocks in 512-bit registers, the S-boxes as
        /// GF2P8AFFINEQB then GF2P8AFFINEINVQB.
        SeedGfni512: x86 ["gfni", "avx512f", "avx512bw"] "GFNI (512-bit)" Hardware;
        /// Eight blocks in 256-bit registers, through GFNI.
        SeedGfni256: x86 ["gfni", "avx2"] "GFNI (256-bit)" Hardware;
        /// Eight blocks in 256-bit registers, VAES's AESENCLAST.
        SeedVaesAvx2: x86 ["aes", "avx2", "vaes"] "VAES (256-bit)" Hardware;
        /// Eight blocks in 256-bit registers, AESENCLAST on each half.
        SeedAesNiAvx2: x86 ["aes", "avx2"] "AES-NI + AVX2" Hardware;
        /// Four blocks in 128-bit registers.
        SeedAesNi: x86 ["aes", "ssse3"] "AES-NI" Hardware;
        /// Four blocks in NEON registers, AESE between TBL lookups.
        ArmAesSeed: arm ["aes"] "NEON + AES" Hardware;
        // Bitsliced, through AES's S-box circuit.
        _ => SoftSeed "bitsliced";
    }

    /// Twofish: `h`'s 4-bit S-boxes as byte-shuffle lookups.
    TwofishTier twofish "Twofish" {
        /// Four blocks in 256-bit registers.
        TwofishAvx2: x86 ["avx2"] "AVX2" Extension;
        /// Two blocks in 128-bit registers, PSHUFB for the S-boxes.
        TwofishSsse3: x86 ["ssse3"] "SSSE3" Extension;
        /// Two blocks in 128-bit Advanced SIMD registers, TBL for the
        /// S-boxes.
        TwofishNeon: arm ["neon"] "Advanced SIMD" Extension;
        // A block at a time, the S-boxes scanned.
        _ => SoftTwofish "portable";
    }

    /// Threefish-1024. Threefish-256 and -512 always run the portable
    /// rounds: RORX measured flat or slower there.
    ThreefishTier threefish_1024 "Threefish-1024" {
        /// The portable rounds with BMI2's RORX, which rotates without
        /// overwriting its source.
        ThreefishBmi2: x86 ["bmi2"] "BMI2" Extension;
        // Portable rounds.
        _ => SoftThreefish "portable";
    }

    /// Montgomery multiplication modulo RSA, DSA and finite-field DH
    /// numbers of `16k` or `16k + 8` limbs (`bignum::band`), on 64-bit
    /// targets.
    BignumTier bignum "RSA, DSA, DH" {
        /// The portable bands with BMI2's MULX, which leaves the flags to
        /// the additions and writes any registers.
        BignumBmi2: x86_64 ["bmi2"] "BMI2" Extension;
        // Portable bands.
        _ => SoftBignum "portable";
    }

    /// `BLAKE2b`, `BLAKE2s`, and Argon2's compression `G`.
    Blake2Tier blake2 "BLAKE2, Argon2" {
        /// A `BLAKE2b` state, or two rows or columns of an Argon2 block, a
        /// row per 256-bit register; a `BLAKE2s` state a row per 128-bit
        /// one.
        Blake2Avx2: x86 ["avx2"] "AVX2" Extension;
        /// A `BLAKE2b` state, or a row or column of an Argon2 block, a row
        /// per two 128-bit registers; a `BLAKE2s` state a row per one.
        /// PSHUFB for the byte rotations.
        Blake2Ssse3: x86 ["ssse3"] "SSSE3" Extension;
        /// As SSSE3, rotating by word shuffles and shifts.
        Blake2Sse2: x86 ["sse2"] "SSE2" Extension;
        // Portable rounds.
        _ => SoftBlake2 "portable";
    }

    /// Keccak-f\[1600\], one state at a time: SHA-3, SHAKE, cSHAKE and KMAC.
    KeccakScalarTier sha3 "SHA-3" {
        /// ANDN for χ's `!a & b`, RORX for ρ's rotations.
        KeccakBmi2: x86 ["bmi1", "bmi2"] "BMI1 + BMI2" Extension;
        _ => SoftKeccakScalar "portable";
    }

    /// Keccak-f\[1600\], several states at once: the batched hashing inside
    /// ML-KEM, ML-DSA and SLH-DSA, and the parallel XOFs.
    KeccakTier keccak_parallel "Keccak (parallel)" {
        /// Eight states in 512-bit registers; four in 256-bit ones with
        /// AVX-512VL's VPROLQ and VPTERNLOGQ.
        KeccakAvx512: x86 ["avx512f", "avx512bw", "avx512vl"] "AVX-512" Extension;
        /// Four states in 256-bit registers.
        KeccakAvx2: x86 ["avx2"] "AVX2" Extension;
        /// Two states in 128-bit registers, with `FEAT_SHA3`'s EOR3, RAX1,
        /// XAR and BCAX.
        KeccakSha3: arm ["sha3"] "Armv8 SHA-3" Hardware;
        // One state at a time.
        _ => SoftKeccak "portable";
    }

    /// ML-KEM's polynomial arithmetic.
    MlKemTier ml_kem "ML-KEM" {
        /// A row of sixteen 16-bit coefficients per 256-bit register.
        MlKemAvx2: x86 ["avx2"] "AVX2" Extension;
        // Portable rows, which LLVM vectorises.
        _ => SoftMlKem "portable";
    }

    /// ML-DSA's polynomial arithmetic.
    MlDsaTier ml_dsa "ML-DSA" {
        /// A row of eight 32-bit coefficients per 256-bit register.
        MlDsaAvx2: x86 ["avx2"] "AVX2" Extension;
        /// A row of four per 128-bit register, with SSE4.1's PMULDQ and
        /// PMULLD.
        MlDsaSse41: x86 ["sse4.1"] "SSE4.1" Extension;
        /// A row of four per Advanced SIMD register, products through
        /// SQDMULH.
        MlDsaNeon: arm ["neon"] "Advanced SIMD" Extension;
        // Portable coefficients.
        _ => SoftMlDsa "portable";
    }

    /// NTRU Prime's polynomial products and inversions.
    NtruPrimeTier ntru_prime "NTRU Prime" {
        /// Sixteen 16-bit coefficients, or eight 32-bit sums, per 256-bit
        /// register.
        NtruPrimeAvx2: x86 ["avx2"] "AVX2" Extension;
        // Portable coefficients.
        _ => SoftNtruPrime "portable";
    }

    /// HQC's products in `GF(2)[X]/(X^n - 1)` and its fixed-weight vectors.
    HqcTier hqc "HQC" {
        /// Products' leaves 128 bits at a time with PCLMULQDQ; fixed-weight
        /// vectors four words per 256-bit register.
        HqcAvx2: x86 ["pclmulqdq", "avx2"] "AVX2 + PCLMULQDQ" Extension;
        // Products on `ghash`'s carry-less multiplier; portable masks.
        _ => SoftHqc "portable";
    }

    /// `FrodoKEM`'s products with `A`.
    FrodoTier frodo "FrodoKEM" {
        /// Sixteen 16-bit coefficients per 256-bit register.
        FrodoAvx2: x86 ["avx2"] "AVX2" Extension;
        // Portable coefficients, which LLVM vectorises.
        _ => SoftFrodo "portable";
    }

    /// UOV's products of GF(16) and GF(256) vectors by scalars.
    UovTier uov "UOV" {
        /// 32 bytes per register, PSHUFB tables built from the scalar.
        UovAvx2: x86 ["avx2"] "AVX2" Extension;
        /// 16 bytes per register, PSHUFB tables.
        UovSsse3: x86 ["ssse3"] "SSSE3" Extension;
        /// 16 bytes per register, TBL tables.
        UovNeon: arm ["neon"] "Advanced SIMD" Extension;
        // Bitsliced over 64-bit words.
        _ => SoftUov "portable";
    }

    /// Scalar multiplication on P-256, P-384, P-521, X25519 and Ed25519.
    ///
    /// ECDH, ECDSA signing, verification and key generation on the NIST
    /// curves, and every field inversion there, X25519 agreement and key
    /// generation, and Ed25519 signing, key generation and verification:
    /// s2n-bignum's assembly, whose machine code is proven correct, constant
    /// time and memory safe (`platform::asm::s2n`).
    CurveTier curves "P-256, P-384, P-521, X25519, Ed25519" {
        /// MULX and ADCX/ADOX.
        S2nAdx: x64 ["bmi2", "adx"] "s2n-bignum (BMI2 + ADX)" Extension;
        S2nArm: a64 ["neon"] "s2n-bignum" Extension;
        // fiat-crypto's field arithmetic.
        _ => FiatCurve "fiat-crypto";
    }
);

/// Which of each family's [tiers](AesTier::tiers) `get` picks in audit
/// builds: 0 for the best, as elsewhere.
#[cfg(glomar_audit)]
static AUDIT_LEVEL: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

#[cfg(glomar_audit)]
fn audit_level() -> usize {
    AUDIT_LEVEL.load(core::sync::atomic::Ordering::Relaxed)
}

/// Makes every family's `get` pick its tier at `level`, or software past
/// its last.
#[cfg(glomar_audit)]
pub(crate) fn set_audit_level(level: usize) {
    AUDIT_LEVEL.store(level, core::sync::atomic::Ordering::Relaxed);
}

/// The widest x86 vector registers any tier may have written, for
/// [`crate::platform::asm::clear_vector_registers`] to clear.
#[cfg(target_feature = "sse2")]
#[derive(Clone, Copy)]
pub(crate) enum VectorRegisters {
    Sse,
    Avx,
    /// AVX-512F without VL (Xeon Phi, or a VM that hides VL).
    Avx512,
    Avx512Vl,
}

#[cfg(target_feature = "sse2")]
pub(crate) fn vector_registers() -> VectorRegisters {
    use cpu_dispatch::features;
    if usable::<{ features!("avx512f", "avx512vl") }>() {
        VectorRegisters::Avx512Vl
    } else if usable::<{ features!("avx512f") }>() {
        VectorRegisters::Avx512
    } else if usable::<{ features!("avx") }>() {
        VectorRegisters::Avx
    } else {
        VectorRegisters::Sse
    }
}

/// Whether the features `F` are usable, as a tier's would be.
#[cfg(target_feature = "sse2")]
fn usable<const F: u64>() -> bool {
    #[cfg(not(glomar_static_dispatch))]
    let token = Cpu::<F>::get();
    #[cfg(glomar_static_dispatch)]
    let token = Cpu::<F>::target();
    token.is_some()
}
