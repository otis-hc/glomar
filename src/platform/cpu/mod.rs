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
//! - `--cfg glomar_static_dispatch` turns runtime detection off: only what
//!   the target enables is used, and the detection code is not compiled in.
//!
//! `families!` lists every tier once: its architecture, its target
//! features, what `crate::cpu` reports and the tiers it implies. Everything
//! else is derived from that list: a tier is possible unless a better one is
//! guaranteed, the fallback is the best guaranteed tier (else software),
//! detection asks for exactly the listed features, and [`kernel!`] enables
//! exactly those on the functions it guards. The compiler checks each
//! `implies`, a test checks each detection against `std`'s, and Kani proves
//! each tier's detection for any CPUID, XCR0 or `AT_HWCAP` (`verify.rs`).

mod detect;
#[cfg(any(kani, all(test, target_arch = "x86_64", not(glomar_static_dispatch))))]
mod verify;

use crate::cpu::{Accel, Backend};

#[cfg(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "android"),
    not(glomar_static_dispatch),
))]
use detect::detected;
#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    not(glomar_static_dispatch),
))]
use detect::detected;
#[cfg(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "android")
))]
pub(crate) use detect::hwcap;

/// Implemented here only: no other module can make a type prove a tier.
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
mod sealed {
    pub(crate) trait Sealed {}
}

/// A value whose existence proves the target features of tier `T` usable:
/// `T` itself, a tier that implies `T`, or a [`Proof`] of either.
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) trait Proves<T>: sealed::Sealed + Copy {}

/// A proof of tier `T` that outlives the choice of tier, e.g. a narrower
/// tier kept by a wider one, whose own token may not exist in this build.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub(crate) struct Proof<T>(core::marker::PhantomData<T>);

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
impl<T> Proof<T> {
    pub(crate) const fn new(_: impl Proves<T>) -> Self {
        Self(core::marker::PhantomData)
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
impl<T> Clone for Proof<T> {
    fn clone(&self) -> Self {
        *self
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
impl<T> Copy for Proof<T> {}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
impl<T> sealed::Sealed for Proof<T> {}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
impl<T: Proves<U>, U> Proves<U> for Proof<T> {}

/// By reference: a token matched out of a borrow, which may be uninhabited
/// and so is never dereferenced.
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
impl<P: sealed::Sealed> sealed::Sealed for &P {}

#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
impl<P: Proves<T>, T> Proves<T> for &P {}

/// Declares every tier family, the public report of each in `crate::cpu`,
/// the [`kernel!`] macro that enters a tier's target features, and the test
/// of each tier's detection. `$d` is a `$`, which `kernel!`'s own
/// metavariables need.
macro_rules! families {
    ($d:tt $(
        $(#[$doc:meta])* $family:ident $report:ident $label:literal [$($detects:ident),+] {
            $(
                $(#[$tdoc:meta])*
                $tier:ident: $arch:ident [$($feature:tt),+] $name:literal $accel:ident
                    $(, implies($($lower:ident),+))?;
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

            impl $family {
                pub(crate) const fn backend(self) -> Backend {
                    match self {
                        $(Self::$tier(_) => Backend::new($name, Accel::$accel),)+
                        Self::$soft(_) => Backend::new($soft_name, Accel::Software),
                    }
                }

                /// Every tier this build and CPU can run, for tests.
                #[cfg(test)]
                #[allow(dead_code, reason = "ML-KEM and ML-DSA test their one tier directly")]
                pub(crate) fn available() -> std::vec::Vec<Self> {
                    [$($tier::get().map(Self::$tier),)+ $soft::get().map(Self::$soft)]
                        .into_iter()
                        .flatten()
                        .collect()
                }
            }

            family!(@tiers $family $soft []
                $({ $(#[$tdoc])* $tier $arch [$($feature),+] [$($($lower),+)?] })+);
        )+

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
        /// features, taking a proof of the tier (`Tier =>`), or of two
        /// tiers as a pair (`A + B =>`), as its first argument. The only
        /// `unsafe` between dispatch and the SIMD code is here.
        ///
        /// ```ignore
        /// cpu::kernel! { AesNi + Clmul =>
        ///     fn gcm(keys: &Keys, blocks: &mut [Block]) -> u128 { ... }
        /// }
        /// gcm((aes_token, clmul_token), &keys, blocks);
        /// ```
        #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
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
                    @fn $d features
                    (_: impl $crate::platform::cpu::Proves<$crate::platform::cpu::$d tier>)
                    $d($d item)*
                }
            };
            (@emit $d features:tt [$d a:ident, $d b:ident] $d($d item:tt)*) => {
                $crate::platform::cpu::kernel! {
                    @fn $d features
                    (_: (
                        impl $crate::platform::cpu::Proves<$crate::platform::cpu::$d a>,
                        impl $crate::platform::cpu::Proves<$crate::platform::cpu::$d b>,
                    ))
                    $d($d item)*
                }
            };
            (@fn [$d($d feature:literal),+] ($d($d proof:tt)*)
                $d(#[$d attr:meta])*
                $d vis:vis fn $d name:ident $d(<const $d n:ident: usize>)?
                ($d($d arg:ident: $d ty:ty),* $d(,)?) $d(-> $d ret:ty)?
                $d body:block
            ) => {
                $d(#[$d attr])*
                $d vis fn $d name $d(<const $d n: usize>)?(
                    $d($d proof)*,
                    $d($d arg: $d ty),*
                ) $d(-> $d ret)? {
                    $d(#[target_feature(enable = $d feature)])+
                    fn kernel $d(<const $d n: usize>)?($d($d arg: $d ty),*) $d(-> $d ret)? $d body

                    #[allow(unsafe_code, reason = "enters a function with a tier's target features")]
                    // SAFETY: the proof argument exists only where every feature
                    // of its tiers is enabled or detected, and those are the
                    // features enabled on `kernel`.
                    unsafe {
                        kernel($d($d arg),*)
                    }
                }
            };
            ($d first:ident $d(+ $d more:ident)* => $d($d item:tt)*) => {
                $crate::platform::cpu::kernel! {
                    [] $d first $d(+ $d more)* => [$d first $d(, $d more)*] $d($d item)*
                }
            };
        }

        #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
        pub(crate) use kernel;

        /// Each tier's detection against what its features need: see `verify`.
        #[cfg(kani)]
        mod proofs {
            $($(
                #[kani::proof]
                #[allow(non_snake_case, reason = "named after its tier")]
                fn $tier() {
                    super::verify::$arch(
                        0 $(| super::detect::feature_bit!($arch $feature))+,
                        &[$($feature),+],
                    );
                }
            )+)+
        }

        #[cfg(test)]
        mod tests {
            use super::*;

            /// Whether `std` detects `$feature` on `$arch`; false elsewhere.
            macro_rules! has {
                (x86 $d feature:tt) => {{
                    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
                    let on = std::arch::is_x86_feature_detected!($d feature);
                    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
                    let on = false;
                    on
                }};
                (arm $d feature:tt) => {{
                    #[cfg(target_arch = "aarch64")]
                    let on = std::arch::is_aarch64_feature_detected!($d feature);
                    #[cfg(not(target_arch = "aarch64"))]
                    let on = false;
                    on
                }};
                (x64 $d feature:tt) => { has!(x86 $d feature) };
                (a64 $d feature:tt) => { has!(arm $d feature) };
            }

            /// A tier detected here has every feature its kernels enable.
            #[test]
            fn tiers_have_their_features() {
                $($(
                    if $tier::get().is_some() {
                        $(assert!(has!($arch $feature), concat!(stringify!($tier), " without ", $feature));)+
                    }
                )+)+
            }
        }
    };
}

/// One family's tier tokens, `get` and fallback, for `families!`.
macro_rules! family {
    // `get` runs detection where one of the family's architectures does.
    (@get $family:ident [x86] { $($body:tt)* }) => {
        family!(@get $family (all(any(target_arch = "x86", target_arch = "x86_64"), not(glomar_static_dispatch))) { $($body)* });
    };
    (@get $family:ident [x86, arm] { $($body:tt)* }) => {
        family!(@get $family (any(all(any(target_arch = "x86", target_arch = "x86_64"), not(glomar_static_dispatch)), all(target_arch = "aarch64", any(target_os = "linux", target_os = "android"), not(glomar_static_dispatch)))) { $($body)* });
    };
    (@get $family:ident [x64, a64] { $($body:tt)* }) => {
        family!(@get $family (any(all(target_arch = "x86_64", unix, not(target_vendor = "apple"), target_pointer_width = "64", not(kani), not(glomar_static_dispatch)), all(target_arch = "aarch64", target_endian = "little", target_pointer_width = "64", any(target_os = "linux", target_os = "android"), not(kani), not(glomar_static_dispatch)))) { $($body)* });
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

    // Each architecture's runtime detection, when it is compiled in, and
    // what its target features are predicated on.
    (@tiers $family:ident $soft:ident [$($better:tt)*] { $(#[$doc:meta])* $tier:ident x86 $($spec:tt)* } $($rest:tt)*) => {
        family!(@tier $family $soft [$($better)*]
            (all(any(target_arch = "x86", target_arch = "x86_64"), not(glomar_static_dispatch)))
            (any(target_arch = "x86", target_arch = "x86_64"))
            { $(#[$doc])* $tier x86 $($spec)* } $($rest)*);
    };
    (@tiers $family:ident $soft:ident [$($better:tt)*] { $(#[$doc:meta])* $tier:ident arm $($spec:tt)* } $($rest:tt)*) => {
        family!(@tier $family $soft [$($better)*]
            (all(target_arch = "aarch64", any(target_os = "linux", target_os = "android"), not(glomar_static_dispatch)))
            (target_arch = "aarch64")
            { $(#[$doc])* $tier arm $($spec)* } $($rest)*);
    };
    // x86-64 and little-endian `AArch64` with 64-bit pointers on Unix other
    // than Apple's (ELF: Mach-O lacks the table relocations), but not under
    // Kani, which cannot run assembly: s2n-bignum's (System V and AAPCS64,
    // whose stack below the stack pointer holds nothing live).
    (@tiers $family:ident $soft:ident [$($better:tt)*] { $(#[$doc:meta])* $tier:ident x64 $($spec:tt)* } $($rest:tt)*) => {
        family!(@tier $family $soft [$($better)*]
            (all(target_arch = "x86_64", unix, not(target_vendor = "apple"), target_pointer_width = "64", not(kani), not(glomar_static_dispatch)))
            (all(target_arch = "x86_64", unix, not(target_vendor = "apple"), target_pointer_width = "64", not(kani)))
            { $(#[$doc])* $tier x64 $($spec)* } $($rest)*);
    };
    (@tiers $family:ident $soft:ident [$($better:tt)*] { $(#[$doc:meta])* $tier:ident a64 $($spec:tt)* } $($rest:tt)*) => {
        family!(@tier $family $soft [$($better)*]
            (all(target_arch = "aarch64", target_endian = "little", target_pointer_width = "64", any(target_os = "linux", target_os = "android"), not(kani), not(glomar_static_dispatch)))
            (all(target_arch = "aarch64", target_endian = "little", target_pointer_width = "64", unix, not(target_vendor = "apple"), not(kani)))
            { $(#[$doc])* $tier a64 $($spec)* } $($rest)*);
    };
    (@tier $family:ident $soft:ident [$($better:tt)*] ($($rt:tt)*) ($($arch:tt)*)
        { $(#[$doc:meta])* $tier:ident $arch_name:ident [$($feature:tt),+] [$($lower:ident),*] }
        $($rest:tt)*
    ) => {
        $(#[$doc])*
        #[cfg(all(not(any($($better)*)), any(all($($arch)*, $(target_feature = $feature),+), $($rt)*)))]
        #[derive(Clone, Copy)]
        pub(crate) struct $tier(());

        $(#[$doc])*
        #[cfg(not(all(not(any($($better)*)), any(all($($arch)*, $(target_feature = $feature),+), $($rt)*))))]
        #[derive(Clone, Copy)]
        pub(crate) struct $tier(pub(crate) core::convert::Infallible);

        impl $tier {
            #[cfg(all(not(any($($better)*)), $($rt)*))]
            pub(crate) fn get() -> Option<Self> {
                (cfg!(all($($arch)*, $(target_feature = $feature),+)) || detected(0 $(| detect::feature_bit!($arch_name $feature))+)).then_some(Self(()))
            }

            #[cfg(all(not(any($($better)*)), all($($arch)*, $(target_feature = $feature),+), not($($rt)*)))]
            pub(crate) const fn get() -> Option<Self> {
                Some(Self(()))
            }

            #[cfg(not(all(not(any($($better)*)), any(all($($arch)*, $(target_feature = $feature),+), $($rt)*))))]
            pub(crate) const fn get() -> Option<Self> {
                None
            }
        }

        impl $family {
            #[cfg(all(not(any($($better)*)), $($arch)*, $(target_feature = $feature),+))]
            const FLOOR: Self = Self::$tier($tier(()));
        }

        #[cfg($($arch)*)]
        const _: () = {
            impl sealed::Sealed for $tier {}
            impl Proves<$tier> for $tier {}
            $(impl Proves<$lower> for $tier {})*
        };

        #[cfg($($arch)*)]
        impl $tier {
            /// Calls each implied tier's: safe only if this tier enables
            /// all of their features, so each `implies` is checked here.
            $(#[target_feature(enable = $feature)])+
            #[allow(dead_code, reason = "compiled only to check `implies`")]
            fn implies() {
                $($lower::implies();)*
            }
        }

        family!(@tiers $family $soft [$($better)* all($($arch)*, $(target_feature = $feature),+),] $($rest)*);
    };

    (@tiers $family:ident $soft:ident [$($better:tt)*]) => {
        /// The portable implementation.
        #[cfg(not(any($($better)*)))]
        #[derive(Clone, Copy)]
        pub(crate) struct $soft(());

        /// The portable implementation.
        #[cfg(any($($better)*))]
        #[derive(Clone, Copy)]
        pub(crate) struct $soft(pub(crate) core::convert::Infallible);

        impl $soft {
            #[cfg(not(any($($better)*)))]
            pub(crate) const fn get() -> Option<Self> {
                Some(Self(()))
            }

            #[cfg(any($($better)*))]
            pub(crate) const fn get() -> Option<Self> {
                None
            }
        }

        impl $family {
            #[cfg(not(any($($better)*)))]
            const FLOOR: Self = Self::$soft($soft(()));
        }
    };
}

families!($
    /// AES, for every AES-based algorithm.
    AesTier aes "AES" [x86, arm] {
        /// VAES on 512-bit registers.
        Vaes512: x86 ["aes", "ssse3", "avx512f", "avx512bw", "vaes"] "VAES (512-bit)" Hardware,
            implies(Vaes256, AesNiAvx, AesNi);
        /// VAES on 256-bit registers.
        Vaes256: x86 ["aes", "ssse3", "avx2", "vaes"] "VAES (256-bit)" Hardware,
            implies(AesNiAvx, AesNi);
        /// AES-NI with AVX's three-operand encoding: no register copies
        /// for the destructive SSE forms.
        AesNiAvx: x86 ["aes", "ssse3", "avx"] "AES-NI (AVX)" Hardware, implies(AesNi);
        /// AES-NI, one 128-bit block per instruction, with SSSE3 (which every
        /// AES-NI CPU has) for byte shuffles.
        AesNi: x86 ["aes", "ssse3"] "AES-NI" Hardware;
        /// The Armv8 Cryptographic Extension: AESE, AESD, AESMC, AESIMC.
        ArmAes: arm ["aes"] "Armv8 AES" Hardware;
        // Bitsliced AES.
        _ => SoftAes "bitsliced";
    }

    /// GHASH and POLYVAL: the authenticators of AES-GCM and AES-GCM-SIV.
    ClmulTier ghash "GHASH/POLYVAL" [x86, arm] {
        /// VPCLMULQDQ on 512-bit registers.
        Vpclmul512: x86 ["pclmulqdq", "ssse3", "avx512f", "avx512bw", "vpclmulqdq"]
            "VPCLMULQDQ (512-bit)" Hardware, implies(Vpclmul256, Clmul);
        /// VPCLMULQDQ on 256-bit registers.
        Vpclmul256: x86 ["pclmulqdq", "ssse3", "avx2", "vpclmulqdq"]
            "VPCLMULQDQ (256-bit)" Hardware, implies(Clmul);
        /// PCLMULQDQ on 128-bit registers.
        Clmul: x86 ["pclmulqdq", "ssse3"] "PCLMULQDQ" Hardware;
        /// PMULL and PMULL2 (64 x 64-bit carry-less products).
        Pmull: arm ["aes"] "PMULL" Hardware;
        // Carry-less multiplication with integer multiplies.
        _ => SoftClmul "integer multiply";
    }

    /// `ChaCha20` and `XChaCha20`.
    ChaChaTier chacha20 "ChaCha20" [x86, arm] {
        /// Sixteen blocks in 512-bit registers.
        ChaChaAvx512: x86 ["avx512f", "avx512bw"] "AVX-512" Extension;
        /// Eight blocks in 256-bit registers.
        ChaChaAvx2: x86 ["avx2"] "AVX2" Extension;
        /// Four blocks in 128-bit registers, with PSHUFB for the byte rotations.
        ChaChaSsse3: x86 ["ssse3"] "SSSE3" Extension;
        /// Four blocks in 128-bit Advanced SIMD registers.
        ChaChaNeon: arm ["neon"] "Advanced SIMD" Extension;
        // One block at a time.
        _ => SoftChaCha "portable";
    }

    /// Poly1305.
    Poly1305Tier poly1305 "Poly1305" [x86] {
        /// Four blocks in 256-bit registers, in 26-bit limbs.
        Poly1305Avx2: x86 ["avx2"] "AVX2" Extension;
        // fiat-crypto's 64-bit arithmetic, one block at a time.
        _ => SoftPoly1305 "portable";
    }

    /// SHA-1.
    Sha1Tier sha1 "SHA-1" [x86, arm] {
        /// SHA-NI (SHA1RNDS4, SHA1NEXTE, SHA1MSG1, SHA1MSG2).
        Sha1Ni: x86 ["sha", "sse4.1"] "SHA-NI" Hardware;
        /// SHA1C, SHA1P, SHA1M, SHA1H, SHA1SU0, SHA1SU1.
        ArmSha1: arm ["sha2"] "Armv8 SHA-1" Hardware;
        // Portable compression.
        _ => SoftSha1 "portable";
    }

    /// SHA-224 and SHA-256.
    Sha256Tier sha256 "SHA-256" [x86, arm] {
        /// SHA-NI (SHA256RNDS2, SHA256MSG1, SHA256MSG2).
        ShaNi: x86 ["sha", "sse4.1"] "SHA-NI" Hardware;
        /// The message schedule of two blocks in AVX2 registers, the rounds
        /// with BMI2's RORX and BMI1's ANDN.
        Sha256Avx2: x86 ["avx2", "bmi1", "bmi2"] "AVX2 + BMI2" Extension;
        /// SHA256H, SHA256H2, SHA256SU0, SHA256SU1.
        ArmSha256: arm ["sha2"] "Armv8 SHA-256" Hardware;
        // Portable compression.
        _ => SoftSha256 "portable";
    }

    /// SHA-384, SHA-512 and SHA-512/256.
    Sha512Tier sha512 "SHA-512" [x86, arm] {
        /// As `Sha256Avx2`.
        Sha512Avx2: x86 ["avx2", "bmi1", "bmi2"] "AVX2 + BMI2" Extension;
        /// `FEAT_SHA512`: SHA512H, SHA512H2, SHA512SU0, SHA512SU1.
        ArmSha512: arm ["sha3"] "Armv8 SHA-512" Hardware;
        // Portable compression.
        _ => SoftSha512 "portable";
    }

    /// SM3.
    Sm3Tier sm3 "SM3" [x86, arm] {
        /// The portable rounds with BMI2's RORX and BMI1's ANDN.
        Sm3Bmi2: x86 ["bmi1", "bmi2"] "BMI2" Extension;
        /// SM3SS1, SM3TT1A/B, SM3TT2A/B, SM3PARTW1/2.
        ArmSm3: arm ["sm4"] "Armv8 SM3" Hardware;
        // Portable compression.
        _ => SoftSm3 "portable";
    }

    /// SM4: the S-box is AES's inversion between two affine maps, so the
    /// AES and GFNI instructions compute it.
    Sm4Tier sm4 "SM4" [x86, arm] {
        /// Sixteen blocks in 512-bit registers, the S-box as two GF2P8AFFINE.
        Sm4Gfni512: x86 ["gfni", "avx512f", "avx512bw"] "GFNI (512-bit)" Hardware,
            implies(Sm4Gfni256);
        /// Eight blocks in 256-bit registers, the S-box as two GF2P8AFFINE.
        Sm4Gfni256: x86 ["gfni", "avx2"] "GFNI (256-bit)" Hardware;
        /// Eight blocks in 256-bit registers, the S-box through VAES's
        /// AESENCLAST.
        Sm4VaesAvx2: x86 ["aes", "avx2", "vaes"] "VAES (256-bit)" Hardware,
            implies(Sm4AesNiAvx2, Sm4AesNi);
        /// Eight blocks in 256-bit registers, the S-box through AESENCLAST
        /// on each half.
        Sm4AesNiAvx2: x86 ["aes", "avx2"] "AES-NI + AVX2" Hardware, implies(Sm4AesNi);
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

    /// `BLAKE2b`, `BLAKE2s`, and Argon2's compression `G`.
    Blake2Tier blake2 "BLAKE2, Argon2" [x86] {
        /// A `BLAKE2b` state, or two rows or columns of an Argon2 block, a
        /// row per 256-bit register; a `BLAKE2s` state a row per 128-bit
        /// one.
        Blake2Avx2: x86 ["avx2"] "AVX2" Extension;
        // Portable rounds.
        _ => SoftBlake2 "portable";
    }

    /// Keccak-f\[1600\], one state at a time: SHA-3, SHAKE, cSHAKE and KMAC.
    KeccakScalarTier sha3 "SHA-3" [x86] {
        /// ANDN for χ's `!a & b`.
        KeccakBmi1: x86 ["bmi1"] "BMI1" Extension;
        _ => SoftKeccakScalar "portable";
    }

    /// Keccak-f\[1600\], several states at once: the batched hashing inside
    /// ML-KEM, ML-DSA and SLH-DSA, and the parallel XOFs.
    KeccakTier keccak_parallel "Keccak (parallel)" [x86, arm] {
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
    MlKemTier ml_kem "ML-KEM" [x86] {
        /// A row of sixteen 16-bit coefficients per 256-bit register.
        MlKemAvx2: x86 ["avx2"] "AVX2" Extension;
        // Portable rows, which LLVM vectorises.
        _ => SoftMlKem "portable";
    }

    /// ML-DSA's polynomial arithmetic.
    MlDsaTier ml_dsa "ML-DSA" [x86] {
        /// A row of eight 32-bit coefficients per 256-bit register.
        MlDsaAvx2: x86 ["avx2"] "AVX2" Extension;
        // Portable coefficients.
        _ => SoftMlDsa "portable";
    }

    /// NTRU Prime's polynomial products and inversions.
    NtruPrimeTier ntru_prime "NTRU Prime" [x86] {
        /// Sixteen 16-bit coefficients, or eight 32-bit sums, per 256-bit
        /// register.
        NtruPrimeAvx2: x86 ["avx2"] "AVX2" Extension;
        // Portable coefficients.
        _ => SoftNtruPrime "portable";
    }

    /// Scalar multiplication on P-256, P-384, P-521, X25519 and Ed25519.
    ///
    /// ECDH, ECDSA signing and key generation on the NIST curves, X25519
    /// agreement and key generation, and Ed25519 signing, key generation and
    /// verification: s2n-bignum's assembly, whose machine code is proven
    /// correct, constant time and memory safe (`platform::asm::s2n`).
    CurveTier curves "P-256, P-384, P-521, X25519, Ed25519" [x64, a64] {
        /// MULX and ADCX/ADOX.
        S2nAdx: x64 ["bmi2", "adx"] "s2n-bignum (BMI2 + ADX)" Extension;
        S2nArm: a64 ["neon"] "s2n-bignum" Extension;
        // fiat-crypto's field arithmetic.
        _ => FiatCurve "fiat-crypto";
    }
);

/// The widest x86 vector registers any tier may have written, for
/// [`crate::platform::asm::clear_vector_registers`] to clear.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub(crate) enum VectorRegisters {
    Sse,
    Avx,
    /// AVX-512F without VL (Xeon Phi, or a VM that hides VL).
    Avx512,
    Avx512Vl,
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub(crate) fn vector_registers() -> VectorRegisters {
    #[cfg(not(glomar_static_dispatch))]
    let has = detected;
    #[cfg(glomar_static_dispatch)]
    let has = |_: u32| false;
    let f = detect::feature_bit!(x86 "avx512f");
    let vl = f | detect::feature_bit!(x86 "avx512vl");
    if cfg!(all(target_feature = "avx512f", target_feature = "avx512vl")) || has(vl) {
        VectorRegisters::Avx512Vl
    } else if cfg!(target_feature = "avx512f") || has(f) {
        VectorRegisters::Avx512
    } else if cfg!(target_feature = "avx") || has(detect::feature_bit!(x86 "avx")) {
        VectorRegisters::Avx
    } else {
        VectorRegisters::Sse
    }
}
