//! s2n-bignum (<https://github.com/awslabs/s2n-bignum>, Apache-2.0 OR ISC OR
//! MIT-0): the machine code its HOL Light proofs are about, linked as is.
//!
//! Its correctness theorem proves each function's result. Its
//! `_SUBROUTINE_SAFE` theorem proves, for every input, that the trace of
//! instructions and memory addresses is a function of the arguments' and the
//! stack's addresses alone, constant time given the instructions'
//! data-independent timing (Intel's DOIT list, Arm's DIT), and that every
//! access lies within the arguments and the frame below the stack pointer,
//! of which only the output and the frame are written. `tools/s2n-asm.py`
//! takes the bytes from the proof and refuses a theorem not in that form;
//! `tools/gate asm-audit` checks that the binary holds them unchanged.
//!
//! A function reading a constant table addresses it through relocations,
//! which its theorem quantifies over: the table is a private static of the
//! bytes the proof is about, and the linker fills in its distance, refusing
//! one out of the instruction's range, as the theorem's bounds require.
//!
//! [`S2n`] is the only way in. Callers take fiat-crypto's code where
//! [`CurveTier::s2n`] is `None`; on a target that links neither tier, `S2n` is
//! uninhabited and that is the only path left.
//!
//! What the theorems assume, the binding provides:
//!
//! - A System V x86-64 or AAPCS64 call, which `extern "C"` is on the ELF
//!   targets these link on (the `x64` and `a64` architectures of
//!   `platform::cpu`, whose predicates the tiers' types and this code
//!   share).
//! - Arguments of the sizes the proof bounds: references to arrays, checked
//!   at compile time against the `.bounds` it extracts.
//! - An output apart from the inputs, the code, the stack and the table: a
//!   fresh local behind `&mut`.
//! - A frame below the stack pointer holding nothing live, and mapped. Rust
//!   keeps nothing live there, but a frame wider than a guard page could
//!   step over it: the stack is first stepped down to the proof's bound a
//!   page at a time, with a store on each, as a stack probe does
//!   ([`super::wipe_stack`]). A bound under 2 KiB is not: with the caller's
//!   own small frame, which it has written, it lies within a page of what
//!   is mapped, so it reaches a guard page rather than passing it, as an
//!   unprobed Rust frame does.
//! - The CPU features the code uses: the tier's token.

use crate::platform::cpu::{CurveTier, Never, S2nAdx, S2nArm};

/// s2n-bignum's code on this CPU: the token of [`CurveTier`]'s x86-64 or
/// `AArch64` tier, whichever this target has.
#[derive(Clone, Copy)]
pub(crate) enum S2n {
    Adx(S2nAdx),
    Arm(S2nArm),
}

/// [`S2n`]'s x86-64 tier, for the functions without an `AArch64` proof.
#[derive(Clone, Copy)]
pub(crate) struct X64Only(S2nAdx);

impl CurveTier {
    /// The token, where this tier is s2n-bignum's.
    pub(crate) const fn s2n(self) -> Option<S2n> {
        match self {
            Self::S2nAdx(t) => Some(S2n::Adx(t)),
            Self::S2nArm(t) => Some(S2n::Arm(t)),
            Self::FiatCurve(_) => None,
        }
    }
}

impl S2n {
    pub(crate) const fn x64_only(self) -> Option<X64Only> {
        match self {
            Self::Adx(t) => Some(X64Only(t)),
            Self::Arm(_) => None,
        }
    }
}

/// Links each s2n-bignum function, named for x86-64 (with BMI2 and ADX) and
/// for `AArch64` after `=`, as an [`S2n`] method returning the output, its
/// first argument. `TABLE` after them is the constant table its code
/// addresses as `{TABLE}`. Those after `x86_64 only:` are [`X64Only`]
/// methods.
macro_rules! proven {
    ($(
        $(#[$doc:meta])*
        fn $name:ident($($arg:ident: &$ty:ty),+) -> $out:ty = $x86:ident, $arm:ident $(, $table:ident)?;
    )+
    x86_64 only: $(
        $(#[$x_doc:meta])*
        fn $x_name:ident($($x_arg:ident: &$x_ty:ty),+) -> $x_out:ty = $x_file:ident;
    )+) => {
        /// The functions on a tier's token: linked for the tier this target
        /// has, uninhabited for the other.
        trait Proven: Copy {
            $(fn $name(self, $($arg: &$ty),+) -> $out;)+
        }

        /// As [`Proven`], for [`X64Only`].
        trait ProvenX64: Copy {
            $(fn $x_name(self, $($x_arg: &$x_ty),+) -> $x_out;)+
        }

        impl Proven for Never {
            $(fn $name(self, $(_: &$ty),+) -> $out {
                match self.0 {}
            })+
        }

        impl ProvenX64 for Never {
            $(fn $x_name(self, $(_: &$x_ty),+) -> $x_out {
                match self.0 {}
            })+
        }

        impl X64Only {
            $(
                $(#[$x_doc])*
                pub(crate) fn $x_name(self, $($x_arg: &$x_ty),+) -> $x_out {
                    self.0.$x_name($($x_arg),+)
                }
            )+
        }

        impl S2n {
            $(
                $(#[$doc])*
                pub(crate) fn $name(self, $($arg: &$ty),+) -> $out {
                    match self {
                        Self::Adx(t) => t.$name($($arg),+),
                        Self::Arm(t) => t.$name($($arg),+),
                    }
                }
            )+
        }

        crate::platform::cpu::arch!(x64 => proven! { @tier Proven S2nAdx "x86_64" }
            $($name($($arg: $ty),+) -> $out = $x86 $(, $table)?;)+);
        crate::platform::cpu::arch!(x64 => proven! { @tier ProvenX64 S2nAdx "x86_64" }
            $($x_name($($x_arg: $x_ty),+) -> $x_out = $x_file;)+);
        crate::platform::cpu::arch!(a64 => proven! { @tier Proven S2nArm "aarch64" }
            $($name($($arg: $ty),+) -> $out = $arm $(, $table)?;)+);
    };
    // Each module is named after its vendored file, which asm-audit finds it by.
    (@tier $trait:ident $tier:ident $dir:literal $cfg:tt $(
        $name:ident($($arg:ident: $ty:ty),+) -> $out:ty = $file:ident $(, $table:ident)?;
    )+) => {
        $(
            #[cfg $cfg]
            mod $file {
                $(
                    static $table: [u64; include!(concat!(
                        "../../../vendor/s2n-bignum/", $dir, "/", stringify!($file), ".bounds"
                    )).2 >> 3] = include!(concat!(
                        "../../../vendor/s2n-bignum/", $dir, "/", stringify!($file), ".table"
                    ));
                )?

                #[allow(unsafe_code, reason = "s2n-bignum's proven machine code")]
                // Sound given the module documentation's assumptions, which
                // its one caller, `Proven` below, provides.
                #[unsafe(naked)]
                pub(super) extern "C" fn proven(_: &mut $out, $(_: &$ty),+) {
                    core::arch::naked_asm!(
                        include_str!(concat!(
                            "../../../vendor/s2n-bignum/", $dir, "/", stringify!($file), ".s"
                        )),
                        $($table = sym $table,)?
                    );
                }
            }
        )+

        #[cfg $cfg]
        impl $trait for $tier {
            $(fn $name(self, $($arg: &$ty),+) -> $out {
                const SIZES: &[usize] = &include!(concat!(
                    "../../../vendor/s2n-bignum/", $dir, "/", stringify!($file), ".bounds"
                )).0;
                const STACK: usize = include!(concat!(
                    "../../../vendor/s2n-bignum/", $dir, "/", stringify!($file), ".bounds"
                )).1;
                const { assert!(same(&[size_of::<$out>(), $(size_of::<$ty>()),+], SIZES)) };
                // Under 2 KiB, the rest of a page is left for this frame.
                if STACK >= 2048 {
                    // A page past the bound, for this frame's own call.
                    super::wipe_stack(super::stack_pointer!().wrapping_sub(STACK.wrapping_add(4096)));
                }
                let mut out = <$out>::default();
                $file::proven(&mut out, $($arg),+);
                out
            })+
        }
    };
}

#[allow(
    dead_code,
    reason = "the size check, on the targets s2n-bignum links on"
)]
const fn same(declared: &[usize], proven: &[usize]) -> bool {
    match (declared, proven) {
        ([d, declared @ ..], [p, proven @ ..]) => *d == *p && same(declared, proven),
        ([], []) => true,
        _ => false,
    }
}

proven! {
    /// `[scalar]point` on P-256, Jacobian coordinates in Montgomery form
    /// (`R = 2^256`), each below `p`; any scalar, any point (the identity
    /// has `Z = 0`).
    fn p256_montjscalarmul(scalar: &[u64; 4], point: &[[u64; 4]; 3]) -> [[u64; 4]; 3]
        = p256_montjscalarmul, p256_montjscalarmul;
    /// [`Self::p256_montjscalarmul`] on P-384 (`R = 2^384`).
    fn p384_montjscalarmul(scalar: &[u64; 6], point: &[[u64; 6]; 3]) -> [[u64; 6]; 3]
        = p384_montjscalarmul, p384_montjscalarmul;
    /// [`Self::p256_montjscalarmul`] on P-521, the coordinates not in
    /// Montgomery form.
    fn p521_jscalarmul(scalar: &[u64; 9], point: &[[u64; 9]; 3]) -> [[u64; 9]; 3]
        = p521_jscalarmul, p521_jscalarmul;
    /// RFC 7748 §5's X25519, clamping included, of any scalar and `u`. The
    /// x86-64 code takes little-endian words, the same bytes on this
    /// little-endian target.
    fn x25519(scalar: &[u8; 32], point: &[u8; 32]) -> [u8; 32]
        = curve25519_x25519, curve25519_x25519_byte;
    /// [`Self::x25519`] of the base point `u = 9`.
    fn x25519_base(scalar: &[u8; 32]) -> [u8; 32]
        = curve25519_x25519base, curve25519_x25519base_byte, TABLE;
    /// `[scalar]B` on edwards25519 for any 256-bit little-endian scalar, as
    /// the affine `(x, y)`, each below `p`.
    fn ed25519_base(scalar: &[u8; 32]) -> [[u8; 32]; 2]
        = edwards25519_scalarmulbase, edwards25519_scalarmulbase, TABLE;
    /// `[scalar]point + [base_scalar]B` on edwards25519, in the coordinates
    /// of [`Self::ed25519_base`], for a `point` on the curve (else any
    /// output).
    fn ed25519_double_base(scalar: &[u8; 32], point: &[[u8; 32]; 2], base_scalar: &[u8; 32])
        -> [[u8; 32]; 2] = edwards25519_scalarmuldouble, edwards25519_scalarmuldouble, TABLE;
    /// `x^-1` modulo P-256's `p` in Montgomery form (`x z = R^2`), for any
    /// `x`; zero if `p` divides `x`.
    fn p256_montinv(x: &[u64; 4]) -> [u64; 4] = bignum_montinv_p256, bignum_montinv_p256;
    /// [`Self::p256_montinv`] modulo P-384's `p`.
    fn p384_montinv(x: &[u64; 6]) -> [u64; 6] = bignum_montinv_p384, bignum_montinv_p384;
    /// [`Self::p256_montinv`] modulo P-521's `p`, not in Montgomery form
    /// (`x z = 1`).
    fn p521_inv(x: &[u64; 9]) -> [u64; 9] = bignum_inv_p521, bignum_inv_p521;
    /// `p + q` on P-256, in the coordinates of [`Self::p256_montjscalarmul`]:
    /// right unless `p` and `q` are the same point other than the identity.
    fn p256_montjadd(p: &[[u64; 4]; 3], q: &[[u64; 4]; 3]) -> [[u64; 4]; 3]
        = p256_montjadd, p256_montjadd_alt;
    /// `[2]p` on P-256, for any `p`.
    fn p256_montjdouble(p: &[[u64; 4]; 3]) -> [[u64; 4]; 3] = p256_montjdouble, p256_montjdouble_alt;
    /// [`Self::p256_montjadd`] on P-384.
    fn p384_montjadd(p: &[[u64; 6]; 3], q: &[[u64; 6]; 3]) -> [[u64; 6]; 3]
        = p384_montjadd, p384_montjadd_alt;
    /// [`Self::p256_montjdouble`] on P-384.
    fn p384_montjdouble(p: &[[u64; 6]; 3]) -> [[u64; 6]; 3] = p384_montjdouble, p384_montjdouble_alt;
    x86_64 only:
    /// [`S2n::p256_montjadd`] on P-521, the coordinates not in Montgomery
    /// form.
    fn p521_jadd(p: &[[u64; 9]; 3], q: &[[u64; 9]; 3]) -> [[u64; 9]; 3] = p521_jadd;
    /// [`S2n::p256_montjdouble`] on P-521, as [`Self::p521_jadd`].
    fn p521_jdouble(p: &[[u64; 9]; 3]) -> [[u64; 9]; 3] = p521_jdouble;
}
