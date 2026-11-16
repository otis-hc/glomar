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
//! `tools/asm-audit` checks that the binary holds them unchanged.
//!
//! A function reading a constant table addresses it through relocations,
//! which its theorem quantifies over: the table is a private static of the
//! bytes the proof is about, and the linker fills in its distance, refusing
//! one out of the instruction's range, as the theorem's bounds require.
//!
//! What the theorems assume, the binding provides:
//!
//! - A System V x86-64 or AAPCS64 call, which `extern "C"` is on the ELF
//!   targets these link on ([`CurveTier`](crate::platform::cpu::CurveTier)).
//! - Arguments of the sizes the proof bounds: references to arrays, checked
//!   at compile time against the `.bounds` it extracts.
//! - An output apart from the inputs, the code, the stack and the table: a
//!   fresh local behind `&mut`.
//! - A frame below the stack pointer holding nothing live, and mapped. Rust
//!   keeps nothing live there, but a frame wider than a guard page could
//!   step over it: the stack is first stepped down to the proof's bound a
//!   page at a time, with a store on each, as a stack probe does
//!   ([`super::wipe_stack`]).
//! - The CPU features the code uses: a tier token.

/// Links each s2n-bignum function, named for x86-64 (with BMI2 and ADX) and
/// for `AArch64` after `=`, behind a safe function taking its tier and
/// returning the output, its first argument. `TABLE` after them is the
/// constant table its code addresses as `{TABLE}`.
macro_rules! proven {
    ($(
        $(#[$doc:meta])*
        fn $name:ident($($arg:ident: &$ty:ty),+) -> $out:ty = $x86:ident, $arm:ident $(, $table:ident)?;
    )+) => {$(
        proven!(@arch S2nAdx "x86_64" $x86
            (all(
                target_arch = "x86_64",
                unix,
                not(target_vendor = "apple"),
                target_pointer_width = "64",
                not(kani)
            ))
            $(#[$doc])* $name($($arg: $ty),+) -> $out $(, $table)?);
        proven!(@arch S2nArm "aarch64" $arm
            (all(
                target_arch = "aarch64",
                target_endian = "little",
                target_pointer_width = "64",
                unix,
                not(target_vendor = "apple"),
                not(kani)
            ))
            $(#[$doc])* $name($($arg: $ty),+) -> $out $(, $table)?);
    )+};
    // The module is named after the vendored file, which asm-audit finds by it.
    (@arch $tier:ident $dir:literal $file:ident ($($cfg:tt)*)
        $(#[$doc:meta])* $name:ident($($arg:ident: $ty:ty),+) -> $out:ty $(, $table:ident)?
    ) => {
        #[cfg($($cfg)*)]
        mod $file {
            $(
                static $table: [u64; include!(concat!(
                    "../../../vendor/s2n-bignum/", $dir, "/", stringify!($file), ".bounds"
                )).2 >> 3] = include!(concat!(
                    "../../../vendor/s2n-bignum/", $dir, "/", stringify!($file), ".table"
                ));
            )?

            #[allow(unsafe_code, reason = "s2n-bignum's proven machine code")]
            // Sound given the module documentation's assumptions, which the
            // one caller below provides.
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

        $(#[$doc])*
        #[cfg($($cfg)*)]
        pub(crate) fn $name(
            _: impl crate::platform::cpu::Proves<crate::platform::cpu::$tier>,
            $($arg: &$ty),+
        ) -> $out {
            const SIZES: &[usize] = &include!(concat!(
                "../../../vendor/s2n-bignum/", $dir, "/", stringify!($file), ".bounds"
            )).0;
            const STACK: usize = include!(concat!(
                "../../../vendor/s2n-bignum/", $dir, "/", stringify!($file), ".bounds"
            )).1;
            const { assert!(same(&[size_of::<$out>(), $(size_of::<$ty>()),+], SIZES)) };
            // A page past the bound, for this frame's own call.
            super::wipe_stack(super::stack_pointer!().wrapping_sub(STACK.wrapping_add(4096)));
            let mut out = <$out>::default();
            $file::proven(&mut out, $($arg),+);
            out
        }
    };
}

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
    /// [`p256_montjscalarmul()`] on P-384 (`R = 2^384`).
    fn p384_montjscalarmul(scalar: &[u64; 6], point: &[[u64; 6]; 3]) -> [[u64; 6]; 3]
        = p384_montjscalarmul, p384_montjscalarmul;
    /// [`p256_montjscalarmul()`] on P-521, the coordinates not in Montgomery
    /// form.
    fn p521_jscalarmul(scalar: &[u64; 9], point: &[[u64; 9]; 3]) -> [[u64; 9]; 3]
        = p521_jscalarmul, p521_jscalarmul;
    /// RFC 7748 §5's X25519, clamping included, of any scalar and `u`. The
    /// x86-64 code takes little-endian words, the same bytes on this
    /// little-endian target.
    fn x25519(scalar: &[u8; 32], point: &[u8; 32]) -> [u8; 32]
        = curve25519_x25519, curve25519_x25519_byte;
    /// [`x25519`] of the base point `u = 9`.
    fn x25519_base(scalar: &[u8; 32]) -> [u8; 32]
        = curve25519_x25519base, curve25519_x25519base_byte, TABLE;
    /// `[scalar]B` on edwards25519 for any 256-bit little-endian scalar, as
    /// the affine `(x, y)`, each below `p`.
    fn ed25519_base(scalar: &[u8; 32]) -> [[u8; 32]; 2]
        = edwards25519_scalarmulbase, edwards25519_scalarmulbase, TABLE;
    /// `[scalar]point + [base_scalar]B` on edwards25519, in the coordinates
    /// of [`ed25519_base`], for a `point` on the curve (else any output).
    fn ed25519_double_base(scalar: &[u8; 32], point: &[[u8; 32]; 2], base_scalar: &[u8; 32])
        -> [[u8; 32]; 2] = edwards25519_scalarmuldouble, edwards25519_scalarmuldouble, TABLE;
}
