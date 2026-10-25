//! AWS's s2n-bignum (<https://github.com/awslabs/s2n-bignum>): assembly with
//! machine-checked HOL Light proofs that each function's object code computes
//! its specification for every input.
//!
//! `tools/vendor.sh` preprocesses the upstream sources into
//! `vendor/s2n-bignum/`; [`link_asm!`] assembles them with `global_asm!`. Linked on
//! x86-64 and `AArch64` Linux, outside Miri; everywhere else, and under Miri,
//! the Rust implementations run instead (see `s2n_bignum_or!`).
//!
//! Only functions proven memory safe (an `_SUBROUTINE_SAFE` theorem, which
//! also proves constant time) are linked; `tools/vendor.sh` refuses others.
//! P-256 is absent for that reason: `p256_scalarmul` has no such proof, and
//! the Montgomery conversions `p256_montjscalarmul` needs lack it on `AArch64`
//! and in x86-64's `_alt` forms.
//!
//! To add a function: list it in `tools/vendor.sh`, then in a [`link_asm!`] in
//! the module for its algorithm.

pub(crate) mod curve25519;
#[cfg_attr(not(test), expect(dead_code, reason = "no P-384 API yet"))]
pub(crate) mod p384;
#[cfg_attr(not(test), expect(dead_code, reason = "no P-521 API yet"))]
pub(crate) mod p521;

/// An affine point `(x, y)` as little-endian 64-bit words.
pub(crate) type Affine<const N: usize> = [[u64; N]; 2];

/// Assembles s2n-bignum functions and wraps each in a safe function of the
/// same name that returns the output (s2n-bignum's first argument).
///
/// `alt fn` also assembles the function's `_alt` form, which x86-64 runs
/// when the CPU lacks BMI2 or ADX.
///
/// Attributes, such as a `#[cfg]` for a function vendored for one
/// architecture only, apply to everything generated for it.
///
/// The proofs assume buffers of the declared sizes, an output that overlaps
/// no input, and no buffer on the stack below the stack pointer. References
/// to fixed-size arrays and a fresh local output guarantee all three.
macro_rules! link_asm {
    () => {};
    (
        $(#[$attr:meta])*
        alt fn $name:ident($($arg:ident: $ty:ty),* $(,)?) -> $out:ty; $($rest:tt)*
    ) => {
        link_asm!(@fn [$(#[$attr])*] $name($($arg: $ty),*) -> $out, ["", "_alt"] {
            #[cfg(target_arch = "x86_64")]
            if crate::platform::cpu::Adx::get().is_none() {
                #[allow(unsafe_code, reason = "declares s2n-bignum's assembly")]
                unsafe extern "C" {
                    #[link_name = concat!("tachyon_", stringify!($name), "_alt")]
                    safe fn alt(out: &mut $out, $($arg: $ty),*);
                }
                let mut out = <$out>::default();
                alt(&mut out, $($arg),*);
                return out;
            }
        });
        link_asm!($($rest)*);
    };
    (
        $(#[$attr:meta])*
        fn $name:ident($($arg:ident: $ty:ty),* $(,)?) -> $out:ty; $($rest:tt)*
    ) => {
        link_asm!(@fn [$(#[$attr])*] $name($($arg: $ty),*) -> $out, [""] {});
        link_asm!($($rest)*);
    };
    (
        @fn [$($attr:tt)*] $name:ident($($arg:ident: $ty:ty),*) -> $out:ty,
        [$($x86:literal),+] { $($alt:tt)* }
    ) => {
        // `global_asm!` goes in an item that can carry the lint attribute.
        $($attr)*
        #[allow(unsafe_code, reason = "s2n-bignum's proven assembly")]
        mod $name {
            $(
                #[cfg(target_arch = "x86_64")]
                core::arch::global_asm!(
                    include_str!(concat!(
                        "../../vendor/s2n-bignum/x86_64/", stringify!($name), $x86, ".s"
                    )),
                    options(raw)
                );
            )+
            #[cfg(target_arch = "aarch64")]
            core::arch::global_asm!(
                include_str!(concat!("../../vendor/s2n-bignum/aarch64/", stringify!($name), ".s")),
                options(raw)
            );
        }

        $($attr)*
        fn $name($($arg: $ty),*) -> $out {
            #[allow(unsafe_code, reason = "declares s2n-bignum's assembly")]
            unsafe extern "C" {
                #[link_name = concat!("tachyon_", stringify!($name))]
                safe fn asm(out: &mut $out, $($arg: $ty),*);
            }
            $($alt)*
            let mut out = <$out>::default();
            asm(&mut out, $($arg),*);
            out
        }
    };
}
use link_asm;

#[cfg(test)]
mod tests;
