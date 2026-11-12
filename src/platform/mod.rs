//! What every algorithm stands on: CPU dispatch, constant-time selection,
//! wiping, and the SIMD loads and stores.

pub(crate) mod array;
#[cfg(all(target_arch = "aarch64", miri))]
pub(crate) mod asl;
mod barrier;
pub(crate) mod buffer;
pub(crate) mod cpu;
pub(crate) mod ct;
pub(crate) mod dit;
pub(crate) mod hex;
#[cfg(target_arch = "aarch64")]
pub(crate) mod neon;
pub(crate) mod registers;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub(crate) mod simd;
pub(crate) mod stack;
#[cfg(all(glomar_audit, any(target_arch = "x86_64", target_arch = "aarch64")))]
pub(crate) mod valgrind;
pub(crate) mod zeroize;

/// Runs `$body` once per literal with `$i` bound to it: a loop whose index
/// is a constant in each copy, so that table reads and `match`es on it fold
/// away (and leave no jump table for asm-audit to follow).
macro_rules! unroll {
    ($i:ident in [$($n:literal),+] $body:block) => {
        $({
            let $i: usize = $n;
            $body
        })+
    };
}
pub(crate) use unroll;
