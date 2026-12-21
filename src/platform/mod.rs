//! What every algorithm stands on: CPU dispatch, constant-time selection,
//! wiping, and the SIMD loads and stores. All of the library's `unsafe` is
//! here (`tools/allow/unsafe.allow` lists each site).

pub(crate) mod array;
pub(crate) mod asm;
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")
))]
mod auxv;
pub(crate) mod buffer;
pub(crate) mod cpu;
pub(crate) mod ct;
pub(crate) mod dit;
pub(crate) mod hex;
#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_feature = "neon"
))]
pub(crate) mod neon;
#[cfg(target_feature = "sse2")]
pub(crate) mod simd;
#[cfg(all(
    target_arch = "wasm32",
    any(target_feature = "simd128", feature = "wasm-simd")
))]
pub(crate) mod simd128;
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
