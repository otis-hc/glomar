//! What every algorithm stands on: CPU dispatch, constant-time selection,
//! wiping, and the SIMD loads and stores.

pub(crate) mod buffer;
pub(crate) mod cpu;
pub(crate) mod ct;
pub(crate) mod dit;
pub(crate) mod hex;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub(crate) mod simd;
pub(crate) mod zeroize;
