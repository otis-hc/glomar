//! Pure-Rust, constant-time cryptography with a [`ring`]-compatible API.
//!
//! Module paths and types mirror `ring` 0.17 and `aws-lc-rs` 1.x, so existing
//! code can switch with a dependency rename:
//!
//! ```toml
//! ring = { package = "tachyon-crypto", version = "0.0.1" }
//! ```
//!
//! **Status: unaudited.** See `SECURITY.md` for what is and is not
//! guaranteed.
//!
//! [`ring`]: https://docs.rs/ring

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn, elided_lifetimes_in_paths)]
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        reason = "tests report failure by panicking"
    )
)]

#[cfg(test)]
extern crate std;

pub mod aead;
pub mod agreement;
pub mod cipher;
pub mod cmac;
pub mod digest;
pub mod error;
pub mod iv;
pub mod key_wrap;
pub mod pkcs8;
pub mod rand;
pub mod signature;

mod aes;
mod cpu;
mod ct;
mod curve25519;
mod hex;
mod polyval;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
mod simd;
mod zeroize;

#[cfg(tachyon_audit)]
pub mod audit;
#[cfg(fuzzing)]
pub mod fuzzing;
#[cfg(test)]
mod test_vectors;
