//! Constant-time cryptography in Rust, with formally verified assembly for
//! elliptic curves, and a [`ring`]-compatible API.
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

#[cfg(any(test, feature = "std"))]
extern crate std;

/// `$asm` where s2n-bignum's assembly is linked (x86-64 and `AArch64` Linux,
/// outside Miri), else `$rust`. `$rust` compiles on every target, so tests
/// can compare the two.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    any(target_os = "linux", target_os = "android"),
    not(miri)
))]
macro_rules! s2n_bignum_or {
    ($asm:expr, $rust:expr $(,)?) => {
        if true { $asm } else { $rust }
    };
}
#[cfg(not(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    any(target_os = "linux", target_os = "android"),
    not(miri)
)))]
macro_rules! s2n_bignum_or {
    ($asm:expr, $rust:expr $(,)?) => {
        $rust
    };
}

// The public API: `ring` / `aws-lc-rs` compatible facades.
pub mod aead;
pub mod agreement;
pub mod chacha;
pub mod cipher;
pub mod cmac;
pub mod constant_time;
pub mod cpu;
pub mod digest;
pub mod encoding;
pub mod error;
pub mod gmac;
pub mod hkdf;
pub mod hmac;
pub mod hpke;
pub mod io;
pub mod iv;
pub mod kdf;
pub mod kem;
pub mod key_wrap;
pub mod kmac;
pub mod pbkdf2;
pub mod pkcs8;
pub mod poly1305;
pub mod rand;
pub mod rsa;
pub mod signature;
pub mod tls_prf;

// The primitives behind them.
mod aes;
mod bignum;
mod bits;
mod block;
mod curve25519;
mod curve448;
mod der;
mod fiat;
mod field;
mod keccak;
mod mldsa;
mod mlkem;
mod modes;
mod platform;
mod polyval;
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    any(target_os = "linux", target_os = "android"),
    not(miri)
))]
mod s2n_bignum;
mod sha1;
mod sha2;
mod slhdsa;
mod weierstrass;

/// Does nothing: tachyon needs no initialization. As in `aws-lc-rs`.
pub const fn init() {}

/// Whether tachyon runs as a FIPS-validated module: it never does. As in
/// `aws-lc-rs`.
///
/// # Errors
///
/// Always, as tachyon has no FIPS validation.
pub const fn try_fips_mode() -> Result<(), &'static str> {
    Err("FIPS mode not enabled!")
}

#[cfg(tachyon_audit)]
pub mod audit;
#[cfg(fuzzing)]
pub mod fuzzing;
#[cfg(test)]
mod test_vectors;
