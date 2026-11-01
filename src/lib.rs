//! Constant-time cryptography in pure Rust, with formally verified
//! (fiat-crypto) field arithmetic for elliptic curves, and a
//! [`ring`]-compatible API.
//!
//! Named after the *Hughes Glomar Explorer*, the ship the CIA built to raise a
//! Soviet submarine in secret (Project Azorian), and the "neither confirm nor
//! deny" Glomar response that came out of it.
//!
//! Module paths and types mirror `ring` 0.17 and `aws-lc-rs` 1.x, so existing
//! code can switch with a dependency rename:
//!
//! ```toml
//! ring = { package = "glomar", version = "0.1.0" }
//! ```
//!
//! **Status: no independent audit, and 0.x, so any release may break the API.**
//! See `SECURITY.md` for what is and is not guaranteed.
//!
//! [`ring`]: https://docs.rs/ring

#![no_std]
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
mod montgomery;
mod platform;
mod polyval;
mod sha1;
mod sha2;
mod slhdsa;
mod weierstrass;

/// Does nothing: glomar needs no initialization. As in `aws-lc-rs`.
pub const fn init() {}

/// Whether glomar runs as a FIPS-validated module: it never does. As in
/// `aws-lc-rs`.
///
/// # Errors
///
/// Always, as glomar has no FIPS validation.
pub const fn try_fips_mode() -> Result<(), &'static str> {
    Err("FIPS mode not enabled!")
}

#[cfg(glomar_audit)]
pub mod audit;
#[cfg(fuzzing)]
pub mod fuzzing;
#[cfg(test)]
mod test_vectors;
