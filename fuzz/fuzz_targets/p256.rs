//! Differential: ECDH and ECDSA on NIST P-256 (secp256r1) against RustCrypto's `p256`; see
//! `common/weierstrass.rs` for the checks.

#![no_main]

#[macro_use]
#[path = "common/weierstrass.rs"]
mod weierstrass;

weierstrass_target!(
    p256,
    P256,
    32,
    ECDSA_P256_SHA256_FIXED,
    ECDSA_P256_SHA256_FIXED_SIGNING
);
