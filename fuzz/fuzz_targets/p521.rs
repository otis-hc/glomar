//! Differential: ECDH and ECDSA on NIST P-521 (secp521r1) against RustCrypto's `p521`; see
//! `common/weierstrass.rs` for the checks.

#![no_main]

#[macro_use]
#[path = "common/weierstrass.rs"]
mod weierstrass;

weierstrass_target!(
    p521,
    P521,
    66,
    ECDSA_P521_SHA512_FIXED,
    ECDSA_P521_SHA512_FIXED_SIGNING
);
