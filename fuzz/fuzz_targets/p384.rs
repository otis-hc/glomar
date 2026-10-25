//! Differential: ECDH and ECDSA on NIST P-384 (secp384r1) against RustCrypto's `p384`; see
//! `common/weierstrass.rs` for the checks.

#![no_main]

#[macro_use]
#[path = "common/weierstrass.rs"]
mod weierstrass;

weierstrass_target!(
    p384,
    P384,
    48,
    ECDSA_P384_SHA384_FIXED,
    ECDSA_P384_SHA384_FIXED_SIGNING
);
