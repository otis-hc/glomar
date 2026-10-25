//! Differential: ECDH and ECDSA on secp256k1 against RustCrypto's `k256`; see
//! `common/weierstrass.rs` for the checks.

#![no_main]

#[macro_use]
#[path = "common/weierstrass.rs"]
mod weierstrass;

weierstrass_target!(
    k256,
    Secp256k1,
    32,
    ECDSA_P256K1_SHA256_FIXED,
    ECDSA_P256K1_SHA256_FIXED_SIGNING
);
