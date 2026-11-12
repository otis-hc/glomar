//! Differential: ECDH and ECDSA on brainpoolP256r1 against RustCrypto's
//! `bp256`; see `common/weierstrass.rs` for the checks.

#![no_main]

#[macro_use]
#[path = "common/weierstrass.rs"]
mod weierstrass;

/// `bp256`'s curve, in the shape `weierstrass_target!` expects.
mod bp256r1 {
    pub use bp256::elliptic_curve;
    type C = bp256::BrainpoolP256r1;
    pub type SecretKey = elliptic_curve::SecretKey<C>;
    pub type PublicKey = elliptic_curve::PublicKey<C>;
    pub mod ecdsa {
        pub use ::ecdsa::signature;
        pub type SigningKey = ::ecdsa::SigningKey<super::C>;
        pub type Signature = ::ecdsa::Signature<super::C>;
    }
}

weierstrass_target!(
    bp256r1,
    BrainpoolP256R1,
    32,
    ECDSA_BRAINPOOLP256R1_SHA256_FIXED,
    ECDSA_BRAINPOOLP256R1_SHA256_FIXED_SIGNING
);
