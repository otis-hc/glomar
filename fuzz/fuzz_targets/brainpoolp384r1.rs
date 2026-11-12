//! Differential: ECDH and ECDSA on brainpoolP384r1 against RustCrypto's
//! `bp384`; see `common/weierstrass.rs` for the checks.

#![no_main]

#[macro_use]
#[path = "common/weierstrass.rs"]
mod weierstrass;

/// `bp384`'s curve, in the shape `weierstrass_target!` expects.
mod bp384r1 {
    pub use bp384::elliptic_curve;
    type C = bp384::BrainpoolP384r1;
    pub type SecretKey = elliptic_curve::SecretKey<C>;
    pub type PublicKey = elliptic_curve::PublicKey<C>;
    pub mod ecdsa {
        pub use ::ecdsa::signature;
        pub type SigningKey = ::ecdsa::SigningKey<super::C>;
        pub type Signature = ::ecdsa::Signature<super::C>;
    }
}

weierstrass_target!(
    bp384r1,
    BrainpoolP384R1,
    48,
    ECDSA_BRAINPOOLP384R1_SHA384_FIXED,
    ECDSA_BRAINPOOLP384R1_SHA384_FIXED_SIGNING
);
