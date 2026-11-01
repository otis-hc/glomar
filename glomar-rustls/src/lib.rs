//! A [rustls] [`CryptoProvider`] backed by [`glomar`], laid out as
//! rustls's own `aws_lc_rs` and `ring` providers.
//!
//! **Status: no independent audit, and 0.x, so any release may break the API.**
//!
//! Supports TLS 1.3 and 1.2, with every IANA-registered algorithm glomar
//! implements that rustls can negotiate:
//!
//! - TLS 1.3 cipher suites: AES-GCM, ChaCha20-Poly1305, AES-CCM and
//!   AES-CCM-8. All but AES-CCM-8 also protect QUIC packets (RFC 9001).
//! - TLS 1.2 cipher suites: ECDHE with ECDSA or RSA authentication and
//!   AES-GCM or ChaCha20-Poly1305, plus ECDHE-ECDSA with AES-CCM and
//!   AES-CCM-8 (RFC 7251). TLS 1.2 uses the classical groups only.
//! - Key exchange: X25519, X448, P-256, P-384 and P-521; pure ML-KEM-512,
//!   -768 and -1024 (draft-ietf-tls-mlkem); and every registered ECDHE /
//!   ML-KEM hybrid (RFC 10024, draft-rosomakho-tls-ecdhe-mlkem512,
//!   draft-preussmattsson-tls-mlkem1024-x448).
//! - Signatures: ECDSA, Ed25519, Ed448, RSA (PKCS #1 and PSS), ML-DSA
//!   (draft-ietf-tls-mldsa) and SLH-DSA (draft-reddy-tls-slhdsa), for both
//!   signing and verification. Keys with RSASSA-PSS parameters
//!   (`rsa_pss_pss_*`) verify only.
//! - [`hpke`] for Encrypted Client Hello (over [`glomar::hpke`]),
//!   and a session [`Ticketer`].
//!
//! [`default_provider`] leaves out what IANA does not recommend or only an
//! individual draft defines; [`ALL_CIPHER_SUITES`], [`ALL_KX_GROUPS`] and
//! [`SUPPORTED_SIG_ALGS`] have the rest.
//!
//! Not covered: FFDHE groups (so no DHE suites), brainpool and SM2/SM3/SM4,
//! ARIA and Camellia, AEGIS and the integrity-only suites (RFC 9150). rustls
//! itself has no static RSA, PSK or CBC suites.
//!
//! # Example
//!
//! ```
//! glomar_rustls::default_provider()
//!     .install_default()
//!     .expect("no other provider installed");
//! ```

use std::sync::Arc;

use rustls::Error;
use rustls::crypto::{CryptoProvider, GetRandomFailed, KeyProvider, SupportedKxGroup};
use rustls::pki_types::PrivateKeyDer;
use rustls::sign::SigningKey;
use rustls::{SupportedCipherSuite, crypto};
use zeroize::Zeroizing;

mod hash;
pub mod hpke;
mod hybrid;
mod kx;
mod mlkem;
mod quic;
pub mod sign;
mod ticketer;
mod tls12;
mod tls13;
mod verify;

pub use ticketer::{Ticketer, TicketerBuilder};
pub use verify::{DEFAULT_SIG_ALGS, SUPPORTED_SIG_ALGS};

/// Every cipher suite, by name.
pub mod cipher_suite {
    pub use crate::tls12::{
        TLS_ECDHE_ECDSA_WITH_AES_128_CCM, TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8,
        TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_ECDSA_WITH_AES_256_CCM,
        TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8, TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    };
    pub use crate::tls13::{
        TLS13_AES_128_CCM_8_SHA256, TLS13_AES_128_CCM_SHA256, TLS13_AES_128_GCM_SHA256,
        TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256,
    };
}

/// Every key exchange group, by name.
pub mod kx_group {
    pub use crate::hybrid::{
        MLKEM512X25519, MLKEM1024X448, SECP256R1MLKEM512, SECP256R1MLKEM768, SECP384R1MLKEM1024,
        X25519MLKEM768,
    };
    pub use crate::kx::{SECP256R1, SECP384R1, SECP521R1, X448, X25519};
    pub use crate::mlkem::{MLKEM512, MLKEM768, MLKEM1024};
}

use cipher_suite::{
    TLS_ECDHE_ECDSA_WITH_AES_128_CCM, TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8,
    TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_ECDSA_WITH_AES_256_CCM,
    TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8, TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    TLS13_AES_128_CCM_8_SHA256, TLS13_AES_128_CCM_SHA256, TLS13_AES_128_GCM_SHA256,
    TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256,
};
use kx_group::{
    MLKEM512, MLKEM512X25519, MLKEM768, MLKEM1024, MLKEM1024X448, SECP256R1, SECP256R1MLKEM512,
    SECP256R1MLKEM768, SECP384R1, SECP384R1MLKEM1024, SECP521R1, X448, X25519, X25519MLKEM768,
};

/// The cipher suites of [`default_provider`], most preferred first: TLS 1.3,
/// then TLS 1.2. Leaves out the `CCM_8` suites, which IANA does not
/// recommend.
pub static DEFAULT_CIPHER_SUITES: &[SupportedCipherSuite] = &[
    TLS13_AES_256_GCM_SHA384,
    TLS13_AES_128_GCM_SHA256,
    TLS13_CHACHA20_POLY1305_SHA256,
    TLS13_AES_128_CCM_SHA256,
    TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    TLS_ECDHE_ECDSA_WITH_AES_256_CCM,
    TLS_ECDHE_ECDSA_WITH_AES_128_CCM,
];

/// All cipher suites, most preferred first: [`DEFAULT_CIPHER_SUITES`] with
/// the `CCM_8` suites after their `CCM` counterparts.
pub static ALL_CIPHER_SUITES: &[SupportedCipherSuite] = &[
    TLS13_AES_256_GCM_SHA384,
    TLS13_AES_128_GCM_SHA256,
    TLS13_CHACHA20_POLY1305_SHA256,
    TLS13_AES_128_CCM_SHA256,
    TLS13_AES_128_CCM_8_SHA256,
    TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    TLS_ECDHE_ECDSA_WITH_AES_256_CCM,
    TLS_ECDHE_ECDSA_WITH_AES_128_CCM,
    TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8,
    TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8,
];

/// The key exchange groups of [`default_provider`], most preferred first:
/// RFC 10024's hybrids, then the classical groups.
///
/// A client sends a key share for the first only, plus its classical half.
pub static DEFAULT_KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    X25519MLKEM768,
    SECP256R1MLKEM768,
    SECP384R1MLKEM1024,
    X25519,
    SECP256R1,
    SECP384R1,
    SECP521R1,
    X448,
];

/// All key exchange groups, most preferred first: [`DEFAULT_KX_GROUPS`],
/// then pure ML-KEM and the hybrids of individual drafts.
pub static ALL_KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    X25519MLKEM768,
    SECP256R1MLKEM768,
    SECP384R1MLKEM1024,
    X25519,
    SECP256R1,
    SECP384R1,
    SECP521R1,
    X448,
    MLKEM768,
    MLKEM1024,
    MLKEM512,
    MLKEM1024X448,
    SECP256R1MLKEM512,
    MLKEM512X25519,
];

/// The provider with [`DEFAULT_CIPHER_SUITES`], [`DEFAULT_KX_GROUPS`] and
/// [`DEFAULT_SIG_ALGS`]; every primitive rustls uses comes from
/// [`glomar`].
///
/// # Example
///
/// Everything this crate supports:
///
/// ```
/// let provider = rustls::crypto::CryptoProvider {
///     cipher_suites: glomar_rustls::ALL_CIPHER_SUITES.to_vec(),
///     kx_groups: glomar_rustls::ALL_KX_GROUPS.to_vec(),
///     signature_verification_algorithms: glomar_rustls::SUPPORTED_SIG_ALGS,
///     ..glomar_rustls::default_provider()
/// };
/// ```
#[must_use]
pub fn default_provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: DEFAULT_CIPHER_SUITES.to_vec(),
        kx_groups: DEFAULT_KX_GROUPS.to_vec(),
        signature_verification_algorithms: DEFAULT_SIG_ALGS,
        secure_random: &SecureRandom,
        key_provider: &Keys,
    }
}

#[derive(Debug)]
struct SecureRandom;

impl crypto::SecureRandom for SecureRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        glomar::rand::fill(buf).map_err(|_| GetRandomFailed)
    }
}

#[derive(Debug)]
struct Keys;

impl KeyProvider for Keys {
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn SigningKey>, Error> {
        sign::any_supported_type(&Zeroizing::new(key_der))
    }
}

#[cfg(test)]
mod tests {
    use rustls::{NamedGroup, SignatureScheme};

    /// rustls compares its enums by variant, so a codepoint written as
    /// `Unknown` here stops matching once rustls names it.
    #[test]
    fn codepoints_parse_to_our_variants() {
        for group in super::ALL_KX_GROUPS {
            let name = group.name();
            assert_eq!(NamedGroup::from(u16::from(name)), name);
        }
        for &(scheme, _) in super::SUPPORTED_SIG_ALGS.mapping {
            assert_eq!(SignatureScheme::from(u16::from(scheme)), scheme);
        }
    }
}
