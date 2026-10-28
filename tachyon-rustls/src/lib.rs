//! A [rustls] [`CryptoProvider`] backed by [`tachyon_crypto`].
//!
//! Supports TLS 1.3 and 1.2, with every IANA-registered algorithm tachyon
//! implements that rustls can negotiate:
//!
//! - TLS 1.3 cipher suites: AES-GCM, ChaCha20-Poly1305, AES-CCM and
//!   AES-CCM-8.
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
//!
//! Not covered: FFDHE groups (so no DHE suites), brainpool and SM2/SM3/SM4,
//! ARIA and Camellia, AEGIS and the integrity-only suites (RFC 9150). rustls
//! itself has no static RSA, PSK or CBC suites.
//!
//! # Example
//!
//! ```
//! tachyon_rustls::provider()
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
mod hybrid;
mod kx;
mod mlkem;
mod sign;
mod tls12;
mod tls13;
mod verify;

pub use hybrid::{
    MLKEM512X25519, MLKEM1024X448, SECP256R1MLKEM512, SECP256R1MLKEM768, SECP384R1MLKEM1024,
    X25519MLKEM768,
};
pub use kx::{SECP256R1, SECP384R1, SECP521R1, X448, X25519};
pub use mlkem::{MLKEM512, MLKEM768, MLKEM1024};
pub use tls12::{
    TLS_ECDHE_ECDSA_WITH_AES_128_CCM, TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8,
    TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_ECDSA_WITH_AES_256_CCM,
    TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8, TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
};
pub use tls13::{
    TLS13_AES_128_CCM_8_SHA256, TLS13_AES_128_CCM_SHA256, TLS13_AES_128_GCM_SHA256,
    TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256,
};
pub use verify::SUPPORTED_SIG_ALGS;

/// All cipher suites, most preferred first: TLS 1.3, then TLS 1.2. IANA
/// does not recommend the `CCM_8` suites.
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

/// All key exchange groups, most preferred first: RFC 10024's hybrids, the
/// classical groups, then pure ML-KEM and the hybrids of individual drafts.
///
/// A client sends a key share for the first only, plus its classical half.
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

/// The provider: every primitive rustls uses comes from [`tachyon_crypto`].
#[must_use]
pub fn provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: ALL_CIPHER_SUITES.to_vec(),
        kx_groups: ALL_KX_GROUPS.to_vec(),
        signature_verification_algorithms: SUPPORTED_SIG_ALGS,
        secure_random: &SecureRandom,
        key_provider: &Keys,
    }
}

#[derive(Debug)]
struct SecureRandom;

impl crypto::SecureRandom for SecureRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        tachyon_crypto::rand::fill(buf).map_err(|_| GetRandomFailed)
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
