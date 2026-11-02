//! A [rustls] [`CryptoProvider`] backed by [`glomar`], laid out like rustls's
//! own `aws_lc_rs` and `ring` providers.
//!
//! **Nobody independent has audited this code yet, and while it's on 0.x any
//! release may break the API.**
//!
//! # Example
//!
//! ```
//! glomar_rustls::default_provider()
//!     .install_default()
//!     .expect("no other provider installed");
//! ```
//!
//! # Supported algorithms
//!
//! This is every IANA-registered TLS 1.3 and 1.2 algorithm glomar implements
//! that rustls can negotiate. TLS 1.2 uses the classical groups only. Tables
//! are in the provider's order of preference. ¹ marks what
//! [`default_provider`] leaves out: what IANA doesn't recommend, or only an
//! individual draft defines. [`ALL_CIPHER_SUITES`], [`ALL_KX_GROUPS`] and
//! [`SUPPORTED_SIG_ALGS`] have those too.
//!
//! ## TLS 1.3 cipher suites
//!
//! | Suite | Code point | QUIC | Specification |
//! |---|---|:---:|---|
//! | `TLS13_AES_256_GCM_SHA384` | `0x1302` | ✓ | RFC 8446 |
//! | `TLS13_AES_128_GCM_SHA256` | `0x1301` | ✓ | RFC 8446 |
//! | `TLS13_CHACHA20_POLY1305_SHA256` | `0x1303` | ✓ | RFC 8446 |
//! | `TLS13_AES_128_CCM_SHA256` | `0x1304` | ✓ | RFC 8446 |
//! | `TLS13_AES_128_CCM_8_SHA256` ¹ | `0x1305` | | RFC 8446 |
//!
//! QUIC packet and header protection follow RFC 9001, with its per-key usage
//! limits. RFC 9001 forbids `CCM_8` in QUIC.
//!
//! ## TLS 1.2 cipher suites
//!
//! All use ephemeral ECDH, so all have forward secrecy.
//!
//! | Suite | Code point | Specification |
//! |---|---|---|
//! | `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384` | `0xc02c` | RFC 5289 |
//! | `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256` | `0xc02b` | RFC 5289 |
//! | `TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256` | `0xcca9` | RFC 7905 |
//! | `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384` | `0xc030` | RFC 5289 |
//! | `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` | `0xc02f` | RFC 5289 |
//! | `TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256` | `0xcca8` | RFC 7905 |
//! | `TLS_ECDHE_ECDSA_WITH_AES_256_CCM` | `0xc0ad` | RFC 7251 |
//! | `TLS_ECDHE_ECDSA_WITH_AES_128_CCM` | `0xc0ac` | RFC 7251 |
//! | `TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8` ¹ | `0xc0af` | RFC 7251 |
//! | `TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8` ¹ | `0xc0ae` | RFC 7251 |
//!
//! The `ECDSA` suites also authenticate with Ed25519 and Ed448 keys (RFC 8422).
//! Use `CCM_8` only on constrained devices that need it.
//!
//! ## Key exchange groups
//!
//! | Group | Code point | Kind | TLS 1.2 | Specification |
//! |---|---|---|:---:|---|
//! | `X25519MLKEM768` | `0x11ec` | hybrid | | RFC 10024 |
//! | `SECP256R1MLKEM768` | `0x11eb` | hybrid | | RFC 10024 |
//! | `SECP384R1MLKEM1024` | `0x11ed` | hybrid | | RFC 10024 |
//! | `X25519` | `0x001d` | classical | ✓ | RFC 7748, RFC 8422 |
//! | `SECP256R1` (P-256) | `0x0017` | classical | ✓ | RFC 8422 |
//! | `SECP384R1` (P-384) | `0x0018` | classical | ✓ | RFC 8422 |
//! | `SECP521R1` (P-521) | `0x0019` | classical | ✓ | RFC 8422 |
//! | `X448` | `0x001e` | classical | ✓ | RFC 7748, RFC 8422 |
//! | `MLKEM768` ¹ | `0x0201` | post-quantum | | draft-ietf-tls-mlkem |
//! | `MLKEM1024` ¹ | `0x0202` | post-quantum | | draft-ietf-tls-mlkem |
//! | `MLKEM512` ¹ | `0x0200` | post-quantum | | draft-ietf-tls-mlkem |
//! | `MLKEM1024X448` ¹ | `0x11ef` | hybrid | | draft-preussmattsson-tls-mlkem1024-x448 |
//! | `SECP256R1MLKEM512` ¹ | `0x11e9` | hybrid | | draft-rosomakho-tls-ecdhe-mlkem512 |
//! | `MLKEM512X25519` ¹ | `0x11ea` | hybrid | | draft-rosomakho-tls-ecdhe-mlkem512 |
//!
//! A client sends a key share for the first group only, plus that group's
//! classical half when it is a hybrid. A server that supports only X25519 can
//! therefore still accept a client preferring `X25519MLKEM768`, with no extra
//! round trip.
//!
//! ## Signature schemes
//!
//! Every scheme signs and verifies, for certificates and handshakes alike, unless
//! noted.
//!
//! | Family | Schemes | Code points | TLS 1.2 | Specification |
//! |---|---|---|:---:|---|
//! | ECDSA | `ecdsa_secp256r1_sha256`, `ecdsa_secp384r1_sha384`, `ecdsa_secp521r1_sha512` | `0x0403`, `0x0503`, `0x0603` | ✓ | RFC 8446 |
//! | `EdDSA` | `ed25519`, `ed448` | `0x0807`, `0x0808` | ✓ | RFC 8446, RFC 8410 |
//! | RSASSA-PSS | `rsa_pss_rsae_sha256`, `_sha384`, `_sha512` | `0x0804`–`0x0806` | ✓ | RFC 8446 |
//! | RSASSA-PSS, PSS keys ² | `rsa_pss_pss_sha256`, `_sha384`, `_sha512` | `0x0809`–`0x080b` | ✓ | RFC 8446 |
//! | RSASSA-PKCS1-v1_5 | `rsa_pkcs1_sha256`, `_sha384`, `_sha512` | `0x0401`, `0x0501`, `0x0601` | ✓ | RFC 8446 |
//! | ML-DSA | `mldsa44`, `mldsa65`, `mldsa87` | `0x0904`–`0x0906` | | draft-ietf-tls-mldsa |
//! | SLH-DSA ¹ | All 12 sets: SHA2 and SHAKE, 128 / 192 / 256, `s` and `f` | `0x0911`–`0x091c` | | draft-reddy-tls-slhdsa |
//!
//! ² Verification only: keys with RSASSA-PSS parameters cannot be loaded for
//! signing.
//!
//! - SLH-DSA is verified only with `SUPPORTED_SIG_ALGS`. Signing needs no opt-in,
//!   as a key offers its scheme only to peers that advertise it.
//! - Certificate verification also accepts ECDSA signatures pairing a curve with
//!   a different hash (e.g. P-256 with SHA-384), as TLS 1.2 and X.509 allow.
//!
//! ## Other primitives
//!
//! | Primitive | Implementation |
//! |---|---|
//! | Hashes, HMAC | SHA-256, SHA-384 |
//! | TLS 1.3 key schedule | HKDF |
//! | TLS 1.2 key schedule | RFC 5246 PRF with extended master secret (RFC 7627) |
//! | Randomness | glomar's system RNG |
//!
//! FIPS mode is not offered: glomar has no FIPS validation, so every algorithm
//! reports `fips() == false`.
//! [`hpke`] covers Encrypted Client Hello, and [`Ticketer`] session tickets.
//! [`sign`] loads private keys directly.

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
