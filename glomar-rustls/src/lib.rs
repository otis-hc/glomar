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
//! that rustls can negotiate. Tables are in the provider's order of
//! preference. ¹ marks what [`default_provider`] leaves out: what IANA
//! doesn't recommend, an RFC forbids or discourages, or only a draft
//! defines, and the FFDHE groups, many times slower than ECDHE for the same
//! strength. [`ALL_CIPHER_SUITES`], [`ALL_KX_GROUPS`] and
//! [`SUPPORTED_SIG_ALGS`] have those too, as a fallback for legacy peers.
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
//! | `TLS13_AEGIS_128L_SHA256` ¹ | `0x1307` | | draft-denis-tls-aegis |
//! | `TLS13_ASCONAEAD128_SHA256` ¹ | `0x006f` | | SP 800-232 |
//! | `TLS13_ASCONAEAD128_ASCONHASH256` ¹ | `0x006e` | | SP 800-232 |
//! | `TLS13_AES_128_GCM_ASCONHASH256` ¹ | `0x0070` | | SP 800-232 |
//! | `TLS13_AES_128_CCM_ASCONHASH256` ¹ | `0x0071` | | SP 800-232 |
//! | `TLS13_SM4_GCM_SM3` ¹ | `0x00c6` | | RFC 8998 |
//! | `TLS13_SM4_CCM_SM3` ¹ | `0x00c7` | | RFC 8998 |
//! | `TLS13_SHA256_SHA256` ¹ | `0xc0b4` | | RFC 9150 |
//!
//! QUIC packet and header protection follow RFC 9001, with its per-key usage
//! limits. RFC 9001 forbids `CCM_8` in QUIC.
//!
//! AEGIS-128L and Ascon-AEAD128 take 16-byte record IVs (RFC 8446 section
//! 5.3's `max(8, N_MIN)`), where rustls derives 12: their suites' HKDF
//! derives the IV alongside the key instead, as draft-denis-tls-aegis's test
//! vectors confirm. `TLS_AEGIS_256_SHA512` needs a 32-byte key and a 32-byte
//! IV, more than rustls can carry. The Ascon suites have no published test
//! vectors, and no other implementation is known; the `ASCONHASH256` ones
//! run HMAC over Ascon-Hash256 with its 8-byte rate as the block, which no
//! standard fixes.
//!
//! The SM4 suites take SM3 for the transcript and HKDF; no RFC defines SM4
//! header protection for QUIC. No other implementation was available to
//! test them against.
//!
//! **`TLS13_SHA256_SHA256` has no confidentiality**: everything after the
//! `ServerHello`, certificates included, crosses the wire in the clear,
//! authenticated by HMAC-SHA-256. Its key and IV are 32 bytes each, so its
//! HKDF hands rustls the traffic secret, and the record layer derives both.
//! `TLS_SHA384_SHA384`'s 48-byte secret is more than rustls can carry.
//!
//! ## TLS 1.2 cipher suites
//!
//! All use ephemeral ECDH or finite-field DH, so all have forward secrecy.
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
//! | `TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_GCM_SHA384` ¹ | `0xc087` | RFC 6367 |
//! | `TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_GCM_SHA256` ¹ | `0xc086` | RFC 6367 |
//! | `TLS_ECDHE_RSA_WITH_CAMELLIA_256_GCM_SHA384` ¹ | `0xc08b` | RFC 6367 |
//! | `TLS_ECDHE_RSA_WITH_CAMELLIA_128_GCM_SHA256` ¹ | `0xc08a` | RFC 6367 |
//! | `TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384` ¹ | `0xc024` | RFC 5289 |
//! | `TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384` ¹ | `0xc073` | RFC 6367 |
//! | `TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA` ¹ | `0xc00a` | RFC 8422 |
//! | `TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA` ¹ | `0xc009` | RFC 8422 |
//! | `TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256` ¹ | `0xc023` | RFC 5289 |
//! | `TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256` ¹ | `0xc072` | RFC 6367 |
//! | `TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA` ¹ | `0xc008` | RFC 8422 |
//! | `TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384` ¹ | `0xc028` | RFC 5289 |
//! | `TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384` ¹ | `0xc077` | RFC 6367 |
//! | `TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA` ¹ | `0xc014` | RFC 8422 |
//! | `TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA` ¹ | `0xc013` | RFC 8422 |
//! | `TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256` ¹ | `0xc027` | RFC 5289 |
//! | `TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256` ¹ | `0xc076` | RFC 6367 |
//! | `TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA` ¹ | `0xc012` | RFC 8422 |
//! | `TLS_DHE_RSA_WITH_AES_256_GCM_SHA384` ¹ | `0x009f` | RFC 5288 |
//! | `TLS_DHE_RSA_WITH_AES_128_GCM_SHA256` ¹ | `0x009e` | RFC 5288 |
//! | `TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256` ¹ | `0xccaa` | RFC 7905 |
//! | `TLS_DHE_RSA_WITH_AES_256_CCM` ¹ | `0xc09f` | RFC 6655 |
//! | `TLS_DHE_RSA_WITH_AES_128_CCM` ¹ | `0xc09e` | RFC 6655 |
//! | `TLS_DHE_RSA_WITH_AES_256_CCM_8` ¹ | `0xc0a3` | RFC 6655 |
//! | `TLS_DHE_RSA_WITH_AES_128_CCM_8` ¹ | `0xc0a2` | RFC 6655 |
//! | `TLS_DHE_RSA_WITH_CAMELLIA_256_GCM_SHA384` ¹ | `0xc07d` | RFC 6367 |
//! | `TLS_DHE_RSA_WITH_CAMELLIA_128_GCM_SHA256` ¹ | `0xc07c` | RFC 6367 |
//! | `TLS_DHE_RSA_WITH_AES_256_CBC_SHA256` ¹ | `0x006b` | RFC 5246 |
//! | `TLS_DHE_RSA_WITH_AES_128_CBC_SHA256` ¹ | `0x0067` | RFC 5246 |
//! | `TLS_DHE_RSA_WITH_AES_256_CBC_SHA` ¹ | `0x0039` | RFC 5246 |
//! | `TLS_DHE_RSA_WITH_AES_128_CBC_SHA` ¹ | `0x0033` | RFC 5246 |
//! | `TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256` ¹ | `0x00c4` | RFC 5932 |
//! | `TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256` ¹ | `0x00be` | RFC 5932 |
//! | `TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA` ¹ | `0x0088` | RFC 5932 |
//! | `TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA` ¹ | `0x0045` | RFC 5932 |
//! | `TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA` ¹ | `0x0016` | RFC 5246 |
//!
//! The `ECDSA` suites also authenticate with Ed25519 and Ed448 keys (RFC 8422).
//! Use `CCM_8` only on constrained devices that need it. Camellia runs in
//! software, with no table lookups.
//!
//! - **`DHE`**: RFC 10015 forbids them in TLS 1.2 (clients MUST NOT offer
//!   them, servers MUST NOT select them). They stay in [`ALL_CIPHER_SUITES`]
//!   for legacy peers that have nothing else, and are never in the default.
//!   They take the FFDHE groups below; as a client, they reach only servers
//!   whose parameters are one of RFC 7919's groups. FFDHE in TLS 1.3 is
//!   unaffected.
//! - **`CBC`**: MAC-then-encrypt (RFC 5246 section 6.2.3.2), opened in
//!   constant time against Lucky Thirteen by [`glomar::tls_cbc`]. RFC 9325
//!   section 4.2 says not to use CBC without `encrypt_then_mac` (RFC 7366),
//!   which rustls can't negotiate, so these are for legacy peers only.
//!   `3DES` gives 112 bits, below
//!   RFC 9325 section 4.1's 128, and its 64-bit blocks collide after about
//!   32 GB (Sweet32), so its connections close after `2^13` records.
//!
//! ## Key exchange groups
//!
//! | Group | Code point | Kind | Versions | Specification |
//! |---|---|---|---|---|
//! | `X25519MLKEM768` | `0x11ec` | hybrid | 1.3 | RFC 10024 |
//! | `SECP256R1MLKEM768` | `0x11eb` | hybrid | 1.3 | RFC 10024 |
//! | `SECP384R1MLKEM1024` | `0x11ed` | hybrid | 1.3 | RFC 10024 |
//! | `SECP521R1` (P-521) | `0x0019` | classical | 1.3, 1.2 | RFC 8422 |
//! | `SECP384R1` (P-384) | `0x0018` | classical | 1.3, 1.2 | RFC 8422 |
//! | `X448` ¹ | `0x001e` | classical | 1.3, 1.2 | RFC 7748, RFC 8422 |
//! | `X25519` ¹ | `0x001d` | classical | 1.3, 1.2 | RFC 7748, RFC 8422 |
//! | `SECP256R1` (P-256) ¹ | `0x0017` | classical | 1.3, 1.2 | RFC 8422 |
//! | `MLKEM768` ¹ | `0x0201` | post-quantum | 1.3 | draft-ietf-tls-mlkem |
//! | `MLKEM1024` ¹ | `0x0202` | post-quantum | 1.3 | draft-ietf-tls-mlkem |
//! | `MLKEM512` ¹ | `0x0200` | post-quantum | 1.3 | draft-ietf-tls-mlkem |
//! | `MLKEM1024X448` ¹ | `0x11ef` | hybrid | 1.3 | draft-preussmattsson-tls-mlkem1024-x448 |
//! | `SECP256R1MLKEM512` ¹ | `0x11e9` | hybrid | 1.3 | draft-rosomakho-tls-ecdhe-mlkem512 |
//! | `MLKEM512X25519` ¹ | `0x11ea` | hybrid | 1.3 | draft-rosomakho-tls-ecdhe-mlkem512 |
//! | `CURVESM2MLKEM768` ¹ | `0x11ee` | hybrid | 1.3 | draft-yang-tls-hybrid-sm2-mlkem |
//! | `BRAINPOOLP256R1TLS13` ¹ | `0x001f` | classical | 1.3 | RFC 8734 |
//! | `BRAINPOOLP384R1TLS13` ¹ | `0x0020` | classical | 1.3 | RFC 8734 |
//! | `BRAINPOOLP512R1TLS13` ¹ | `0x0021` | classical | 1.3 | RFC 8734 |
//! | `CURVESM2` ¹ | `0x0029` | classical | 1.3 | RFC 8998 |
//! | `BRAINPOOLP256R1` ¹ | `0x001a` | classical | 1.2 | RFC 7027 |
//! | `BRAINPOOLP384R1` ¹ | `0x001b` | classical | 1.2 | RFC 7027 |
//! | `BRAINPOOLP512R1` ¹ | `0x001c` | classical | 1.2 | RFC 7027 |
//! | `SECP256K1` ¹ | `0x0016` | classical | 1.2 | RFC 4492 (deprecated by RFC 8422) |
//! | `FFDHE3072` ¹ | `0x0101` | finite field | 1.3, 1.2 (`DHE`) | RFC 7919 |
//! | `FFDHE4096` ¹ | `0x0102` | finite field | 1.3, 1.2 (`DHE`) | RFC 7919 |
//! | `FFDHE6144` ¹ | `0x0103` | finite field | 1.3, 1.2 (`DHE`) | RFC 7919 |
//! | `FFDHE8192` ¹ | `0x0104` | finite field | 1.3, 1.2 (`DHE`) | RFC 7919 |
//! | `FFDHE2048` ¹ | `0x0100` | finite field | 1.3, 1.2 (`DHE`) | RFC 7919 |
//!
//! `X25519`, `SECP256R1` and `X448` are out of the defaults since the NSA's
//! December 2026 advisory (CSA PP-26-4956), which lists elliptic curves
//! other than P-384 and P-521 as not approved under CNSA. X25519 and P-256
//! stay inside RFC 10024's hybrids, where ML-KEM carries the handshake's
//! security. A peer with neither a hybrid nor P-521 or P-384 can't connect
//! to the defaults; [`ALL_KX_GROUPS`] still has all three curves.
//!
//! `FFDHE2048` comes last for its strength of about 103 bits. A client sends
//! a key share for the first group only, plus that group's classical half
//! when it is a hybrid. A server without a hybrid answers with a
//! `HelloRetryRequest` for P-521 or P-384, at the cost of one round trip.
//!
//! ## Signature schemes
//!
//! Every scheme signs and verifies, for certificates and handshakes alike, unless
//! noted.
//!
//! | Family | Schemes | Code points | TLS 1.2 | Specification |
//! |---|---|---|:---:|---|
//! | ECDSA | `ecdsa_secp256r1_sha256`, `ecdsa_secp384r1_sha384`, `ecdsa_secp521r1_sha512` | `0x0403`, `0x0503`, `0x0603` | ✓ | RFC 8446 |
//! | ECDSA, Brainpool ¹ | `ecdsa_brainpoolP256r1tls13_sha256`, `P384r1tls13_sha384`, `P512r1tls13_sha512` | `0x081a`–`0x081c` | | RFC 8734 |
//! | `EdDSA` | `ed25519`, `ed448` | `0x0807`, `0x0808` | ✓ | RFC 8446, RFC 8410 |
//! | RSASSA-PSS | `rsa_pss_rsae_sha256`, `_sha384`, `_sha512` | `0x0804`–`0x0806` | ✓ | RFC 8446 |
//! | RSASSA-PSS, PSS keys ² | `rsa_pss_pss_sha256`, `_sha384`, `_sha512` | `0x0809`–`0x080b` | ✓ | RFC 8446 |
//! | RSASSA-PKCS1-v1_5 | `rsa_pkcs1_sha256`, `_sha384`, `_sha512` | `0x0401`, `0x0501`, `0x0601` | ✓ | RFC 8446 |
//! | RSASSA-PKCS1-v1_5, client certificates ³ | `rsa_pkcs1_sha256_legacy`, `_sha384_legacy`, `_sha512_legacy` | `0x0420`, `0x0520`, `0x0620` | | RFC 9963 |
//! | ML-DSA | `mldsa44`, `mldsa65`, `mldsa87` | `0x0904`–`0x0906` | | draft-ietf-tls-mldsa |
//! | SLH-DSA ¹ | All 12 sets: SHA2 and SHAKE, 128 / 192 / 256, `s` and `f` | `0x0911`–`0x091c` | | draft-reddy-tls-slhdsa |
//! | SM2 ¹ | `sm2sig_sm3` | `0x0708` | | RFC 8998 |
//! | SHA-1 ¹ ⁴ | `rsa_pkcs1_sha1`, `ecdsa_sha1` | `0x0201`, `0x0203` | ✓ | RFC 9155 (forbids them) |
//!
//! ² Verification only: keys with RSASSA-PSS parameters cannot be loaded for
//! signing.
//!
//! ³ Verification only, by servers, with [`CLIENT_AUTH_SIG_ALGS`]: RFC 9963
//! forbids clients from offering them, and glomar's RSA keys can always sign
//! RSASSA-PSS instead.
//!
//! ⁴ Verification only, of TLS 1.2 handshake signatures from legacy peers:
//! certificates signed with SHA-1 are still rejected.
//!
//! - SM2 signs and verifies `CertificateVerify` with RFC 8998's identifier
//!   `TLSv1.3+GM+Cipher+Suite`, and checks certificates with GM/T 0009's
//!   `1234567812345678`. A CA signing with another identifier won't verify.
//! - Brainpool, SLH-DSA and SM2 are verified only with `SUPPORTED_SIG_ALGS`
//!   (or `CLIENT_AUTH_SIG_ALGS`), in certificates as in handshakes; SHA-1
//!   in handshakes only. Signing needs no opt-in, as a key offers its scheme
//!   only to peers that advertise it.
//! - Certificate verification also accepts ECDSA signatures pairing a curve with
//!   a different hash (e.g. P-256 with SHA-384), as TLS 1.2 and X.509 allow.
//!
//! ## Other primitives
//!
//! | Primitive | Implementation |
//! |---|---|
//! | Hashes, HMAC | SHA-256, SHA-384, SM3, Ascon-Hash256 |
//! | TLS 1.3 key schedule | HKDF |
//! | TLS 1.2 key schedule | RFC 5246 PRF with extended master secret (RFC 7627) |
//! | Randomness | glomar's system RNG |
//!
//! FIPS mode is not offered: glomar has no FIPS validation, so every algorithm
//! reports `fips() == false`.
//! [`hpke`] covers Encrypted Client Hello, and [`Ticketer`] session tickets.
//! [`sign`] loads private keys directly.
//!
//! ## Not supported
//!
//! - rustls has no PSK-only, static RSA, static DH, anonymous or NULL
//!   suites, and RFC 10015 forbids the RSA ones in TLS 1.2 anyway. Nor can
//!   it negotiate DSA in TLS 1.2, so no `DHE_DSS` suites. IDEA's suites
//!   are all static RSA.
//! - `TLS_DHE_RSA_WITH_DES_CBC_SHA`: TLS 1.2 must not negotiate single DES
//!   (RFC 5469), and its 56-bit key falls to brute force.
//! - `TLS_AEGIS_256_SHA512` and `TLS_SHA384_SHA384`, as above.
//! - Algorithms glomar lacks: ARIA, SEED, GOST, the Belarusian
//!   `BELT`/`BASH`/`bign` suites, and the remaining curves of IANA's groups
//!   registry.
//! - Brainpool signatures in TLS 1.2.

use std::sync::Arc;

use rustls::Error;
use rustls::crypto::{CryptoProvider, GetRandomFailed, KeyProvider, SupportedKxGroup};
use rustls::pki_types::PrivateKeyDer;
use rustls::sign::SigningKey;
use rustls::{SupportedCipherSuite, crypto};

mod cbc;
mod ffdhe;
mod hash;
pub mod hpke;
mod hybrid;
mod integrity;
mod kx;
mod mlkem;
mod quic;
pub mod sign;
mod ticketer;
mod tls12;
mod tls13;
mod verify;
mod wide_iv;

pub use ticketer::{Ticketer, TicketerBuilder};
pub use verify::{CLIENT_AUTH_SIG_ALGS, DEFAULT_SIG_ALGS, SUPPORTED_SIG_ALGS};

/// Every cipher suite, by name.
pub mod cipher_suite {
    pub use crate::tls12::{
        TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA, TLS_DHE_RSA_WITH_AES_128_CBC_SHA,
        TLS_DHE_RSA_WITH_AES_128_CBC_SHA256, TLS_DHE_RSA_WITH_AES_128_CCM,
        TLS_DHE_RSA_WITH_AES_128_CCM_8, TLS_DHE_RSA_WITH_AES_128_GCM_SHA256,
        TLS_DHE_RSA_WITH_AES_256_CBC_SHA, TLS_DHE_RSA_WITH_AES_256_CBC_SHA256,
        TLS_DHE_RSA_WITH_AES_256_CCM, TLS_DHE_RSA_WITH_AES_256_CCM_8,
        TLS_DHE_RSA_WITH_AES_256_GCM_SHA384, TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA,
        TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256, TLS_DHE_RSA_WITH_CAMELLIA_128_GCM_SHA256,
        TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA, TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256,
        TLS_DHE_RSA_WITH_CAMELLIA_256_GCM_SHA384, TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA, TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
        TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256, TLS_ECDHE_ECDSA_WITH_AES_128_CCM,
        TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8, TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA, TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384,
        TLS_ECDHE_ECDSA_WITH_AES_256_CCM, TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8,
        TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256,
        TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_GCM_SHA256, TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384,
        TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_GCM_SHA384,
        TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA,
        TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256,
        TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
        TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384, TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256, TLS_ECDHE_RSA_WITH_CAMELLIA_128_GCM_SHA256,
        TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384, TLS_ECDHE_RSA_WITH_CAMELLIA_256_GCM_SHA384,
        TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    };
    pub use crate::tls13::{
        TLS13_AEGIS_128L_SHA256, TLS13_AES_128_CCM_8_SHA256, TLS13_AES_128_CCM_ASCONHASH256,
        TLS13_AES_128_CCM_SHA256, TLS13_AES_128_GCM_ASCONHASH256, TLS13_AES_128_GCM_SHA256,
        TLS13_AES_256_GCM_SHA384, TLS13_ASCONAEAD128_ASCONHASH256, TLS13_ASCONAEAD128_SHA256,
        TLS13_CHACHA20_POLY1305_SHA256, TLS13_SHA256_SHA256, TLS13_SM4_CCM_SM3, TLS13_SM4_GCM_SM3,
    };
}

/// Every key exchange group, by name.
pub mod kx_group {
    pub use crate::ffdhe::{FFDHE2048, FFDHE3072, FFDHE4096, FFDHE6144, FFDHE8192};
    pub use crate::hybrid::{
        CURVESM2MLKEM768, MLKEM512X25519, MLKEM1024X448, SECP256R1MLKEM512, SECP256R1MLKEM768,
        SECP384R1MLKEM1024, X25519MLKEM768,
    };
    pub use crate::kx::{
        BRAINPOOLP256R1, BRAINPOOLP256R1TLS13, BRAINPOOLP384R1, BRAINPOOLP384R1TLS13,
        BRAINPOOLP512R1, BRAINPOOLP512R1TLS13, CURVESM2, SECP256K1, SECP256R1, SECP384R1,
        SECP521R1, X448, X25519,
    };
    pub use crate::mlkem::{MLKEM512, MLKEM768, MLKEM1024};
}

use cipher_suite::{
    TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA, TLS_DHE_RSA_WITH_AES_128_CBC_SHA,
    TLS_DHE_RSA_WITH_AES_128_CBC_SHA256, TLS_DHE_RSA_WITH_AES_128_CCM,
    TLS_DHE_RSA_WITH_AES_128_CCM_8, TLS_DHE_RSA_WITH_AES_128_GCM_SHA256,
    TLS_DHE_RSA_WITH_AES_256_CBC_SHA, TLS_DHE_RSA_WITH_AES_256_CBC_SHA256,
    TLS_DHE_RSA_WITH_AES_256_CCM, TLS_DHE_RSA_WITH_AES_256_CCM_8,
    TLS_DHE_RSA_WITH_AES_256_GCM_SHA384, TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA,
    TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256, TLS_DHE_RSA_WITH_CAMELLIA_128_GCM_SHA256,
    TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA, TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256,
    TLS_DHE_RSA_WITH_CAMELLIA_256_GCM_SHA384, TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA, TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
    TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256, TLS_ECDHE_ECDSA_WITH_AES_128_CCM,
    TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8, TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA, TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384,
    TLS_ECDHE_ECDSA_WITH_AES_256_CCM, TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8,
    TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256,
    TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_GCM_SHA256, TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384,
    TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_GCM_SHA384, TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA, TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
    TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA, TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384,
    TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256,
    TLS_ECDHE_RSA_WITH_CAMELLIA_128_GCM_SHA256, TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384,
    TLS_ECDHE_RSA_WITH_CAMELLIA_256_GCM_SHA384, TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    TLS13_AEGIS_128L_SHA256, TLS13_AES_128_CCM_8_SHA256, TLS13_AES_128_CCM_ASCONHASH256,
    TLS13_AES_128_CCM_SHA256, TLS13_AES_128_GCM_ASCONHASH256, TLS13_AES_128_GCM_SHA256,
    TLS13_AES_256_GCM_SHA384, TLS13_ASCONAEAD128_ASCONHASH256, TLS13_ASCONAEAD128_SHA256,
    TLS13_CHACHA20_POLY1305_SHA256, TLS13_SHA256_SHA256, TLS13_SM4_CCM_SM3, TLS13_SM4_GCM_SM3,
};
use kx_group::{
    BRAINPOOLP256R1, BRAINPOOLP256R1TLS13, BRAINPOOLP384R1, BRAINPOOLP384R1TLS13, BRAINPOOLP512R1,
    BRAINPOOLP512R1TLS13, CURVESM2, CURVESM2MLKEM768, FFDHE2048, FFDHE3072, FFDHE4096, FFDHE6144,
    FFDHE8192, MLKEM512, MLKEM512X25519, MLKEM768, MLKEM1024, MLKEM1024X448, SECP256K1, SECP256R1,
    SECP256R1MLKEM512, SECP256R1MLKEM768, SECP384R1, SECP384R1MLKEM1024, SECP521R1, X448, X25519,
    X25519MLKEM768,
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

/// All cipher suites, most preferred first.
///
/// [`DEFAULT_CIPHER_SUITES`] with the `CCM_8` suites after their `CCM` counterparts, the AEGIS, Ascon and
/// SM4 suites after TLS 1.3's, and the integrity-only `TLS13_SHA256_SHA256`
/// last among those; then TLS 1.2's Camellia-GCM, `ECDHE` CBC and `DHE`
/// suites. These are a fallback for legacy peers: see the crate docs for
/// what RFC 10015 and RFC 9325 say about `DHE` and CBC, and for what
/// `TLS13_SHA256_SHA256` gives up.
///
/// rustls refuses a provider with `DHE` suites but no FFDHE group, so keep
/// one in `kx_groups`, as [`ALL_KX_GROUPS`] does, or drop those suites.
pub static ALL_CIPHER_SUITES: &[SupportedCipherSuite] = &[
    TLS13_AES_256_GCM_SHA384,
    TLS13_AES_128_GCM_SHA256,
    TLS13_CHACHA20_POLY1305_SHA256,
    TLS13_AES_128_CCM_SHA256,
    TLS13_AES_128_CCM_8_SHA256,
    TLS13_AEGIS_128L_SHA256,
    TLS13_ASCONAEAD128_SHA256,
    TLS13_ASCONAEAD128_ASCONHASH256,
    TLS13_AES_128_GCM_ASCONHASH256,
    TLS13_AES_128_CCM_ASCONHASH256,
    TLS13_SM4_GCM_SM3,
    TLS13_SM4_CCM_SM3,
    TLS13_SHA256_SHA256,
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
    TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_GCM_SHA384,
    TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_GCM_SHA256,
    TLS_ECDHE_RSA_WITH_CAMELLIA_256_GCM_SHA384,
    TLS_ECDHE_RSA_WITH_CAMELLIA_128_GCM_SHA256,
    TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384,
    TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384,
    TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
    TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
    TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
    TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256,
    TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA,
    TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384,
    TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384,
    TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
    TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
    TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256,
    TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256,
    TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA,
    TLS_DHE_RSA_WITH_AES_256_GCM_SHA384,
    TLS_DHE_RSA_WITH_AES_128_GCM_SHA256,
    TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    TLS_DHE_RSA_WITH_AES_256_CCM,
    TLS_DHE_RSA_WITH_AES_128_CCM,
    TLS_DHE_RSA_WITH_AES_256_CCM_8,
    TLS_DHE_RSA_WITH_AES_128_CCM_8,
    TLS_DHE_RSA_WITH_CAMELLIA_256_GCM_SHA384,
    TLS_DHE_RSA_WITH_CAMELLIA_128_GCM_SHA256,
    TLS_DHE_RSA_WITH_AES_256_CBC_SHA256,
    TLS_DHE_RSA_WITH_AES_128_CBC_SHA256,
    TLS_DHE_RSA_WITH_AES_256_CBC_SHA,
    TLS_DHE_RSA_WITH_AES_128_CBC_SHA,
    TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256,
    TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256,
    TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA,
    TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA,
    TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA,
];

/// The key exchange groups of [`default_provider`], most preferred first:
/// RFC 10024's hybrids, then P-521 and P-384.
///
/// Plain `X25519`, `SECP256R1` and `X448` are left out, following the NSA's
/// December 2026 advisory; they stay in [`ALL_KX_GROUPS`]. A client sends a
/// key share for the first group only, plus its classical half.
pub static DEFAULT_KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    X25519MLKEM768,
    SECP256R1MLKEM768,
    SECP384R1MLKEM1024,
    SECP521R1,
    SECP384R1,
];

/// All key exchange groups, most preferred first: [`DEFAULT_KX_GROUPS`],
/// then X448, plain X25519 and P-256, pure ML-KEM, the hybrids of individual
/// drafts, Brainpool, SM2's curve, secp256k1 and FFDHE.
pub static ALL_KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    X25519MLKEM768,
    SECP256R1MLKEM768,
    SECP384R1MLKEM1024,
    SECP521R1,
    SECP384R1,
    X448,
    X25519,
    SECP256R1,
    MLKEM768,
    MLKEM1024,
    MLKEM512,
    MLKEM1024X448,
    SECP256R1MLKEM512,
    MLKEM512X25519,
    CURVESM2MLKEM768,
    BRAINPOOLP256R1TLS13,
    BRAINPOOLP384R1TLS13,
    BRAINPOOLP512R1TLS13,
    CURVESM2,
    BRAINPOOLP256R1,
    BRAINPOOLP384R1,
    BRAINPOOLP512R1,
    SECP256K1,
    FFDHE3072,
    FFDHE4096,
    FFDHE6144,
    FFDHE8192,
    FFDHE2048,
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
        // pki-types wipes its key DER only through the zeroize crate's trait.
        sign::any_supported_type(&zeroize::Zeroizing::new(key_der))
    }
}

#[cfg(test)]
mod tests {
    use rustls::{CipherSuite, NamedGroup, SignatureScheme};

    /// rustls compares its enums by variant, so a codepoint written as
    /// `Unknown` here stops matching once rustls names it.
    #[test]
    fn codepoints_parse_to_our_variants() {
        for group in super::ALL_KX_GROUPS {
            let name = group.name();
            assert_eq!(NamedGroup::from(u16::from(name)), name);
        }
        for suite in super::ALL_CIPHER_SUITES {
            let code = suite.suite();
            assert_eq!(CipherSuite::from(u16::from(code)), code);
        }
        for &(scheme, _) in super::CLIENT_AUTH_SIG_ALGS.mapping {
            assert_eq!(SignatureScheme::from(u16::from(scheme)), scheme);
        }
    }
}
