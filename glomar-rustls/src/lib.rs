//! A [rustls](https://docs.rs/rustls/0.23) [`CryptoProvider`] backed by
//! [`glomar`]. Same layout as rustls's own `ring` and `aws_lc_rs` providers.
//!
//! <div class="warning">
//!
//! Not independently audited. Any 0.x release may break the API.
//!
//! </div>
//!
//! # Example
//!
//! ```
//! glomar_rustls::default_provider()
//!     .install_default()
//!     .expect("no other provider installed");
//! ```
//!
//! Every algorithm, including the legacy fallbacks, is in the example on
//! [`default_provider`]. Session tickets: [`Ticketer`]. ECH: [`hpke`].
//! Loading private keys directly: [`sign`].
//!
//! # Defaults
//!
//! [`default_provider`] uses [`DEFAULT_CIPHER_SUITES`], [`DEFAULT_KX_GROUPS`]
//! and [`DEFAULT_SIG_ALGS`]. [`ALL_CIPHER_SUITES`], [`ALL_KX_GROUPS`] and
//! [`SUPPORTED_SIG_ALGS`] add everything below marked ¹.
//!
//! Left out of the defaults:
//!
//! | What | Why |
//! |---|---|
//! | Plain `X25519`, `SECP256R1`, `X448` | NSA CSA PP-26-4956 (December 2026): only P-384 and P-521 approved under CNSA. X25519 and P-256 remain inside the RFC 10024 hybrids. |
//! | `CCM_8` suites | 64-bit tag; not recommended by IANA |
//! | TLS 1.2 `DHE` suites | Forbidden by RFC 10015 |
//! | TLS 1.2 CBC suites | Discouraged by RFC 9325 without `encrypt_then_mac`, which rustls cannot negotiate |
//! | FFDHE groups | Many times slower than ECDHE at the same strength |
//! | `TLS13_SHA256_SHA256` | No encryption |
//! | SHA-1 signatures | Forbidden by RFC 9155 |
//! | AEGIS, Ascon, SLH-DSA, pure ML-KEM, draft-only hybrids | No RFC yet |
//! | Brainpool, secp256k1, Camellia, `ShangMi`, GOST | Not recommended by IANA; regional or legacy use |
//!
//! With the defaults, a peer that has no hybrid and neither P-521 nor P-384
//! cannot connect.
//!
//! Key shares: a client sends one for the first group only, plus its
//! classical half if it is a hybrid. A server without a hybrid answers with a
//! `HelloRetryRequest` for P-521 or P-384 (one extra round trip).
//!
//! # Supported algorithms
//!
//! Every IANA-registered TLS 1.3 and 1.2 algorithm glomar implements that
//! rustls can negotiate. Rows are in order of preference. ¹ = not in the
//! defaults.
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
//! | `TLS13_GOSTR341112_256_WITH_KUZNYECHIK_MGM_L` ¹ | `0xc103` | | RFC 9367 |
//! | `TLS13_GOSTR341112_256_WITH_KUZNYECHIK_MGM_S` ¹ | `0xc105` | | RFC 9367 |
//! | `TLS13_GOSTR341112_256_WITH_MAGMA_MGM_L` ¹ | `0xc104` | | RFC 9367 |
//! | `TLS13_GOSTR341112_256_WITH_MAGMA_MGM_S` ¹ | `0xc106` | | RFC 9367 |
//! | `TLS13_SHA256_SHA256` ¹ | `0xc0b4` | | RFC 9150 |
//!
//! - QUIC packet and header protection follow RFC 9001, with its per-key
//!   usage limits. RFC 9001 forbids `CCM_8` in QUIC.
//! - AEGIS-128L and Ascon-AEAD128 use 16-byte record IVs (RFC 8446 §5.3,
//!   `max(8, N_MIN)`); rustls derives 12. Their HKDF derives the IV alongside
//!   the key. Checked against draft-denis-tls-aegis's test vectors.
//! - The Ascon suites have no published test vectors and no other known
//!   implementation. The `ASCONHASH256` suites run HMAC over Ascon-Hash256
//!   with its 8-byte rate as the block size; no standard fixes this.
//! - The SM4 suites use SM3 for the transcript and HKDF. No RFC defines SM4
//!   QUIC header protection. Not tested against another implementation.
//! - The GOST suites use Streebog-256 for the transcript and HKDF, IVs as
//!   long as the cipher's block, and `TLSTREE` to change the record key every
//!   8192 (Kuznyechik `_L`), 128 (Magma `_L`), 8 (Kuznyechik `_S`) or 1
//!   (Magma `_S`) records. Checked against RFC 9367's test vectors.
//! - **`TLS13_SHA256_SHA256` has no confidentiality.** Everything after
//!   `ServerHello`, certificates included, is sent in the clear,
//!   authenticated by HMAC-SHA-256.
//!
//! ## TLS 1.2 cipher suites
//!
//! The suite name is `TLS_<column>_WITH_<row>`; cells are code points. All
//! have forward secrecy.
//!
//! | Cipher | `ECDHE_ECDSA` | `ECDHE_RSA` | `DHE_RSA` ¹ |
//! |---|---|---|---|
//! | `AES_256_GCM_SHA384` | `0xc02c` | `0xc030` | `0x009f` |
//! | `AES_128_GCM_SHA256` | `0xc02b` | `0xc02f` | `0x009e` |
//! | `CHACHA20_POLY1305_SHA256` | `0xcca9` | `0xcca8` | `0xccaa` |
//! | `AES_256_CCM` | `0xc0ad` | — | `0xc09f` |
//! | `AES_128_CCM` | `0xc0ac` | — | `0xc09e` |
//! | `AES_256_CCM_8` ¹ | `0xc0af` | — | `0xc0a3` |
//! | `AES_128_CCM_8` ¹ | `0xc0ae` | — | `0xc0a2` |
//! | `CAMELLIA_256_GCM_SHA384` ¹ | `0xc087` | `0xc08b` | `0xc07d` |
//! | `CAMELLIA_128_GCM_SHA256` ¹ | `0xc086` | `0xc08a` | `0xc07c` |
//! | `ARIA_256_GCM_SHA384` ¹ | `0xc05d` | `0xc061` | `0xc053` |
//! | `ARIA_128_GCM_SHA256` ¹ | `0xc05c` | `0xc060` | `0xc052` |
//! | `AES_256_CBC_SHA384` ¹ | `0xc024` | `0xc028` | — |
//! | `CAMELLIA_256_CBC_SHA384` ¹ | `0xc073` | `0xc077` | — |
//! | `ARIA_256_CBC_SHA384` ¹ | `0xc049` | `0xc04d` | `0xc045` |
//! | `AES_256_CBC_SHA256` ¹ | — | — | `0x006b` |
//! | `AES_128_CBC_SHA256` ¹ | `0xc023` | `0xc027` | `0x0067` |
//! | `CAMELLIA_256_CBC_SHA256` ¹ | — | — | `0x00c4` |
//! | `CAMELLIA_128_CBC_SHA256` ¹ | `0xc072` | `0xc076` | `0x00be` |
//! | `ARIA_128_CBC_SHA256` ¹ | `0xc048` | `0xc04c` | `0xc044` |
//! | `AES_256_CBC_SHA` ¹ | `0xc00a` | `0xc014` | `0x0039` |
//! | `AES_128_CBC_SHA` ¹ | `0xc009` | `0xc013` | `0x0033` |
//! | `CAMELLIA_256_CBC_SHA` ¹ | — | — | `0x0088` |
//! | `CAMELLIA_128_CBC_SHA` ¹ | — | — | `0x0045` |
//! | `SEED_CBC_SHA` ¹ | — | — | `0x009a` |
//! | `3DES_EDE_CBC_SHA` ¹ | `0xc008` | `0xc012` | `0x0016` |
//!
//! Specifications: RFC 5246 and 5288 (`DHE`), RFC 5289 and 8422 (`ECDHE`),
//! RFC 6655 and 7251 (CCM), RFC 7905 (ChaCha20-Poly1305), RFC 5932 and 6367
//! (Camellia), RFC 6209 (ARIA), RFC 4162 (SEED). Exact preference order: [`ALL_CIPHER_SUITES`].
//!
//! - `ECDHE_ECDSA` suites also authenticate with Ed25519 and Ed448 keys
//!   (RFC 8422).
//! - `CCM_8`: only for constrained devices that need it.
//! - Camellia runs in software, without table lookups. ARIA and SEED use
//!   AES-NI's S-box where present, otherwise the same table-free software.
//! - **`DHE`**: RFC 10015 forbids them in TLS 1.2. They use the FFDHE groups.
//!   As a client, they reach only servers whose parameters are one of
//!   RFC 7919's groups. rustls refuses a provider with `DHE` suites and no
//!   FFDHE group. FFDHE in TLS 1.3 is unaffected.
//! - **CBC**: MAC-then-encrypt (RFC 5246 §6.2.3.2), opened in constant time
//!   against Lucky Thirteen by [`glomar::tls_cbc`]. RFC 9325 §4.2 says not to
//!   use CBC without `encrypt_then_mac` (RFC 7366), which rustls cannot
//!   negotiate.
//! - **3DES**: 112-bit security, below RFC 9325 §4.1's 128. Its 64-bit blocks
//!   collide after about 32 GB (Sweet32), so connections close after `2^13`
//!   records.
//!
//! ## Key exchange groups
//!
//! | Group | Code point | Kind | TLS | Specification |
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
//! | `GC256A` ¹ | `0x0022` | classical | 1.3 | RFC 9367 |
//! | `GC256B` ¹ | `0x0023` | classical | 1.3 | RFC 9367 |
//! | `GC256C` ¹ | `0x0024` | classical | 1.3 | RFC 9367 |
//! | `GC256D` ¹ | `0x0025` | classical | 1.3 | RFC 9367 |
//! | `GC512A` ¹ | `0x0026` | classical | 1.3 | RFC 9367 |
//! | `GC512B` ¹ | `0x0027` | classical | 1.3 | RFC 9367 |
//! | `GC512C` ¹ | `0x0028` | classical | 1.3 | RFC 9367 |
//! | `BRAINPOOLP256R1` ¹ | `0x001a` | classical | 1.2 | RFC 7027 |
//! | `BRAINPOOLP384R1` ¹ | `0x001b` | classical | 1.2 | RFC 7027 |
//! | `BRAINPOOLP512R1` ¹ | `0x001c` | classical | 1.2 | RFC 7027 |
//! | `SECP256K1` ¹ | `0x0016` | classical | 1.2 | RFC 4492 (deprecated by RFC 8422) |
//! | `FFDHE3072` ¹ | `0x0101` | finite field | 1.3, 1.2 `DHE` | RFC 7919 |
//! | `FFDHE4096` ¹ | `0x0102` | finite field | 1.3, 1.2 `DHE` | RFC 7919 |
//! | `FFDHE6144` ¹ | `0x0103` | finite field | 1.3, 1.2 `DHE` | RFC 7919 |
//! | `FFDHE8192` ¹ | `0x0104` | finite field | 1.3, 1.2 `DHE` | RFC 7919 |
//! | `FFDHE2048` ¹ | `0x0100` | finite field | 1.3, 1.2 `DHE` | RFC 7919 |
//!
//! `FFDHE2048` is last: about 103-bit strength.
//!
//! ## Signature schemes
//!
//! Each scheme signs and verifies, in certificates and handshakes, unless
//! noted.
//!
//! | Family | Schemes | TLS 1.2 | Specification |
//! |---|---|:---:|---|
//! | ECDSA | `ecdsa_secp256r1_sha256`, `ecdsa_secp384r1_sha384`, `ecdsa_secp521r1_sha512` | ✓ | RFC 8446 |
//! | `EdDSA` | `ed25519`, `ed448` | ✓ | RFC 8446, RFC 8410 |
//! | RSASSA-PSS | `rsa_pss_rsae_sha256`, `rsa_pss_rsae_sha384`, `rsa_pss_rsae_sha512` | ✓ | RFC 8446 |
//! | RSASSA-PSS, PSS keys ² | `rsa_pss_pss_sha256`, `rsa_pss_pss_sha384`, `rsa_pss_pss_sha512` | ✓ | RFC 8446 |
//! | RSASSA-PKCS1-v1_5 | `rsa_pkcs1_sha256`, `rsa_pkcs1_sha384`, `rsa_pkcs1_sha512` | ✓ | RFC 8446 |
//! | ML-DSA | `mldsa44`, `mldsa65`, `mldsa87` | | draft-ietf-tls-mldsa |
//! | ECDSA, Brainpool ¹ | `ecdsa_brainpoolP256r1tls13_sha256`, `ecdsa_brainpoolP384r1tls13_sha384`, `ecdsa_brainpoolP512r1tls13_sha512` | | RFC 8734 |
//! | SLH-DSA ¹ | All 12 parameter sets: SHA2 and SHAKE; 128, 192, 256; `s` and `f` | | draft-reddy-tls-slhdsa |
//! | SM2 ¹ | `sm2sig_sm3` | | RFC 8998 |
//! | GOST R 34.10-2012 ¹ | `gostr34102012_256a` to `_256d`, `gostr34102012_512a` to `_512c` | | RFC 9367, RFC 9215 |
//! | SHA-1 ¹ ³ | `rsa_pkcs1_sha1`, `ecdsa_sha1` | ✓ | RFC 9155 (forbids them) |
//! | RSASSA-PKCS1-v1_5, client certificates ⁴ | `rsa_pkcs1_sha256_legacy`, `rsa_pkcs1_sha384_legacy`, `rsa_pkcs1_sha512_legacy` | | RFC 9963 |
//!
//! - ² Verify only: keys with RSASSA-PSS parameters cannot be loaded for
//!   signing.
//! - ³ Verify only, TLS 1.2 handshake signatures. Certificates signed with
//!   SHA-1 are still rejected.
//! - ⁴ Verify only, by servers, with [`CLIENT_AUTH_SIG_ALGS`] (for smart
//!   cards and TPMs that sign only PKCS #1 v1.5). RFC 9963 forbids clients
//!   from offering them.
//! - Brainpool, SLH-DSA, SM2, GOST and SHA-1 verify only with
//!   [`SUPPORTED_SIG_ALGS`] or [`CLIENT_AUTH_SIG_ALGS`]. Signing needs no
//!   opt-in: a key offers its scheme only to peers that advertise it.
//! - SM2 uses RFC 8998's identifier `TLSv1.3+GM+Cipher+Suite` for
//!   `CertificateVerify`, and GM/T 0009's `1234567812345678` for
//!   certificates. A CA signing with another identifier will not verify.
//! - GOST certificates may name their curve by any OID of RFC 9215 §4.2. In
//!   the handshake, rustls checks one per scheme: the server's (or client's)
//!   own certificate must have TC 26's OID, as RFC 9367's examples do, not
//!   `CryptoPro`'s older one for the same curve.
//! - Certificate verification accepts ECDSA with a curve and hash that differ
//!   (e.g. P-256 with SHA-384), as TLS 1.2 and X.509 allow.
//!
//! ## Other primitives
//!
//! | Primitive | Implementation |
//! |---|---|
//! | Hashes, HMAC | SHA-256, SHA-384, SM3, Streebog-256, Ascon-Hash256 |
//! | TLS 1.3 key schedule | HKDF |
//! | TLS 1.2 key schedule | RFC 5246 PRF, extended master secret (RFC 7627) |
//! | Randomness | glomar's system RNG |
//!
//! # Session tickets
//!
//! [`Ticketer`] details rotation, erasure and AEAD choice. Two caveats:
//!
//! - A leaked ticket key exposes TLS 1.2 sessions most: tickets carry the
//!   master secret. rustls reissues a ticket with the same master secret on
//!   every TLS 1.2 resumption, so a session resumed within each period never
//!   expires (against RFC 9325 §3.4). Serve TLS 1.3 only where that matters.
//! - If a nonce ever repeats, AES-GCM-SIV and AES-SIV-CMAC reveal only
//!   whether two tickets are equal.
//!
//! # Not supported
//!
//! | What | Why |
//! |---|---|
//! | PSK-only, static RSA, static DH, anonymous, NULL suites; TLS 1.1 and earlier | Not in rustls |
//! | `DHE_DSS` suites, DSA in TLS 1.2 | Not in rustls |
//! | IDEA suites | All static RSA |
//! | `TLS_DHE_RSA_WITH_DES_CBC_SHA` | Forbidden in TLS 1.2 (RFC 5469); 56-bit key |
//! | `TLS_AEGIS_256_SHA512`, `TLS_SHA384_SHA384` | Key or IV larger than rustls's 32-byte slot |
//! | `encrypt_then_mac` (RFC 7366) | rustls cannot negotiate it |
//! | GOST in TLS 1.2 (RFC 9189) | Its key transport and `CTR_OMAC` records do not fit rustls's TLS 1.2 |
//! | Belarusian `BELT`/`BASH`/`bign`, other IANA curves | Not in glomar |
//! | Brainpool signatures in TLS 1.2 handshakes | Keys sign only with RFC 8734's TLS 1.3 schemes. Brainpool certificates verify in both versions. |
//! | SHA-1 in certificates; signing with SHA-1 | Forbidden (RFC 9155) |
//! | TLS 1.2 client `DHE` with non-RFC 7919 server parameters | rustls matches parameters against RFC 7919's groups only |
//! | `ConnectionTrafficSecrets` export (kTLS) for CCM, Camellia, AEGIS, Ascon, SM4, GOST, CBC, integrity-only suites | rustls has no variant for them; returns `UnsupportedOperationError`. AES-GCM and ChaCha20-Poly1305 work. |
//! | FIPS mode | glomar has no FIPS validation; `fips()` is always `false` |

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
        TLS_DHE_RSA_WITH_AES_256_GCM_SHA384, TLS_DHE_RSA_WITH_ARIA_128_CBC_SHA256,
        TLS_DHE_RSA_WITH_ARIA_128_GCM_SHA256, TLS_DHE_RSA_WITH_ARIA_256_CBC_SHA384,
        TLS_DHE_RSA_WITH_ARIA_256_GCM_SHA384, TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA,
        TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256, TLS_DHE_RSA_WITH_CAMELLIA_128_GCM_SHA256,
        TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA, TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256,
        TLS_DHE_RSA_WITH_CAMELLIA_256_GCM_SHA384, TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        TLS_DHE_RSA_WITH_SEED_CBC_SHA, TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA,
        TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA, TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
        TLS_ECDHE_ECDSA_WITH_AES_128_CCM, TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8,
        TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
        TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384, TLS_ECDHE_ECDSA_WITH_AES_256_CCM,
        TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8, TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        TLS_ECDHE_ECDSA_WITH_ARIA_128_CBC_SHA256, TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256,
        TLS_ECDHE_ECDSA_WITH_ARIA_256_CBC_SHA384, TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384,
        TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256, TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_GCM_SHA256,
        TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384, TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_GCM_SHA384,
        TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA,
        TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256,
        TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
        TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384, TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        TLS_ECDHE_RSA_WITH_ARIA_128_CBC_SHA256, TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256,
        TLS_ECDHE_RSA_WITH_ARIA_256_CBC_SHA384, TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384,
        TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256, TLS_ECDHE_RSA_WITH_CAMELLIA_128_GCM_SHA256,
        TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384, TLS_ECDHE_RSA_WITH_CAMELLIA_256_GCM_SHA384,
        TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    };
    pub use crate::tls13::{
        TLS13_AEGIS_128L_SHA256, TLS13_AES_128_CCM_8_SHA256, TLS13_AES_128_CCM_ASCONHASH256,
        TLS13_AES_128_CCM_SHA256, TLS13_AES_128_GCM_ASCONHASH256, TLS13_AES_128_GCM_SHA256,
        TLS13_AES_256_GCM_SHA384, TLS13_ASCONAEAD128_ASCONHASH256, TLS13_ASCONAEAD128_SHA256,
        TLS13_CHACHA20_POLY1305_SHA256, TLS13_GOSTR341112_256_WITH_KUZNYECHIK_MGM_L,
        TLS13_GOSTR341112_256_WITH_KUZNYECHIK_MGM_S, TLS13_GOSTR341112_256_WITH_MAGMA_MGM_L,
        TLS13_GOSTR341112_256_WITH_MAGMA_MGM_S, TLS13_SHA256_SHA256, TLS13_SM4_CCM_SM3,
        TLS13_SM4_GCM_SM3,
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
        BRAINPOOLP512R1, BRAINPOOLP512R1TLS13, CURVESM2, GC256A, GC256B, GC256C, GC256D, GC512A,
        GC512B, GC512C, SECP256K1, SECP256R1, SECP384R1, SECP521R1, X448, X25519,
    };
    pub use crate::mlkem::{MLKEM512, MLKEM768, MLKEM1024};
}

use cipher_suite::{
    TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA, TLS_DHE_RSA_WITH_AES_128_CBC_SHA,
    TLS_DHE_RSA_WITH_AES_128_CBC_SHA256, TLS_DHE_RSA_WITH_AES_128_CCM,
    TLS_DHE_RSA_WITH_AES_128_CCM_8, TLS_DHE_RSA_WITH_AES_128_GCM_SHA256,
    TLS_DHE_RSA_WITH_AES_256_CBC_SHA, TLS_DHE_RSA_WITH_AES_256_CBC_SHA256,
    TLS_DHE_RSA_WITH_AES_256_CCM, TLS_DHE_RSA_WITH_AES_256_CCM_8,
    TLS_DHE_RSA_WITH_AES_256_GCM_SHA384, TLS_DHE_RSA_WITH_ARIA_128_CBC_SHA256,
    TLS_DHE_RSA_WITH_ARIA_128_GCM_SHA256, TLS_DHE_RSA_WITH_ARIA_256_CBC_SHA384,
    TLS_DHE_RSA_WITH_ARIA_256_GCM_SHA384, TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA,
    TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256, TLS_DHE_RSA_WITH_CAMELLIA_128_GCM_SHA256,
    TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA, TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256,
    TLS_DHE_RSA_WITH_CAMELLIA_256_GCM_SHA384, TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    TLS_DHE_RSA_WITH_SEED_CBC_SHA, TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA,
    TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA, TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
    TLS_ECDHE_ECDSA_WITH_AES_128_CCM, TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8,
    TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
    TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384, TLS_ECDHE_ECDSA_WITH_AES_256_CCM,
    TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8, TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    TLS_ECDHE_ECDSA_WITH_ARIA_128_CBC_SHA256, TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256,
    TLS_ECDHE_ECDSA_WITH_ARIA_256_CBC_SHA384, TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384,
    TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256, TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_GCM_SHA256,
    TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384, TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_GCM_SHA384,
    TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA,
    TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256,
    TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
    TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384, TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    TLS_ECDHE_RSA_WITH_ARIA_128_CBC_SHA256, TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256,
    TLS_ECDHE_RSA_WITH_ARIA_256_CBC_SHA384, TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384,
    TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256, TLS_ECDHE_RSA_WITH_CAMELLIA_128_GCM_SHA256,
    TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384, TLS_ECDHE_RSA_WITH_CAMELLIA_256_GCM_SHA384,
    TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256, TLS13_AEGIS_128L_SHA256,
    TLS13_AES_128_CCM_8_SHA256, TLS13_AES_128_CCM_ASCONHASH256, TLS13_AES_128_CCM_SHA256,
    TLS13_AES_128_GCM_ASCONHASH256, TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384,
    TLS13_ASCONAEAD128_ASCONHASH256, TLS13_ASCONAEAD128_SHA256, TLS13_CHACHA20_POLY1305_SHA256,
    TLS13_GOSTR341112_256_WITH_KUZNYECHIK_MGM_L, TLS13_GOSTR341112_256_WITH_KUZNYECHIK_MGM_S,
    TLS13_GOSTR341112_256_WITH_MAGMA_MGM_L, TLS13_GOSTR341112_256_WITH_MAGMA_MGM_S,
    TLS13_SHA256_SHA256, TLS13_SM4_CCM_SM3, TLS13_SM4_GCM_SM3,
};
use kx_group::{
    BRAINPOOLP256R1, BRAINPOOLP256R1TLS13, BRAINPOOLP384R1, BRAINPOOLP384R1TLS13, BRAINPOOLP512R1,
    BRAINPOOLP512R1TLS13, CURVESM2, CURVESM2MLKEM768, FFDHE2048, FFDHE3072, FFDHE4096, FFDHE6144,
    FFDHE8192, GC256A, GC256B, GC256C, GC256D, GC512A, GC512B, GC512C, MLKEM512, MLKEM512X25519,
    MLKEM768, MLKEM1024, MLKEM1024X448, SECP256K1, SECP256R1, SECP256R1MLKEM512, SECP256R1MLKEM768,
    SECP384R1, SECP384R1MLKEM1024, SECP521R1, X448, X25519, X25519MLKEM768,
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
/// [`DEFAULT_CIPHER_SUITES`] with the `CCM_8` suites after their `CCM` counterparts, the AEGIS, Ascon,
/// SM4 and GOST suites after TLS 1.3's, and the integrity-only `TLS13_SHA256_SHA256`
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
    TLS13_GOSTR341112_256_WITH_KUZNYECHIK_MGM_L,
    TLS13_GOSTR341112_256_WITH_KUZNYECHIK_MGM_S,
    TLS13_GOSTR341112_256_WITH_MAGMA_MGM_L,
    TLS13_GOSTR341112_256_WITH_MAGMA_MGM_S,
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
    TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384,
    TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256,
    TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384,
    TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256,
    TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384,
    TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384,
    TLS_ECDHE_ECDSA_WITH_ARIA_256_CBC_SHA384,
    TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
    TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
    TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
    TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256,
    TLS_ECDHE_ECDSA_WITH_ARIA_128_CBC_SHA256,
    TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA,
    TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384,
    TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384,
    TLS_ECDHE_RSA_WITH_ARIA_256_CBC_SHA384,
    TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
    TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
    TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256,
    TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256,
    TLS_ECDHE_RSA_WITH_ARIA_128_CBC_SHA256,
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
    TLS_DHE_RSA_WITH_ARIA_256_GCM_SHA384,
    TLS_DHE_RSA_WITH_ARIA_128_GCM_SHA256,
    TLS_DHE_RSA_WITH_AES_256_CBC_SHA256,
    TLS_DHE_RSA_WITH_AES_128_CBC_SHA256,
    TLS_DHE_RSA_WITH_AES_256_CBC_SHA,
    TLS_DHE_RSA_WITH_AES_128_CBC_SHA,
    TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256,
    TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256,
    TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA,
    TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA,
    TLS_DHE_RSA_WITH_ARIA_256_CBC_SHA384,
    TLS_DHE_RSA_WITH_ARIA_128_CBC_SHA256,
    TLS_DHE_RSA_WITH_SEED_CBC_SHA,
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
/// drafts, Brainpool, SM2's curve, GOST's, secp256k1 and FFDHE.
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
    GC256A,
    GC256B,
    GC256C,
    GC256D,
    GC512A,
    GC512B,
    GC512C,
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
