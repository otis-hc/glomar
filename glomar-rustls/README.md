# Glomar Rustls

[![docs.rs](https://img.shields.io/docsrs/glomar-rustls)](https://docs.rs/glomar-rustls)
[![MSRV](https://img.shields.io/crates/msrv/glomar-rustls)](https://crates.io/crates/glomar-rustls)
[![License](https://img.shields.io/crates/l/glomar-rustls)](https://crates.io/crates/glomar-rustls)

> [!CAUTION]
> **No independent audit, not a stable release.** No third party has reviewed
> this code, and while it is 0.x any release may break the API.

A [rustls] `CryptoProvider` backed by [glomar]. Every primitive rustls
uses — AEADs, hashes, HMAC, key exchange, signatures and randomness — comes
from glomar.

The layout follows rustls's own `aws_lc_rs` and `ring` providers, and likewise
covers QUIC, HPKE for Encrypted Client Hello, and session tickets. It supports
every IANA-registered TLS 1.3 and TLS 1.2 algorithm that glomar implements and
rustls can negotiate, including post-quantum key exchange (ML-KEM and hybrids)
and post-quantum signatures (ML-DSA, SLH-DSA).

[rustls]: https://github.com/rustls/rustls
[glomar]: https://crates.io/crates/glomar

## Usage

Install the provider as the process default:

```rust
glomar_rustls::default_provider()
    .install_default()
    .expect("no other provider installed");
```

Or pass it to a single config:

```rust
use std::sync::Arc;

let config = rustls::ClientConfig::builder_with_provider(Arc::new(glomar_rustls::default_provider()))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
```

### Defaults and opt-ins

`default_provider()` uses `DEFAULT_CIPHER_SUITES`, `DEFAULT_KX_GROUPS` and
`DEFAULT_SIG_ALGS`. Items marked ¹ in the tables below are left out of the
defaults:

| Left out | Why |
|---|---|
| `CCM_8` suites | 64-bit tag; IANA does not recommend them |
| Groups defined only by an individual draft, or no RFC yet | Not yet standardised |
| SLH-DSA | Defined only by an individual draft |

To enable everything:

```rust
use rustls::crypto::CryptoProvider;

let provider = CryptoProvider {
    cipher_suites: glomar_rustls::ALL_CIPHER_SUITES.to_vec(),
    kx_groups: glomar_rustls::ALL_KX_GROUPS.to_vec(),
    signature_verification_algorithms: glomar_rustls::SUPPORTED_SIG_ALGS,
    ..glomar_rustls::default_provider()
};
```

Every suite and group is exported by name in `cipher_suite` and `kx_group`, so
you can also narrow the provider:

```rust
use glomar_rustls::{cipher_suite, kx_group};

let provider = CryptoProvider {
    cipher_suites: vec![cipher_suite::TLS13_AES_256_GCM_SHA384],
    kx_groups: vec![kx_group::X25519MLKEM768, kx_group::X25519],
    ..glomar_rustls::default_provider()
};
```

### Session tickets

```rust
config.ticketer = Arc::new(glomar_rustls::Ticketer::new()?);

// or with a chosen AEAD and rotation period:
config.ticketer = Arc::new(
    Ticketer::builder()
        .aead(&aead::XCHACHA20_POLY1305)
        .rotation(Duration::from_secs(2 * 60 * 60))
        .build()?,
);
```

See [Session tickets](#session-tickets-1) for how keys rotate.

## Supported algorithms

Tables are in the provider's order of preference. ¹ = not in the defaults.

### TLS 1.3 cipher suites

| Suite | Code point | QUIC | Specification |
|---|---|:---:|---|
| `TLS13_AES_256_GCM_SHA384` | `0x1302` | ✓ | RFC 8446 |
| `TLS13_AES_128_GCM_SHA256` | `0x1301` | ✓ | RFC 8446 |
| `TLS13_CHACHA20_POLY1305_SHA256` | `0x1303` | ✓ | RFC 8446 |
| `TLS13_AES_128_CCM_SHA256` | `0x1304` | ✓ | RFC 8446 |
| `TLS13_AES_128_CCM_8_SHA256` ¹ | `0x1305` | | RFC 8446 |

QUIC packet and header protection follow RFC 9001, with its per-key usage
limits. RFC 9001 forbids `CCM_8` in QUIC.

### TLS 1.2 cipher suites

All use ephemeral ECDH, so all have forward secrecy.

| Suite | Code point | Specification |
|---|---|---|
| `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384` | `0xc02c` | RFC 5289 |
| `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256` | `0xc02b` | RFC 5289 |
| `TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256` | `0xcca9` | RFC 7905 |
| `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384` | `0xc030` | RFC 5289 |
| `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` | `0xc02f` | RFC 5289 |
| `TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256` | `0xcca8` | RFC 7905 |
| `TLS_ECDHE_ECDSA_WITH_AES_256_CCM` | `0xc0ad` | RFC 7251 |
| `TLS_ECDHE_ECDSA_WITH_AES_128_CCM` | `0xc0ac` | RFC 7251 |
| `TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8` ¹ | `0xc0af` | RFC 7251 |
| `TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8` ¹ | `0xc0ae` | RFC 7251 |

The `ECDSA` suites also authenticate with Ed25519 and Ed448 keys (RFC 8422).
Use `CCM_8` only on constrained devices that need it.

### Key exchange groups

| Group | Code point | Kind | TLS 1.2 | Specification |
|---|---|---|:---:|---|
| `X25519MLKEM768` | `0x11ec` | hybrid | | RFC 10024 |
| `SECP256R1MLKEM768` | `0x11eb` | hybrid | | RFC 10024 |
| `SECP384R1MLKEM1024` | `0x11ed` | hybrid | | RFC 10024 |
| `X25519` | `0x001d` | classical | ✓ | RFC 7748, RFC 8422 |
| `SECP256R1` (P-256) | `0x0017` | classical | ✓ | RFC 8422 |
| `SECP384R1` (P-384) | `0x0018` | classical | ✓ | RFC 8422 |
| `SECP521R1` (P-521) | `0x0019` | classical | ✓ | RFC 8422 |
| `X448` | `0x001e` | classical | ✓ | RFC 7748, RFC 8422 |
| `MLKEM768` ¹ | `0x0201` | post-quantum | | draft-ietf-tls-mlkem |
| `MLKEM1024` ¹ | `0x0202` | post-quantum | | draft-ietf-tls-mlkem |
| `MLKEM512` ¹ | `0x0200` | post-quantum | | draft-ietf-tls-mlkem |
| `MLKEM1024X448` ¹ | `0x11ef` | hybrid | | draft-preussmattsson-tls-mlkem1024-x448 |
| `SECP256R1MLKEM512` ¹ | `0x11e9` | hybrid | | draft-rosomakho-tls-ecdhe-mlkem512 |
| `MLKEM512X25519` ¹ | `0x11ea` | hybrid | | draft-rosomakho-tls-ecdhe-mlkem512 |

A client sends a key share for the first group only, plus that group's
classical half when it is a hybrid. A server that supports only X25519 can
therefore still accept a client preferring `X25519MLKEM768`, with no extra
round trip.

### Signature schemes

Every scheme signs and verifies, for certificates and handshakes alike, unless
noted.

| Family | Schemes | Code points | TLS 1.2 | Specification |
|---|---|---|:---:|---|
| ECDSA | `ecdsa_secp256r1_sha256`, `ecdsa_secp384r1_sha384`, `ecdsa_secp521r1_sha512` | `0x0403`, `0x0503`, `0x0603` | ✓ | RFC 8446 |
| EdDSA | `ed25519`, `ed448` | `0x0807`, `0x0808` | ✓ | RFC 8446, RFC 8410 |
| RSASSA-PSS | `rsa_pss_rsae_sha256`, `_sha384`, `_sha512` | `0x0804`–`0x0806` | ✓ | RFC 8446 |
| RSASSA-PSS, PSS keys ² | `rsa_pss_pss_sha256`, `_sha384`, `_sha512` | `0x0809`–`0x080b` | ✓ | RFC 8446 |
| RSASSA-PKCS1-v1_5 | `rsa_pkcs1_sha256`, `_sha384`, `_sha512` | `0x0401`, `0x0501`, `0x0601` | ✓ | RFC 8446 |
| ML-DSA | `mldsa44`, `mldsa65`, `mldsa87` | `0x0904`–`0x0906` | | draft-ietf-tls-mldsa |
| SLH-DSA ¹ | All 12 sets: SHA2 and SHAKE, 128 / 192 / 256, `s` and `f` | `0x0911`–`0x091c` | | draft-reddy-tls-slhdsa |

² Verification only: keys with RSASSA-PSS parameters cannot be loaded for
signing.

- SLH-DSA is verified only with `SUPPORTED_SIG_ALGS`. Signing needs no opt-in,
  as a key offers its scheme only to peers that advertise it.
- Certificate verification also accepts ECDSA signatures pairing a curve with
  a different hash (e.g. P-256 with SHA-384), as TLS 1.2 and X.509 allow.

### Private keys

`KeyProvider::load_private_key` accepts:

| Format | Key types |
|---|---|
| PKCS #8 | RSA, ECDSA (P-256, P-384, P-521), Ed25519, Ed448, ML-DSA, SLH-DSA |
| PKCS #1 | RSA |
| SEC 1 (RFC 5915 `ECPrivateKey`) | ECDSA |

The key's DER encoding is wiped once parsed. To load a key directly, the `sign`
module has `any_supported_type`, `any_ecdsa_type`, `any_eddsa_type` and
`RsaSigningKey`, as rustls's providers do.

### HPKE (Encrypted Client Hello)

`hpke::ALL_SUPPORTED_SUITES` exposes `glomar::hpke` in base mode for
`rustls::client::EchConfig`: every KEM × KDF × AEAD below (231 suites), so any
ECH configuration glomar can serve matches.

| | Algorithms | Specification |
|---|---|---|
| KEM | DHKEM with P-256, P-384, P-521, X25519, X448 | RFC 9180 |
| KEM | ML-KEM-512, ML-KEM-768, ML-KEM-1024 | draft-ietf-hpke-pq-05 |
| KEM | MLKEM768-P256, MLKEM1024-P384, MLKEM768-X25519 (X-Wing) | draft-ietf-hpke-pq-05 |
| KDF | HKDF-SHA256, HKDF-SHA384, HKDF-SHA512 | RFC 9180 |
| KDF | SHAKE128, SHAKE256, TurboSHAKE128, TurboSHAKE256 (single-stage) | draft-ietf-hpke-pq-05, draft-ietf-hpke-hpke-05 |
| AEAD | AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 | RFC 9180 |

- `hpke::Suite::new(kem, kdf, aead)` builds a single suite. The 15 suites
  named by rustls's AWS-LC provider keep their names, e.g.
  `hpke::DH_KEM_X25519_HKDF_SHA256_AES_128`.
- A post-quantum KEM's private key is its seed (64 bytes for ML-KEM, 32 for
  the hybrids), per draft-ietf-hpke-pq.
- ML-KEM-512 is included for completeness; the draft advises ML-KEM-768 or a
  hybrid instead.
- Export-only suites and PSK mode are left out, as rustls's HPKE API uses
  neither; use `glomar::hpke` directly for them.
- Tested against RFC 9180 and draft-ietf-hpke-pq-05 vectors, and against
  rustls's AWS-LC HPKE where it has the suite.

### Session tickets

`Ticketer` seals tickets under a random key, with a random nonce and the key's
name as associated data.

| Setting | Default | Range / options |
|---|---|---|
| Rotation period | 6 h (key decrypts for 12 h, so a ticket lives 6–12 h; clients are told 6 h) | 1 s to 3.5 days (a key lives at most a week) |
| AEAD | AES-256-GCM-SIV with AES and CLMUL hardware, else XChaCha20-Poly1305 | Any `aead::ALL_ALGORITHMS` entry with a 16-byte tag |
| `scheduled_erasure` | On: thread `glomar-ticket-eraser` replaces and erases keys on schedule (RFC 9325 §3.4) | Off: keys rotate only when a ticket is sealed or opened |

- **Nonce budget.** Keys with nonces under 16 bytes (all but
  XChaCha20-Poly1305) seal at most `2^32` tickets (SP 800-38D §8.3); past that,
  no ticket is issued until rotation. AES-GCM-SIV and AES-SIV-CMAC reveal only
  ticket equality if a nonce ever repeats.
- **Tags are never shortened**, as tickets come from the network.

> [!WARNING]
> A leaked ticket key matters most for TLS 1.2: its tickets carry the master
> secret, which decrypts the recorded session. rustls reissues a ticket with
> the same master secret on every TLS 1.2 resumption, so a session resumed
> within each period never expires, against RFC 9325 §3.4. Where that
> matters, serve TLS 1.3 only.

### Other primitives

| Primitive | Implementation |
|---|---|
| Hashes, HMAC | SHA-256, SHA-384 |
| TLS 1.3 key schedule | HKDF |
| TLS 1.2 key schedule | RFC 5246 PRF with extended master secret (RFC 7627) |
| Randomness | glomar's system RNG |

FIPS mode is not offered: glomar has no FIPS validation, so every algorithm
reports `fips() == false`.

## Not supported

| What | Why |
|---|---|
| FFDHE groups, `DHE_*` suites | No finite-field Diffie-Hellman in glomar yet |
| ARIA, Camellia, SM2 / SM3 / SM4, brainpool curves | Not implemented in glomar |
| AEGIS, integrity-only suites (RFC 9150) | Not implemented in glomar |
| Static RSA, PSK and CBC suites; TLS 1.1 and earlier | Not supported by rustls |
| `ConnectionTrafficSecrets` export (kTLS) for CCM suites | rustls has no CCM variant; returns `UnsupportedOperationError`. AES-GCM and ChaCha20-Poly1305 work. |

## License

Licensed under either [0BSD](https://opensource.org/license/0bsd) or
[Apache-2.0](https://opensource.org/license/apache-2-0), at your option. Unless
you explicitly state otherwise, any contribution intentionally submitted for
inclusion in this crate shall be licensed as above, without any additional
terms or conditions.
