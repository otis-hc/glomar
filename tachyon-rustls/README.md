# Tachyon Rustls

A [rustls] `CryptoProvider` backed by [tachyon-crypto]: every primitive
rustls uses (AEADs, hashes, HMAC, key exchange, signatures and randomness)
comes from tachyon.

It covers every IANA-registered TLS 1.3 and TLS 1.2 algorithm that tachyon
implements and rustls can negotiate. That includes post-quantum key exchange
(ML-KEM and ECDHE/ML-KEM hybrids) and post-quantum signatures (ML-DSA and
SLH-DSA).

> **Status: unaudited, pre-release.** Do not use it to protect real data yet.

[rustls]: https://github.com/rustls/rustls
[tachyon-crypto]: https://crates.io/crates/tachyon-crypto

## Usage

Install the provider as the process default:

```rust
tachyon_rustls::provider()
    .install_default()
    .expect("no other provider installed");
```

Or pass it to a single config:

```rust
use std::sync::Arc;

let config = rustls::ClientConfig::builder_with_provider(Arc::new(tachyon_rustls::provider()))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
```

Every suite, group and signature algorithm is exported individually, so you
can narrow the provider:

```rust
use rustls::crypto::CryptoProvider;

let provider = CryptoProvider {
    cipher_suites: vec![tachyon_rustls::TLS13_AES_256_GCM_SHA384],
    kx_groups: vec![tachyon_rustls::X25519MLKEM768, tachyon_rustls::X25519],
    ..tachyon_rustls::provider()
};
```

## Supported algorithms

Lists are in the provider's order of preference.

### TLS 1.3 cipher suites

| Suite | Code point | Specification |
|---|---|---|
| `TLS13_AES_256_GCM_SHA384` | `0x1302` | RFC 8446 |
| `TLS13_AES_128_GCM_SHA256` | `0x1301` | RFC 8446 |
| `TLS13_CHACHA20_POLY1305_SHA256` | `0x1303` | RFC 8446 |
| `TLS13_AES_128_CCM_SHA256` | `0x1304` | RFC 8446 |
| `TLS13_AES_128_CCM_8_SHA256` ¹ | `0x1305` | RFC 8446 |

### TLS 1.2 cipher suites

All TLS 1.2 suites use ephemeral ECDH, so they all have forward secrecy.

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

¹ IANA does not recommend the `CCM_8` suites because of their 64-bit tag.
Use them only on constrained devices that need them.

The suites' ECDSA authentication also covers Ed25519 and Ed448 keys
(RFC 8422).

### Key exchange groups

Lists are in the provider's order of preference.

| Group | Code point | Kind | TLS 1.2 | Specification |
|---|---|---|---|---|
| `X25519MLKEM768` | `0x11ec` | hybrid | | RFC 10024 |
| `SECP256R1MLKEM768` | `0x11eb` | hybrid | | RFC 10024 |
| `SECP384R1MLKEM1024` | `0x11ed` | hybrid | | RFC 10024 |
| `X25519` | `0x001d` | classical | ✓ | RFC 7748, RFC 8422 |
| `SECP256R1` (P-256) | `0x0017` | classical | ✓ | RFC 8422 |
| `SECP384R1` (P-384) | `0x0018` | classical | ✓ | RFC 8422 |
| `SECP521R1` (P-521) | `0x0019` | classical | ✓ | RFC 8422 |
| `X448` | `0x001e` | classical | ✓ | RFC 7748, RFC 8422 |
| `MLKEM768` | `0x0201` | post-quantum | | draft-ietf-tls-mlkem |
| `MLKEM1024` | `0x0202` | post-quantum | | draft-ietf-tls-mlkem |
| `MLKEM512` | `0x0200` | post-quantum | | draft-ietf-tls-mlkem |
| `MLKEM1024X448` | `0x11ef` | hybrid | | draft-preussmattsson-tls-mlkem1024-x448 |
| `SECP256R1MLKEM512` | `0x11e9` | hybrid | | draft-rosomakho-tls-ecdhe-mlkem512 |
| `MLKEM512X25519` | `0x11ea` | hybrid | | draft-rosomakho-tls-ecdhe-mlkem512 |

A client sends a key share for the first group only, plus that group's
classical half when it is a hybrid. A server that supports only X25519 can
therefore still accept a client that prefers `X25519MLKEM768`, with no extra
round trip.

The ML-KEM groups and hybrids are TLS 1.3 only.

### Signature schemes

Every scheme below can both sign and verify, for certificates and handshake
signatures alike, except where noted.

| Family | Schemes | Code points | Specification |
|---|---|---|---|
| ECDSA | `ecdsa_secp256r1_sha256`, `ecdsa_secp384r1_sha384`, `ecdsa_secp521r1_sha512` | `0x0403`, `0x0503`, `0x0603` | RFC 8446 |
| EdDSA | `ed25519`, `ed448` | `0x0807`, `0x0808` | RFC 8446, RFC 8410 |
| RSASSA-PSS | `rsa_pss_rsae_sha256`, `_sha384`, `_sha512` | `0x0804`–`0x0806` | RFC 8446 |
| RSASSA-PSS, PSS keys ² | `rsa_pss_pss_sha256`, `_sha384`, `_sha512` | `0x0809`–`0x080b` | RFC 8446 |
| RSASSA-PKCS1-v1_5 | `rsa_pkcs1_sha256`, `_sha384`, `_sha512` | `0x0401`, `0x0501`, `0x0601` | RFC 8446 |
| ML-DSA | `mldsa44`, `mldsa65`, `mldsa87` | `0x0904`–`0x0906` | draft-ietf-tls-mldsa |
| SLH-DSA | all 12 parameter sets: SHA2 and SHAKE, at 128/192/256 bits, each `s` and `f` | `0x0911`–`0x091c` | draft-reddy-tls-slhdsa |

² Verification only: keys with RSASSA-PSS parameters cannot be loaded for
signing.

Certificate verification also accepts ECDSA signatures that pair a curve with
a different hash (for example P-256 with SHA-384), as TLS 1.2 and X.509
allow.

ML-DSA and SLH-DSA are TLS 1.3 only. TLS 1.2 suites authenticate with ECDSA,
EdDSA or RSA.

### Private keys

`KeyProvider::load_private_key` accepts:

- **PKCS #8:** RSA, ECDSA (P-256, P-384, P-521), Ed25519, Ed448, ML-DSA and
  SLH-DSA.
- **PKCS #1:** RSA.
- **SEC1** (RFC 5915 `ECPrivateKey`): ECDSA.

The key's DER encoding is wiped from memory once it has been parsed.

### Other primitives

- **Hashes and HMAC:** SHA-256 and SHA-384.
- **Key schedule:** the HKDF schedule for TLS 1.3, and the RFC 5246 PRF with
  extended master secret (RFC 7627) for TLS 1.2.
- **Randomness:** tachyon's system RNG.

## Not supported

| What | Why |
|---|---|
| FFDHE groups and `DHE_*` suites | tachyon has no finite-field Diffie-Hellman yet |
| ARIA, Camellia, SM2/SM3/SM4, brainpool curves | not implemented in tachyon |
| AEGIS, integrity-only suites (RFC 9150) | not implemented in tachyon |
| Static RSA, PSK and CBC suites, TLS 1.1 and earlier | not supported by rustls |

`ConnectionTrafficSecrets` export (used for kTLS) works for the AES-GCM and
ChaCha20-Poly1305 suites. rustls has no variant for CCM, so exporting keys
for a CCM suite returns `UnsupportedOperationError`.

## License

Licensed under the [0BSD license](https://opensource.org/license/0bsd).

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in
this crate shall be licensed as above, without any additional terms or conditions.