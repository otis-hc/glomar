# Glomar Rustls

[![docs.rs](https://img.shields.io/docsrs/glomar-rustls)](https://docs.rs/glomar-rustls)
[![MSRV](https://img.shields.io/crates/msrv/glomar-rustls)](https://crates.io/crates/glomar-rustls)
[![License](https://img.shields.io/crates/l/glomar-rustls)](https://crates.io/crates/glomar-rustls)

A [rustls] `CryptoProvider` backed by [glomar]. Pure Rust, no C, no build
script.

> [!CAUTION]
> Not independently audited. Any 0.x release may break the API.

## Features

- TLS 1.3 and 1.2, QUIC, ECH (HPKE), session tickets.
- Post-quantum key exchange by default: `X25519MLKEM768`,
  `SECP256R1MLKEM768`, `SECP384R1MLKEM1024` (RFC 10024).
- Post-quantum signatures: ML-DSA, SLH-DSA.
- Opt-in extras: AEGIS-128L, Ascon, Camellia, ARIA, SEED, Brainpool, secp256k1, FFDHE,
  ShangMi (RFC 8998), GOST (RFC 9367, TLS 1.3 only), TLS 1.2 CBC suites, integrity-only `TLS_SHA256_SHA256`.
- Same layout as rustls's own `ring` and `aws_lc_rs` providers.

## Usage

```toml
[dependencies]
glomar-rustls = "0.6"
rustls = { version = "0.23", default-features = false, features = [
    "std",
    "tls12",
] }
```

Install it as the process default:

```rust
glomar_rustls::default_provider()
    .install_default()
    .expect("no other provider installed");
```

Or pass it to one config:

```rust
let provider = Arc::new(glomar_rustls::default_provider());
let config = ClientConfig::builder_with_provider(provider)
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
```

Turn on every algorithm, for legacy peers:

```rust
let provider = CryptoProvider {
    cipher_suites: glomar_rustls::ALL_CIPHER_SUITES.to_vec(),
    kx_groups: glomar_rustls::ALL_KX_GROUPS.to_vec(),
    signature_verification_algorithms:
        glomar_rustls::SUPPORTED_SIG_ALGS,
    ..glomar_rustls::default_provider()
};
```

Session tickets:

```rust
config.ticketer = Arc::new(glomar_rustls::Ticketer::new()?);
```

## Defaults

| | `default_provider()` |
|---|---|
| Key exchange | ML-KEM hybrids, then P-521, P-384 |
| TLS 1.3 | AES-GCM, ChaCha20-Poly1305, AES-128-CCM |
| TLS 1.2 | ECDHE with AES-GCM, ChaCha20-Poly1305, AES-CCM |
| Signatures | ECDSA, EdDSA, RSA, ML-DSA |

Plain X25519, P-256 are not in the defaults (NSA CNSA advisory,
December 2026); they stay in `ALL_KX_GROUPS`.

## Docs

- [Every suite, group and scheme](https://docs.rs/glomar-rustls/latest/glomar_rustls/#supported-algorithms)
- [What the defaults leave out, and why](https://docs.rs/glomar-rustls/latest/glomar_rustls/#defaults)
- [Session tickets](https://docs.rs/glomar-rustls/latest/glomar_rustls/struct.Ticketer.html)
- [Not supported](https://docs.rs/glomar-rustls/latest/glomar_rustls/#not-supported)

## See also

- [`glomar`](https://crates.io/crates/glomar): the cryptography, with the
  `ring` and `aws-lc-rs` APIs
- [`glomar-ssh`](https://crates.io/crates/glomar-ssh): SSH with russh's API
- [`glomar-pgp`](https://crates.io/crates/glomar-pgp): OpenPGP with rPGP's API

## License

Licensed under either [0BSD](https://opensource.org/license/0bsd) or
[Apache-2.0](https://opensource.org/license/apache-2-0), at your option. Unless
you explicitly state otherwise, any contribution intentionally submitted for
inclusion in this crate shall be licensed as above, without any additional
terms or conditions.

[rustls]: https://github.com/rustls/rustls
[glomar]: https://crates.io/crates/glomar
