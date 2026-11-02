# Glomar Rustls

[![docs.rs](https://img.shields.io/docsrs/glomar-rustls)](https://docs.rs/glomar-rustls)
[![MSRV](https://img.shields.io/crates/msrv/glomar-rustls)](https://crates.io/crates/glomar-rustls)
[![License](https://img.shields.io/crates/l/glomar-rustls)](https://crates.io/crates/glomar-rustls)

> [!CAUTION]
> Nobody independent has audited this code yet, and while it's on 0.x any
> release may break the API.

A [rustls] `CryptoProvider` backed by [glomar]. Everything rustls needs from a
provider comes from glomar: AEADs, hashes, HMAC, key exchange, signatures and
randomness.

The layout follows rustls's own `aws_lc_rs` and `ring` providers, including QUIC,
HPKE for Encrypted Client Hello, and session tickets. It covers TLS 1.3 and 1.2,
post-quantum key exchange (ML-KEM and its hybrids) and post-quantum signatures
(ML-DSA, SLH-DSA). The
[crate docs](https://docs.rs/glomar-rustls/latest/glomar_rustls/#supported-algorithms)
list every suite, group and scheme.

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

### Choosing algorithms

`default_provider()` leaves out the `CCM_8` suites, which have a 64-bit tag and
which IANA doesn't recommend. It also leaves out SLH-DSA and any group that only
an individual draft defines or that has no RFC yet. To turn everything on:

```rust
use rustls::crypto::CryptoProvider;

let provider = CryptoProvider {
    cipher_suites: glomar_rustls::ALL_CIPHER_SUITES.to_vec(),
    kx_groups: glomar_rustls::ALL_KX_GROUPS.to_vec(),
    signature_verification_algorithms: glomar_rustls::SUPPORTED_SIG_ALGS,
    ..glomar_rustls::default_provider()
};
```

`cipher_suite` and `kx_group` export everything by name, so you can narrow the
provider as well:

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

`Ticketer` seals tickets under a random key, with a random nonce and the key's
name as associated data.

Keys rotate every 6 hours by default, and you can pick anything from 1 second to
3.5 days. A key decrypts for twice its period, so a ticket lives 6 to 12 hours,
and clients are told 6. No key lives more than a week. A thread named
`glomar-ticket-eraser` replaces and erases keys on schedule (RFC 9325 §3.4).
Turn off `scheduled_erasure` and keys rotate only when a ticket is sealed or
opened.

The AEAD defaults to AES-256-GCM-SIV when the CPU has AES and CLMUL instructions,
and XChaCha20-Poly1305 otherwise. Any `aead::ALL_ALGORITHMS` entry with a 16-byte
tag works. Tags are never shortened, since tickets come from the network.

Keys with nonces under 16 bytes, which is all but XChaCha20-Poly1305, seal at
most `2^32` tickets (SP 800-38D §8.3). Past that, no ticket is issued until the
next rotation. AES-GCM-SIV and AES-SIV-CMAC reveal only ticket equality if a
nonce ever repeats.

> [!WARNING]
> A leaked ticket key matters most for TLS 1.2, where tickets carry the master
> secret and so decrypt the recorded session. rustls reissues a ticket with the
> same master secret on every TLS 1.2 resumption, so a session resumed within
> each period never expires, against RFC 9325 §3.4. Where that matters, serve
> TLS 1.3 only.

## Not supported

- FFDHE groups and `DHE_*` suites, ARIA, Camellia, SM2, SM3, SM4, brainpool
  curves, AEGIS and the integrity-only suites of RFC 9150: glomar doesn't
  implement them.
- Static RSA, PSK and CBC suites, and TLS 1.1 and earlier: rustls doesn't support
  them.
- `ConnectionTrafficSecrets` export (kTLS) for CCM suites: rustls has no CCM
  variant, so it returns `UnsupportedOperationError`. AES-GCM and
  ChaCha20-Poly1305 work.
- FIPS mode: glomar has no FIPS validation, so every algorithm reports
  `fips() == false`.

## License

Licensed under either [0BSD](https://opensource.org/license/0bsd) or
[Apache-2.0](https://opensource.org/license/apache-2-0), at your option. Unless
you explicitly state otherwise, any contribution intentionally submitted for
inclusion in this crate shall be licensed as above, without any additional
terms or conditions.
