# Glomar Rustls

[![docs.rs](https://img.shields.io/docsrs/glomar-rustls)](https://docs.rs/glomar-rustls)
[![MSRV](https://img.shields.io/crates/msrv/glomar-rustls)](https://crates.io/crates/glomar-rustls)
[![License](https://img.shields.io/crates/l/glomar-rustls)](https://crates.io/crates/glomar-rustls)

> [!CAUTION]
> Nobody independent has audited this code yet, and while it's on 0.x any
> release may break the API.

A [rustls] `CryptoProvider` backed by [glomar]. Everything rustls needs from a
provider comes from glomar: AEADs, hashes, HMAC, key exchange, signatures and
randomness. It's pure Rust: no C, no assembly but glomar's formally proven
curve code, and no build script, so it cross-compiles wherever Rust does.

The layout follows rustls's own `aws_lc_rs` and `ring` providers, including QUIC,
HPKE for Encrypted Client Hello, and session tickets. It covers TLS 1.3 and 1.2,
post-quantum key exchange (ML-KEM and its hybrids) and post-quantum signatures
(ML-DSA, SLH-DSA), the AEGIS-128L and Ascon TLS 1.3 suites, and for older or
regional peers FFDHE, Brainpool, secp256k1, Camellia, ShangMi (SM2, SM3, SM4;
RFC 8998), the TLS 1.2 CBC suites, RFC 9150's integrity-only
`TLS13_SHA256_SHA256` and, to verify only, TLS 1.2's SHA-1 signatures. The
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

`default_provider()` offers RFC 10024's ML-KEM hybrids first
(`X25519MLKEM768`, `SECP256R1MLKEM768`, `SECP384R1MLKEM1024`), then P-521
and P-384. Plain X25519, P-256 and X448 are left out, following the NSA's
December 2026 advisory, which lists curves other than P-384 and P-521 as not
approved under CNSA; `ALL_KX_GROUPS` still has them for peers without a
hybrid, P-521 or P-384.

It leaves out the `CCM_8` suites, which have a 64-bit tag and
which IANA doesn't recommend. It also leaves out SLH-DSA, AEGIS, Ascon and
anything else that only a draft defines or that has no RFC yet, and the legacy
and regional options: Brainpool, secp256k1, Camellia, ShangMi, the FFDHE
groups (far slower than ECDHE), the TLS 1.2 `DHE` suites (RFC 10015 forbids
them), the CBC suites (RFC 9325 discourages them without `encrypt_then_mac`,
which rustls can't negotiate; glomar opens them in constant time against
Lucky Thirteen), `TLS13_SHA256_SHA256` (no encryption at all) and SHA-1
signatures (RFC 9155 forbids them). These stay available as a fallback for
legacy peers. To turn everything on:

```rust
use rustls::crypto::CryptoProvider;

let provider = CryptoProvider {
    cipher_suites: glomar_rustls::ALL_CIPHER_SUITES.to_vec(),
    kx_groups: glomar_rustls::ALL_KX_GROUPS.to_vec(),
    signature_verification_algorithms: glomar_rustls::SUPPORTED_SIG_ALGS,
    ..glomar_rustls::default_provider()
};
```

rustls refuses a provider with `DHE` suites but no FFDHE group, so narrowing
`kx_groups` under `ALL_CIPHER_SUITES` needs one of those, or no `DHE` suites.

A server that must accept TLS 1.3 client certificates on RSA keys that sign
only PKCS #1 v1.5 (some smart cards and TPMs) can verify them with
`CLIENT_AUTH_SIG_ALGS`, which adds RFC 9963's `rsa_pkcs1_*_legacy` schemes.
Give it only to the client-certificate verifier: clients must never offer them.

`cipher_suite` and `kx_group` export everything by name, so you can narrow the
provider as well:

```rust
use glomar_rustls::{cipher_suite, kx_group};

let provider = CryptoProvider {
    cipher_suites: vec![cipher_suite::TLS13_AES_256_GCM_SHA384],
    kx_groups: vec![kx_group::X25519MLKEM768, kx_group::SECP521R1],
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
tag that takes associated data works (not the `NaCl` `XSALSA20_POLY1305` or
`SALSA20_POLY1305`). Tags are never shortened, since tickets come from the network.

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

- ARIA, SEED, GOST and the Belarusian `BELT`/`BASH`/`bign` suites: glomar
  doesn't implement them.
- `TLS_AEGIS_256_SHA512` and `TLS_SHA384_SHA384`: their keys and IVs don't
  fit rustls's 32-byte key slot. AEGIS-128L, Ascon and `TLS_SHA256_SHA256`
  fit, with the IV derived alongside the key or from the traffic secret.
- `encrypt_then_mac` (RFC 7366) for the CBC suites: rustls can't negotiate
  the extension.
- Static RSA, PSK, anonymous and NULL suites, and TLS 1.1 and earlier: rustls
  doesn't support them. Nor DSA in TLS 1.2, so no `DHE_DSS` suites.
- Single DES (`TLS_DHE_RSA_WITH_DES_CBC_SHA`): RFC 5469 forbids it in
  TLS 1.2.
- SHA-1 signatures in certificates, and signing with SHA-1 at all.
- Brainpool signatures in TLS 1.2 handshakes: keys sign with RFC 8734's
  TLS 1.3 schemes only. Brainpool certificates verify in both versions.
- As a TLS 1.2 client, `DHE` with servers whose parameters aren't one of RFC
  7919's groups: rustls matches them against those, and OpenSSL's defaults,
  for one, aren't.
- `ConnectionTrafficSecrets` export (kTLS) for CCM, Camellia, AEGIS, Ascon,
  SM4, CBC and integrity-only suites: rustls has no variant for them, so it
  returns `UnsupportedOperationError`. AES-GCM and ChaCha20-Poly1305 work.
- FIPS mode: glomar has no FIPS validation, so every algorithm reports
  `fips() == false`.

## See also

- [`glomar`](https://crates.io/crates/glomar): the cryptography underneath, with the `ring` and `aws-lc-rs` APIs
- [`glomar-ssh`](https://crates.io/crates/glomar-ssh): SSH with russh's API
- [`glomar-pgp`](https://crates.io/crates/glomar-pgp): OpenPGP with rPGP's API

## License

Licensed under either [0BSD](https://opensource.org/license/0bsd) or
[Apache-2.0](https://opensource.org/license/apache-2-0), at your option. Unless
you explicitly state otherwise, any contribution intentionally submitted for
inclusion in this crate shall be licensed as above, without any additional
terms or conditions.
