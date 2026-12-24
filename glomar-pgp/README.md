# Glomar PGP

[![docs.rs](https://img.shields.io/docsrs/glomar-pgp)](https://docs.rs/glomar-pgp)
[![MSRV](https://img.shields.io/crates/msrv/glomar-pgp)](https://crates.io/crates/glomar-pgp)
[![License](https://img.shields.io/crates/l/glomar-pgp)](https://crates.io/crates/glomar-pgp)

OpenPGP (RFC 9580) with [rPGP]'s API, backed by [glomar]. Pure Rust, no C,
no build script.

> [!CAUTION]
> Not independently audited. Any 0.x release may break the API.

## Features

- Drop-in for rPGP 0.21.
- Post-quantum keys: ML-KEM and ML-DSA composites, SLH-DSA (RFC 9980).
- Version 4 and 6 keys and messages, SEIPDv1 and SEIPDv2.
- LibrePGP (GnuPG) v5 keys, signatures, Kyber and OCB Encrypted Data.
- Certificate editing: add subkeys, set lifetimes, revoke.
- Unlocks PGP 2 secret keys and decrypts PGP 2 passphrase-encrypted messages.
- Certificate checks by fingerprint, time and intended key use.
- Per-request limits for Argon2 and plaintext output.

## Install

```toml
pgp = { package = "glomar-pgp", version = "0.6" }
```

Some rPGP APIs differ on purpose:
[list](https://docs.rs/glomar-pgp/latest/glomar_pgp/#differences-from-rpgp).

## Example

Sign and encrypt with a v6 key and its v6 encryption subkey.

```rust
let key = SecretKeyParamsBuilder::default()
    .key_type(KeyType::Ed25519)
    .version(KeyVersion::V6)
    .can_sign(true)
    .primary_user_id("Alice <alice@example.org>".into())
    .subkeys(vec![subkey])
    .build()?
    .generate(&mut rng)?;

let cert = key.to_public_key();
let pw = Password::empty();
let mut builder = MessageBuilder::from_bytes("", "Hello!")
    .seipd_v2(
        &mut rng,
        SymmetricKeyAlgorithm::AES256,
        AeadAlgorithm::Ocb,
        ChunkSize::default(),
    );
builder
    .sign(&key.primary_key, pw, HashAlgorithm::Sha512)
    .encrypt_to_key(&mut rng, &cert.public_subkeys[0].key)?;
let encrypted = builder.to_vec(&mut rng)?;
```

`rng` is any rand 0.8 RNG. The
[full example](https://docs.rs/glomar-pgp/latest/glomar_pgp/#example)
also decrypts and verifies.

## Algorithms

| Kind | Algorithms |
|---|---|
| Signing | Ed25519, Ed448, ECDSA, RSA, ML-DSA composites, SLH-DSA |
| Encryption | X25519, X448, ECDH, RSA, ML-KEM composites |
| Ciphers | AES; legacy Camellia, Twofish, IDEA, 3DES, CAST5, Blowfish |
| AEAD | OCB, EAX, GCM |
| Hashes | SHA-2, SHA-3; legacy SHA-1, MD5, RIPEMD-160 (verify only) |
| Passphrases | Argon2, iterated and salted S2K |
| Compression | ZIP, ZLIB, BZip2 |

Use the `legacy` feature only for historical interoperability. It enables
DSA, ElGamal encryption, RSA verification below 2048 bits or with legacy
hashes, and encryption with IDEA, Triple DES, CAST5 or unauthenticated
SED. DSA and ElGamal key generation are unavailable.
[Full list with curves, sizes and specs](https://docs.rs/glomar-pgp/latest/glomar_pgp/#supported-algorithms).

## Imported keys and messages

Call `SignedPublicKey::validate_at` on a current certificate with a trusted
primary fingerprint. Select the primary key or a subkey for its intended
`KeyUsage`. A valid revocation also passes `verify_bindings`.

Allow for up to 2 GiB per Argon2 derivation by default. For a service,
set `DecryptionOptions::set_argon2_limits`, cap concurrent work and read
with `Message::as_data_vec_with_limit`. Release plaintext only after EOF
and successful integrity and signature checks.

## Development

`scripts/api-compat.sh` checks the API against rPGP's;
`tools/allow/api-compat-pgp.allow` lists every difference.

## See also

- [`glomar`](https://crates.io/crates/glomar): the cryptography, with the
  `ring` and `aws-lc-rs` APIs
- [`glomar-rustls`](https://crates.io/crates/glomar-rustls): a rustls provider
- [`glomar-ssh`](https://crates.io/crates/glomar-ssh): SSH with russh's API

## License

Licensed under either [0BSD](https://opensource.org/license/0bsd) or
[Apache-2.0](https://opensource.org/license/apache-2-0), at your option. Unless
you explicitly state otherwise, any contribution intentionally submitted for
inclusion in this crate shall be licensed as above, without any additional
terms or conditions.

[rPGP]: https://github.com/rpgp/rpgp
[glomar]: https://crates.io/crates/glomar
