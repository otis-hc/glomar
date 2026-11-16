# Glomar PGP

[![docs.rs](https://img.shields.io/docsrs/glomar-pgp)](https://docs.rs/glomar-pgp)
[![MSRV](https://img.shields.io/crates/msrv/glomar-pgp)](https://crates.io/crates/glomar-pgp)
[![License](https://img.shields.io/crates/l/glomar-pgp)](https://crates.io/crates/glomar-pgp)

> [!CAUTION]
> Nobody independent has audited this code yet, and while it's on 0.x any
> release may break the API.

OpenPGP (RFC 9580, with RFC 9980's post-quantum algorithms) with [rPGP]'s
API, backed by [glomar]. All of the cryptography comes from glomar: public-key
algorithms, ciphers, AEAD, hashes, key derivation and RSA primes. It's pure
Rust: no C, no assembly but glomar's formally proven curve code, and no build
script.

Code written for rPGP 0.21 ports with a dependency rename, within the limits
below:

```toml
pgp = { package = "glomar-pgp", version = "0.4" }
```

[rPGP]: https://github.com/rpgp/rpgp
[glomar]: https://crates.io/crates/glomar

## Usage

```rust
let key = SecretKeyParamsBuilder::default()
    .key_type(KeyType::Ed25519)
    .version(KeyVersion::V6)
    .can_sign(true)
    .primary_user_id("Alice <alice@example.org>".into())
    .subkeys(vec![subkey])
    .build()?
    .generate(&mut rng)?;

let mut builder = MessageBuilder::from_bytes("", "Hello, world!")
    .seipd_v2(&mut rng, SymmetricKeyAlgorithm::AES256, AeadAlgorithm::Ocb, ChunkSize::default());
builder
    .sign(&key.primary_key, Password::empty(), HashAlgorithm::Sha512)
    .encrypt_to_key(&mut rng, &cert.public_subkeys[0].key)?;
let encrypted = builder.to_vec(&mut rng)?;
```

`rng` is any rand 0.8 RNG. The [crate docs](https://docs.rs/glomar-pgp) have
the full example, decryption and verification included.

## Algorithms

| Kind | Algorithms |
|---|---|
| Signing | Ed25519, Ed448, ECDSA (P-256/384/521, brainpoolP256r1/384r1/512r1, secp256k1), RSA (verification from 1024 bits), EdDSA legacy (Curve25519, and GnuPG's Ed448 to verify), ML-DSA-65+Ed25519, ML-DSA-87+Ed448, SLH-DSA-SHAKE-128s/128f/256s, ML-DSA-65+P-384/brainpoolP384r1, ML-DSA-87+P-521/brainpoolP512r1; legacy DSA (no key generation) |
| Encryption | X25519, X448, ECDH (P-256/384/521, brainpoolP256r1/384r1/512r1, secp256k1, Curve25519 legacy, GnuPG's X448), RSA, ML-KEM-768+X25519, ML-KEM-1024+X448, ML-KEM-768+P-384/brainpoolP384r1, ML-KEM-1024+P-521/brainpoolP512r1; legacy ElGamal (no key generation, encryption to 2048 bits or more) |
| Ciphers and AEAD | AES-128/192/256; OCB, EAX, GCM with AES, GCM with Camellia-128/256; legacy Camellia-192 and Twofish without AEAD; legacy IDEA, Triple DES, CAST5 and Blowfish (CFB only) |
| Hashes | SHA-224/256/384/512, SHA3-256/512; SHA-1 with collision detection, MD5 and RIPEMD-160, to verify and read old S2Ks only |
| Passphrases | Argon2 (memory and passes bounded by `Argon2Limits`), iterated and salted S2K; reading PGP 2's MD5-keyed secret keys (v3 included) and conventional encryption |
| Compression | ZIP, ZLIB |

Version 4 and 6 keys and messages are read and written, with SEIPDv1 and
SEIPDv2; LibrePGP's version 5 keys and signatures and its OCB Encrypted Data
packet are read. The NIST and Brainpool composites are
draft-ietf-openpgp-nist-bp-comp-05's. Version 3 keys get their MD5
fingerprints.

## Differences from rPGP

`scripts/api-compat.sh` checks the API against rPGP's;
`tools/api-compat-pgp.allow` lists every difference.

Left out on purpose:

- Generating DSA keys: glomar does not generate DSA domain parameters.
- Twofish, Camellia-192, and Camellia in OCB or EAX, in AEAD: glomar has
  no AEAD for them.
- Signing and decrypting with RSA keys under 2048 bits or with `e` other
  than 65537, such as PGP 2's: their protection unlocks and their
  signatures verify, but glomar's RSA does not take them.
- Signing with MD5, SHA-1 or RIPEMD-160 (RFC 9580 §9.5).
- BZip2 compression.
- Types of other crates (RustCrypto, dalek, num-bigint, `SmallVec`) in the
  API: public keys are raw encodings or `Mpi`s, the `adapter` signers are
  gone, and `SmallVec` parameters are `Vec` or `IntoIterator`.
- Panics: the deprecated `PublicOrSecret::into_public` and `into_secret`
  return a `Result`, as do the post-quantum `SecretKey::generate`s.

Not supported: the proxy's side of draft-wussler-openpgp-forwarding
(forwardee keys do decrypt forwarded messages), and
draft-ietf-openpgp-persistent-symmetric-keys.

## See also

- [`glomar`](https://crates.io/crates/glomar): the cryptography underneath, with the `ring` and `aws-lc-rs` APIs
- [`glomar-rustls`](https://crates.io/crates/glomar-rustls): a rustls provider
- [`glomar-ssh`](https://crates.io/crates/glomar-ssh): SSH with russh's API

## License

Licensed under either [0BSD](https://opensource.org/license/0bsd) or
[Apache-2.0](https://opensource.org/license/apache-2-0), at your option. Unless
you explicitly state otherwise, any contribution intentionally submitted for
inclusion in this crate shall be licensed as above, without any additional
terms or conditions.
