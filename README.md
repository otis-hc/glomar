# Glomar

[![docs.rs](https://img.shields.io/docsrs/glomar)](https://docs.rs/glomar)
[![MSRV](https://img.shields.io/crates/msrv/glomar)](https://crates.io/crates/glomar)
[![License](https://img.shields.io/crates/l/glomar)](https://crates.io/crates/glomar)

Pure-Rust cryptography with the APIs of [`ring`] and [`aws-lc-rs`].
Constant time is checked on the compiled machine code.

> [!CAUTION]
> Not independently audited. Any 0.x release may break the API.

## Install

Rename the dependency you already have:

```toml
ring = { package = "glomar", version = "0.6" }
# or
aws-lc-rs = { package = "glomar", version = "0.6" }
```

A few signatures and checks differ on purpose, mostly where glomar is stricter
([list](https://docs.rs/glomar/latest/glomar/#differences-from-ring-and-aws-lc-rs)).

## Example

HPKE with a hybrid post-quantum KEM:

```rust
use glomar::hpke::{Aead, Kdf, Kem, Suite};

let suite = Suite::new(
    Kem::MlKem768X25519,
    Kdf::HkdfSha256,
    Aead::Aes128Gcm,
);
let (pk, sk) = suite.generate_key_pair()?;

let (enc, mut tx) = suite.setup_sender(pk.as_ref(), b"info", None)?;
let mut msg = b"hello".to_vec();
tx.seal_in_place_append_tag(b"aad", &mut msg)?;

let mut rx = suite.setup_recipient(
    enc.as_ref(),
    sk.as_ref(),
    b"info",
    None,
)?;
assert_eq!(rx.open_in_place(b"aad", &mut msg)?, b"hello");
```

## Features

- **No C, no build script.** The only assembly is formally verified
  [s2n-bignum] curve code and short inline `asm!` (barriers, wipes, CPU flags).
- **No allocator.** Works in `no_std`.
- **Constant time, checked.** The compiled code is disassembled and checked
  against Intel DOIT / Arm DIT instruction lists, then run under Valgrind with
  secrets marked tainted (x86-64, AArch64).
- **No panics.** Lints forbid panicking code; a link-time audit checks that no
  panic path survives optimisation.
- **Verified field arithmetic.** Every curve uses [fiat-crypto]'s Coq-proven code.
- **Tested against others.** NIST ACVP, Wycheproof and RFC vectors, and
  byte-for-byte differential fuzzing against `ring`, `aws-lc-rs`, dalek and
  RustCrypto.
- **Post-quantum.** ML-KEM, ML-DSA, SLH-DSA, hybrid KEMs, HPKE, FrodoKEM, HQC,
  NTRU Prime, UOV.
- **Legacy too.** The old algorithms that OpenPGP, SSH and TLS 1.2 still need,
  each marked with how weak it is.

[SECURITY.md] says what is guaranteed, what is best effort and what is out of
scope.

## Algorithms

- **AEAD:** AES-GCM, AES-GCM-SIV, AES-CCM, AES-OCB, AES-SIV, AES-EAX,
  (X)ChaCha20-Poly1305, XAES-256-GCM, AEGIS, Ascon, (X)Salsa20-Poly1305,
  SM4-GCM/CCM, ARIA-GCM, SEED-GCM/CCM, Kuznyechik-MGM, Magma-MGM, libsodium
  secretstream
- **Hashes and MACs:** SHA-2, SHA-3, SHAKE, BLAKE2, Ascon-Hash, SM3, Streebog,
  HMAC, CMAC, GMAC, KMAC, UMAC
- **KDFs:** HKDF, PBKDF2, Argon2, SP 800-108, SP 800-56C, TLS 1.2 PRF, GOST KDF
  trees
- **Key wrap:** AES-KW, AES-KWP, Camellia-KW, GOST KExp15
- **Key agreement:** X25519, X448, ECDH (NIST, secp256k1, Brainpool, SM2,
  GOST), GOST VKO, finite-field DH
- **Public-key encryption:** HPKE, RSA-OAEP, NaCl `crypto_box`, SM2
- **Signatures:** Ed25519, Ed448, ECDSA, RSA, ML-DSA, SLH-DSA, UOV, SM2,
  GOST R 34.10-2012
- **KEMs:** ML-KEM, X-Wing, ML-KEM + ECDH hybrids, NTRU Prime, HQC, FrodoKEM
- **Legacy:** SHA-1, MD5, RIPEMD-160, DES, 3DES, CAST5, IDEA, Blowfish,
  Camellia, Twofish, DSA, ElGamal

Exact variants and standards are in each module's
[docs](https://docs.rs/glomar/latest/glomar/#modules).

## Protocol crates

Each one is a drop-in rename of a popular crate.

| Crate | Replaces |
|---|---|
| [`glomar-rustls`] | rustls's `ring` / `aws_lc_rs` provider |
| [`glomar-ssh`] | [`russh`] 0.65 |
| [`glomar-pgp`] | [`pgp`] (rPGP) 0.21 |

## When to use something else

- **You need an audit or FIPS 140-3.** Glomar has neither. `aws-lc-rs` has a
  FIPS mode.
- **You need the fastest elliptic curves.** Curve operations are blinded and
  wiped after every call. Without BMI2 and ADX, or on Apple platforms, P-256,
  P-384, P-521, X25519 and Ed25519 are 1.5–3× slower than `aws-lc-rs`.
  Very short messages are slower too. Post-quantum, AES-GCM-SIV and bulk
  SHA-512 match or beat it.
- **You need a stable API.** Not before 1.0.

## Docs

- [Feature flags and `--cfg` options](https://docs.rs/glomar/latest/glomar/#feature-flags)
- [Platform guarantees](https://docs.rs/glomar/latest/glomar/#platforms)
- [Legacy algorithms](https://docs.rs/glomar/latest/glomar/#legacy-algorithms)
- [SECURITY.md]

MSRV: Rust 1.95.

## License

Licensed under either [0BSD](https://opensource.org/license/0bsd) or
[Apache-2.0](https://opensource.org/license/apache-2-0), at your option. Unless
you explicitly state otherwise, any contribution intentionally submitted for
inclusion in this crate shall be licensed as above, without any additional
terms or conditions.

Vendored code and test vectors keep their upstream licenses (`vendor/`, `vectors/`).

Not affiliated with `ring` or AWS-LC; their names only describe compatibility.

The name comes from the *Hughes Glomar Explorer* and the "neither confirm nor
deny" Glomar response.

[`ring`]: https://crates.io/crates/ring
[`aws-lc-rs`]: https://crates.io/crates/aws-lc-rs
[`glomar-rustls`]: https://crates.io/crates/glomar-rustls
[`glomar-ssh`]: https://crates.io/crates/glomar-ssh
[`glomar-pgp`]: https://crates.io/crates/glomar-pgp
[`russh`]: https://crates.io/crates/russh
[`pgp`]: https://crates.io/crates/pgp
[s2n-bignum]: https://github.com/awslabs/s2n-bignum
[fiat-crypto]: https://github.com/mit-plv/fiat-crypto
[SECURITY.md]: https://tee-git.com/hacer-bark/glomar/src/branch/main/SECURITY.md
