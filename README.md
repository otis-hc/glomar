# Glomar

[![docs.rs](https://img.shields.io/docsrs/glomar)](https://docs.rs/glomar)
[![MSRV](https://img.shields.io/crates/msrv/glomar)](https://crates.io/crates/glomar)
[![License](https://img.shields.io/crates/l/glomar)](https://crates.io/crates/glomar)

> [!CAUTION]
> Nobody independent has audited this code yet, and while it's on 0.x any
> release may break the API.

Glomar is a cryptography library in pure Rust, with the same API as
[`ring`](https://github.com/briansmith/ring) and
[`aws-lc-rs`](https://github.com/aws/aws-lc-rs). It links no C and has no
build script; its only assembly is machine code with a formal proof and a few
short inline `asm!` blocks. It runs without an allocator. On x86-64 and
AArch64, constant time is checked on the compiled machine code. It covers post-quantum cryptography
(ML-KEM, ML-DSA, SLH-DSA, hybrid KEMs, HPKE), the modern algorithms and the
legacy ones older protocols still need. To try it in place of `ring` or
`aws-lc-rs`, rename the dependency:

```toml
ring = { package = "glomar", version = "0.5" }
# or
aws-lc-rs = { package = "glomar", version = "0.5" }
```

Code using the algorithms below should keep compiling. A few signatures and
behaviours differ on purpose, mostly where glomar is stricter, and they're
[listed in the docs](https://docs.rs/glomar/latest/glomar/#differences-from-ring-and-aws-lc-rs).

It also has things neither of those crates has, like HPKE with a hybrid
post-quantum KEM:

```rust
use glomar::hpke::{Aead, Kdf, Kem, Suite};

let suite = Suite::new(Kem::MlKem768X25519, Kdf::HkdfSha256, Aead::Aes128Gcm);
let (public_key, private_key) = suite.generate_key_pair()?;

let (enc, mut sender) = suite.setup_sender(public_key.as_ref(), b"info", None)?;
let mut message = b"hello".to_vec();
sender.seal_in_place_append_tag(b"aad", &mut message)?;

let mut recipient = suite.setup_recipient(enc.as_ref(), private_key.as_ref(), b"info", None)?;
assert_eq!(recipient.open_in_place(b"aad", &mut message)?, b"hello");
```

## Protocol crates

Each one has the API of a popular crate, so switching is a dependency rename.
All of their cryptography comes from glomar, so none of them links C either.

| Crate | Replaces | What it is |
|---|---|---|
| [`glomar-rustls`](https://crates.io/crates/glomar-rustls) | rustls's `aws_lc_rs` / `ring` provider | A rustls `CryptoProvider`: TLS 1.3 and 1.2, QUIC, ECH, post-quantum key exchange and signatures |
| [`glomar-ssh`](https://crates.io/crates/glomar-ssh) | [`russh`](https://crates.io/crates/russh) 0.65 | SSH client and server on tokio that works with OpenSSH, including its post-quantum key exchange |
| [`glomar-pgp`](https://crates.io/crates/glomar-pgp) | [`pgp`](https://crates.io/crates/pgp) (rPGP) 0.21 | OpenPGP (RFC 9580) with RFC 9980's post-quantum keys, and it still reads GnuPG and PGP 2 data |

## Why use it

`ring` and `aws-lc-rs` both link C and assembly. Glomar has no C and no build
script. Besides inline `asm!` for optimiser barriers, stack and register wipes,
the cycle counter and Arm's DIT flag, the only assembly is
[s2n-bignum](https://github.com/awslabs/s2n-bignum)'s scalar multiplication
on P-256, P-384, P-521, X25519 and Ed25519, and its field inversions and
point additions and doublings on the NIST curves (x86-64 with BMI2 and ADX, and
`AArch64`, on Unix other than Apple's),
as the exact bytes its HOL Light proofs show correct, memory safe and
constant time. Its runtime dependencies are `getrandom` (plus
`wasm-bindgen` on `wasm32-unknown-unknown` with the `wasm-js` feature) and,
on x86 and `AArch64`, [`cpu-dispatch`](https://crates.io/crates/cpu-dispatch)
for feature detection, so it cross-compiles to any target Rust supports. `unsafe` is denied across the
crate and allowed one item at a time, each with a stated reason and an
automated check: a test, an
audit of the inline `asm!`, or s2n-bignum's theorems.

Field and scalar arithmetic for every curve is
[fiat-crypto](https://github.com/mit-plv/fiat-crypto)'s generated Rust,
machine-checked in Coq. Everything written by hand on top of it is tested
against NIST ACVP, Wycheproof and RFC vectors and compared byte for byte with
`ring`, `aws-lc-rs`, dalek and RustCrypto. It's also fuzzed against them.

Constant time is checked on the compiled output. The code is disassembled under
14 compiler configurations on x86-64 and 12 on AArch64, and audited against
Intel's DOIT and Arm's DIT instruction lists, then run under Valgrind with
secrets marked as tainted. Panics get similar
treatment: lints forbid the panicking constructs, and a link-time audit fails if
any panic path survives optimisation.

Compared with RustCrypto, you get one crate instead of one per algorithm. It's
faster in most cases, and constant time is checked, not left to each crate.

[SECURITY.md](https://tee-git.com/hacer-bark/glomar/src/branch/main/SECURITY.md) says
exactly what is guaranteed, what is best effort and what is out of scope. Read
it before depending on this crate.

## When to use something else

- **You need an audit or a certificate.** Nobody has audited glomar yet, and it
  has no FIPS 140-3 validation. `aws-lc-rs` has a FIPS mode.
- **You need the fastest elliptic curves.** Post-quantum algorithms,
  AES-GCM-SIV and bulk SHA-512 match or beat `aws-lc-rs`, which uses
  hand-written assembly. Elliptic curves are slower: blinded, and wiped after
  every call. On fiat-crypto's portable code (CPUs without BMI2 and ADX, Apple
  platforms, other targets), P-256, P-384, P-521, X25519 and Ed25519 are 1.4 to
  3 times slower. Very short messages are slower too,
  because setup costs dominate there.
- **You need a stable API.** Until 1.0, any minor release may break it.

## Algorithms

| Module | What's in it |
|---|---|
| [`aead`](https://docs.rs/glomar/latest/glomar/aead/) | AES-GCM, AES-GCM-SIV, AES-CCM, AES-OCB, AES-SIV, AES-EAX, ChaCha20-Poly1305, XChaCha20-Poly1305, XAES-256-GCM, XSalsa20-Poly1305 (`NaCl` `crypto_secretbox`), Salsa20-Poly1305, AEGIS-128L, AEGIS-256, AEGIS-128X2/X4, AEGIS-256X2/X4, Ascon-AEAD128 (SP 800-232), SM4-GCM, SM4-CCM, Camellia-GCM (legacy), AES-CBC-HMAC-SHA2 (JWE), libsodium's secretstream, QUIC header protection, OpenSSH's ChaCha20-Poly1305 |
| [`crypto_box`](https://docs.rs/glomar/latest/glomar/crypto_box/) | `NaCl`'s `crypto_box` and libsodium's sealed boxes |
| [`cipher`](https://docs.rs/glomar/latest/glomar/cipher/) | AES in CTR, CFB, CBC, ECB and XTS; SM4; Camellia, Twofish, DES, 3DES, CAST5, IDEA and Blowfish (legacy) |
| [`digest`](https://docs.rs/glomar/latest/glomar/digest/), [`blake2`](https://docs.rs/glomar/latest/glomar/blake2/) | SHA-2, SHA-3, SHAKE, cSHAKE, TurboSHAKE, BLAKE2b and BLAKE2s (keyed too), Ascon-Hash256 and Ascon-XOF128, SM3; SHA-1 (also with Git's collision detection), MD5 and RIPEMD-160 (legacy) |
| [`hmac`](https://docs.rs/glomar/latest/glomar/hmac/), [`cmac`](https://docs.rs/glomar/latest/glomar/cmac/), [`gmac`](https://docs.rs/glomar/latest/glomar/gmac/), [`kmac`](https://docs.rs/glomar/latest/glomar/kmac/), [`umac`](https://docs.rs/glomar/latest/glomar/umac/) | The MACs they're named after |
| [`hkdf`](https://docs.rs/glomar/latest/glomar/hkdf/), [`pbkdf2`](https://docs.rs/glomar/latest/glomar/pbkdf2/), [`argon2`](https://docs.rs/glomar/latest/glomar/argon2/), [`kdf`](https://docs.rs/glomar/latest/glomar/kdf/), [`tls_prf`](https://docs.rs/glomar/latest/glomar/tls_prf/) | HKDF, PBKDF2, Argon2d/i/id (RFC 9106), SP 800-108 and SP 800-56C KDFs, the TLS 1.2 PRF |
| [`tls_cbc`](https://docs.rs/glomar/latest/glomar/tls_cbc/) | TLS 1.2 MAC-then-encrypt CBC records, opened in constant time (legacy) |
| [`key_wrap`](https://docs.rs/glomar/latest/glomar/key_wrap/) | AES-KW, AES-KWP |
| [`agreement`](https://docs.rs/glomar/latest/glomar/agreement/) | X25519, X448, ECDH on P-256, P-384, P-521, secp256k1, Brainpool and SM2 |
| [`signature`](https://docs.rs/glomar/latest/glomar/signature/) | Ed25519, Ed448, Red25519 (I2P), ECDSA on the same curves, SM2, RSA, ML-DSA (FIPS 204), SLH-DSA (FIPS 205), DSA (legacy) |
| [`rsa`](https://docs.rs/glomar/latest/glomar/rsa/) | PKCS#1 v1.5, PSS, OAEP, key generation |
| [`kem`](https://docs.rs/glomar/latest/glomar/kem/) | ML-KEM (FIPS 203), X-Wing, MLKEM768-P256, MLKEM1024-P384, NTRU Prime (`sntrup*`, `ntrulpr*`), HQC, FrodoKEM and eFrodoKEM |
| [`hpke`](https://docs.rs/glomar/latest/glomar/hpke/) | HPKE (RFC 9180), with ML-KEM and its hybrids |
| [`dhe`](https://docs.rs/glomar/latest/glomar/dhe/) | Finite-field Diffie-Hellman over RFC 7919's FFDHE and RFC 3526's MODP groups |
| [`sm2`](https://docs.rs/glomar/latest/glomar/sm2/) | SM2 public-key encryption (GB/T 32918.4) |
| [`elgamal`](https://docs.rs/glomar/latest/glomar/elgamal/) | OpenPGP's ElGamal encryption (legacy) |
| [`zeroize`](https://docs.rs/glomar/latest/glomar/zeroize/) | `Zeroize` and `Zeroizing`, a replacement for the `zeroize` crate's, and `scrub_stack`, which wipes the stack and registers your own code used |
| [`hazmat`](https://docs.rs/glomar/latest/glomar/hazmat/) | Raw primitives that are easy to misuse on their own: ChaCha20, XChaCha20, Salsa20, XSalsa20 and HSalsa20, Poly1305, SipHash-2-4, Threefish-256/512/1024, Elligator 2 |

Each module's docs give the exact variants and standards. Legacy algorithms are
there to read and write what older protocols require, and each one says how
weak it is. The broken ones carry `ring`'s `_FOR_LEGACY_USE_ONLY` suffix.

## Configuration

The `std` feature is on by default and adds a per-thread DRBG behind
`SystemRandom`. Turn it off for `no_std`; `alloc` alone adds `Zeroize` for
`Vec`, `String` and `Box<[T]>`. Nothing in the crate allocates, with or
without them. The `wasm-js` feature gets randomness from Web Crypto on
`wasm32-unknown-unknown`, for browsers, workers and Node.js.

Two more options are `--cfg` flags, so no dependency can switch them on for
you. Set them in the application's `.cargo/config.toml`:

```toml
[build]
rustflags = ['--cfg', 'glomar_rng="os"']
```

`glomar_rng` picks the randomness source, `"os"` or `"drbg"`
([details](https://docs.rs/glomar/latest/glomar/rand/)).
`glomar_static_dispatch` turns off runtime CPU detection, for builds that
target exactly the machine they run on.

## Platforms

MSRV is Rust 1.95. Every Rust target builds, `no_std` included, but the
guarantees vary:

| Target | Constant time | Wiping secrets |
|---|---|---|
| x86-64, AArch64 | Checked on the machine code | `asm!` barrier; stack and registers wiped in `asm!` |
| 32-bit x86 | Same code and barriers, machine code unchecked | `asm!` barrier; stack and registers wiped in `asm!` |
| Arm, RISC-V, LoongArch, s390x, Arm64EC | `asm!` barriers, software paths only | `asm!` barrier; stack wiped through a zeroed local |
| Everything else (WebAssembly, PowerPC, MIPS, SPARC, …) | **Best effort**, volatile reads in place of barriers | As the `zeroize` crate: volatile writes; stack wiped through a zeroed local |

> [!WARNING]
> Don't count on constant time under WebAssembly for secrets an attacker on the
> same machine can time. V8, SpiderMonkey and Wasmtime all recompile the module
> with optimisations no Rust-side barrier can reach.

On x86 and AArch64, glomar uses the CPU's crypto and vector instructions when
they're there: AES-NI, VAES, PCLMULQDQ, SHA-NI, GFNI, AVX2 and AVX-512 on x86,
and the Armv8 cryptographic extensions on AArch64. It picks them at run time, and
[`cpu`](https://docs.rs/glomar/latest/glomar/cpu/) reports which implementation
each primitive uses. x86 without SSE2 (soft-float targets such as
`x86_64-unknown-uefi` and `x86_64-unknown-none`, and i586) takes the software
paths alone and never touches vector registers, as kernels and firmware need.

## License

Licensed under either [0BSD](https://opensource.org/license/0bsd) or
[Apache-2.0](https://opensource.org/license/apache-2-0), at your option. Unless
you explicitly state otherwise, any contribution intentionally submitted for
inclusion in this crate shall be licensed as above, without any additional
terms or conditions.

Vendored code and test vectors keep their upstream licenses, next to them in
`vendor/` and `vectors/`.

Glomar is an independent project, not affiliated with or endorsed by the
developers of `ring` or AWS-LC. Those names are used only to describe
compatibility.

## The name

The *Hughes Glomar Explorer* was built for the CIA, under a deep-sea mining
cover story, to raise the sunken Soviet submarine K-129 from about 5 km down
(Project Azorian, 1974). Asked about it under the Freedom of Information Act,
the CIA would "neither confirm nor deny" that any records existed. Courts have
accepted that answer since *Phillippi v. CIA* (1976), and it's still called a
Glomar response.

Secrets here stay on the sea floor too. Neither timing nor error paths should
confirm or deny anything about them.
