# Glomar

[![docs.rs](https://img.shields.io/docsrs/glomar)](https://docs.rs/glomar)
[![MSRV](https://img.shields.io/crates/msrv/glomar)](https://crates.io/crates/glomar)
[![License](https://img.shields.io/crates/l/glomar)](https://crates.io/crates/glomar)

> [!CAUTION]
> Nobody independent has audited this code yet, and while it's on 0.x any
> release may break the API.

Cryptography in pure Rust, behind the same API as
[`ring`](https://github.com/briansmith/ring) and
[`aws-lc-rs`](https://github.com/aws/aws-lc-rs). To try it, rename the
dependency:

```toml
ring = { package = "glomar", version = "0.2" }
# or
aws-lc-rs = { package = "glomar", version = "0.2" }
```

Code using the algorithms below should keep compiling. A few signatures and
behaviours differ on purpose, mostly where glomar is stricter, and they're
[listed in the docs](https://docs.rs/glomar/latest/glomar/#differences-from-ring-and-aws-lc-rs).
For TLS there's a rustls provider,
[`glomar-rustls`](https://crates.io/crates/glomar-rustls).

It also has things neither of those crates does, like HPKE with a hybrid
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

## Why use it

`ring` and `aws-lc-rs` both link C and assembly. Glomar has no C, no linked
assembly and no build script, and its only runtime dependency is `getrandom`
(plus `wasm-bindgen` on `wasm32-unknown-unknown` with the `wasm-js` feature).
`unsafe` is denied across the crate and allowed one item at a time, each with
a stated reason.

Field and scalar arithmetic for every curve is
[fiat-crypto](https://github.com/mit-plv/fiat-crypto)'s generated Rust,
machine-checked in Coq. Everything written by hand on top of it runs against
NIST ACVP, Wycheproof and RFC vectors, gets compared byte for byte with `ring`,
`aws-lc-rs`, dalek and RustCrypto, and is fuzzed against them.

Constant time is checked on the compiled output. Eight compiler configurations
are disassembled and audited against Intel's DOIT instruction list, then run
under Valgrind with secrets marked as tainted. Panics get similar treatment:
lints forbid the panicking constructs, and a link-time audit fails if any panic
path survives optimisation.

Even with no hand-written assembly, performance stays close to `aws-lc-rs`.

Compared with RustCrypto, you get one crate instead of one per algorithm, it's
faster in most cases, and constant time is checked rather than left to each
crate.

[SECURITY.md](https://docs.rs/crate/glomar/latest/source/SECURITY.md) says
exactly what is guaranteed, what is best effort and what is out of scope. Read
it before depending on this crate.

## Algorithms

| Module | What's in it |
|---|---|
| [`aead`](https://docs.rs/glomar/latest/glomar/aead/) | AES-GCM, AES-GCM-SIV, AES-CCM, AES-OCB, AES-SIV, AES-EAX, ChaCha20-Poly1305, XChaCha20-Poly1305, QUIC header protection, OpenSSH's ChaCha20-Poly1305 |
| [`cipher`](https://docs.rs/glomar/latest/glomar/cipher/), [`chacha`](https://docs.rs/glomar/latest/glomar/chacha/) | AES in CTR, CFB, CBC, ECB and XTS; Camellia and Twofish (legacy); raw ChaCha20 and XChaCha20 |
| [`digest`](https://docs.rs/glomar/latest/glomar/digest/), [`blake2`](https://docs.rs/glomar/latest/glomar/blake2/) | SHA-1 (also with Git's collision detection), SHA-2, SHA-3, SHAKE, cSHAKE, TurboSHAKE, BLAKE2b and BLAKE2s (keyed too); MD5 and RIPEMD-160 (legacy) |
| [`hmac`](https://docs.rs/glomar/latest/glomar/hmac/), [`cmac`](https://docs.rs/glomar/latest/glomar/cmac/), [`gmac`](https://docs.rs/glomar/latest/glomar/gmac/), [`kmac`](https://docs.rs/glomar/latest/glomar/kmac/), [`poly1305`](https://docs.rs/glomar/latest/glomar/poly1305/), [`siphash`](https://docs.rs/glomar/latest/glomar/siphash/) | The MACs and PRF they're named after |
| [`hkdf`](https://docs.rs/glomar/latest/glomar/hkdf/), [`pbkdf2`](https://docs.rs/glomar/latest/glomar/pbkdf2/), [`argon2`](https://docs.rs/glomar/latest/glomar/argon2/), [`kdf`](https://docs.rs/glomar/latest/glomar/kdf/), [`tls_prf`](https://docs.rs/glomar/latest/glomar/tls_prf/) | HKDF, PBKDF2, Argon2d/i/id, SP 800-108 and SP 800-56C KDFs, the TLS 1.2 PRF |
| [`key_wrap`](https://docs.rs/glomar/latest/glomar/key_wrap/) | AES-KW, AES-KWP |
| [`threefish`](https://docs.rs/glomar/latest/glomar/threefish/) | Threefish-256, -512 and -1024, Skein's tweakable block ciphers |
| [`agreement`](https://docs.rs/glomar/latest/glomar/agreement/) | X25519, X448, ECDH on P-256, P-384, P-521, secp256k1 and Brainpool |
| [`elligator2`](https://docs.rs/glomar/latest/glomar/elligator2/) | Elligator 2 map and inverse for X25519 public keys |
| [`signature`](https://docs.rs/glomar/latest/glomar/signature/) | Ed25519, Ed448, Red25519 (I2P), ECDSA on the same curves, RSA, ML-DSA, SLH-DSA, DSA (legacy) |
| [`rsa`](https://docs.rs/glomar/latest/glomar/rsa/) | PKCS#1 v1.5, PSS, OAEP, key generation |
| [`elgamal`](https://docs.rs/glomar/latest/glomar/elgamal/) | OpenPGP's ElGamal encryption (legacy) |
| [`kem`](https://docs.rs/glomar/latest/glomar/kem/) | ML-KEM, X-Wing, MLKEM768-P256, MLKEM1024-P384, NTRU Prime (`sntrup*`, `ntrulpr*`) |
| [`hpke`](https://docs.rs/glomar/latest/glomar/hpke/) | RFC 9180, with ML-KEM and its hybrids |

Each module's docs give the exact variants and standards. All of the
post-quantum code runs without an allocator.

## Configuration

The `std` feature is on by default and adds a per-thread DRBG behind
`SystemRandom`. Turn it off for `no_std`. The `wasm-js` feature gets randomness
from Web Crypto on `wasm32-unknown-unknown`, for browsers, workers and Node.js.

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

MSRV is Rust 1.94. Every Rust target builds, `no_std` included, but the
guarantees vary:

| Target | Constant time | Wiping secrets |
|---|---|---|
| x86-64 | Checked on the machine code | `asm!` barrier |
| AArch64, 32-bit x86 | Same code and barriers, machine code unchecked | `asm!` barrier |
| Arm, RISC-V, LoongArch, s390x, Arm64EC | `asm!` barriers, software paths only | `asm!` barrier |
| Everything else (WebAssembly, PowerPC, MIPS, SPARC, …) | **Best effort**, volatile reads in place of barriers | Volatile writes |

> [!WARNING]
> Don't count on constant time under WebAssembly for secrets an attacker on the
> same machine can time. V8, SpiderMonkey and Wasmtime all recompile the module
> with optimisations no Rust-side barrier can reach.

x86 and AArch64 use their hardware crypto instructions when available, and
[`cpu`](https://docs.rs/glomar/latest/glomar/cpu/) reports which implementation
each primitive picked.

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
