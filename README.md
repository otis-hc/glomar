# Glomar

[![docs.rs](https://img.shields.io/docsrs/glomar)](https://docs.rs/glomar)
[![MSRV](https://img.shields.io/crates/msrv/glomar)](https://crates.io/crates/glomar)
[![License](https://img.shields.io/crates/l/glomar)](https://crates.io/crates/glomar)

> [!CAUTION]
> **No independent audit, not a stable release.** No third party has reviewed
> this code, and while it is 0.x any release may break the API.

Constant-time cryptography in pure Rust, with an API compatible with both
[`ring`](https://github.com/briansmith/ring) and
[`aws-lc-rs`](https://github.com/aws/aws-lc-rs).

## The name

The *Hughes Glomar Explorer* was built for the CIA, under a deep-sea mining
cover story, to secretly raise the sunken Soviet submarine K-129 from about
5 km down (Project Azorian, 1974). Asked about it under the Freedom of
Information Act, the CIA would "neither confirm nor deny" that any records
existed. Courts have accepted that answer since *Phillippi v. CIA* (1976), and
it is still called a Glomar response.

That is the aim here: secrets stay on the sea floor, and neither timing nor
error paths confirm or deny anything about them.

## Highlights

| | |
|---|---|
| **Pure Rust** | No C, no linked assembly, no build script. `unsafe` is denied crate-wide and allowed per item, with a reason. |
| **Proven arithmetic** | Field and scalar arithmetic for every curve is [fiat-crypto](https://github.com/mit-plv/fiat-crypto)'s generated Rust, machine-checked in Coq. |
| **Constant time, checked on machine code** | Eight compiler configurations are disassembled and audited against Intel's DOIT instruction list, then run under Valgrind with tainted secrets. |
| **No reachable panics** | Lints forbid panicking constructs; a link-time audit fails if any panic path survives optimisation. |
| **Cross-checked** | NIST ACVP, Wycheproof and RFC vectors; byte-for-byte agreement with `ring`, `aws-lc-rs`, dalek and RustCrypto; differential fuzzing. |
| **One runtime dependency** | `getrandom` (plus `wasm-bindgen` under the opt-in `wasm-js` feature, on `wasm32-unknown-unknown` only). |
| **Post-quantum** | ML-KEM, ML-DSA, SLH-DSA, hybrid KEMs and HPKE, allocation-free. |

## Getting started

Glomar is a drop-in replacement for either crate: module paths, types and
signatures follow both.

```toml
ring = { package = "glomar", version = "0.1.0" }
# or
aws-lc-rs = { package = "glomar", version = "0.1.0" }
```

This holds for the algorithms implemented so far. Algorithms neither crate
has (marked ★ below) sit next to the compatible ones, and their docs say so.
Known API differences are listed under [Design decisions](#design-decisions).

MSRV is Rust 1.94. A rustls provider lives in [`glomar-rustls`](https://crates.io/crates/glomar-rustls).

### Features and configuration

| Option | Kind | Default | Effect |
|---|---|---|---|
| `std` | feature | on | Per-thread `rand::Drbg` behind `SystemRandom` ([Randomness](#randomness)). Off: `no_std`. |
| `wasm-js` | feature | off | Web Crypto randomness on `wasm32-unknown-unknown` (browsers, workers, Node.js). |
| `glomar_rng="os"` / `"drbg"` | `--cfg` | — | Overrides the randomness source ([Randomness](#randomness)). |
| `glomar_static_dispatch` | `--cfg` | — | Disables runtime CPU detection; only target-enabled features are used. |

The `--cfg` options are not cargo features, so no dependency can switch them
on for you. Set them in the application's `.cargo/config.toml`:

```toml
[build]
rustflags = ['--cfg', 'glomar_rng="os"']
```

## Algorithms

★ = beyond both `ring` and `aws-lc-rs`.

### Authenticated encryption — `aead`

| Algorithm | Key | Standard | Notes |
|---|---|---|---|
| AES-GCM | 128 / 192 / 256 | SP 800-38D | Also TLS record keys and `RandomizedNonceKey` |
| AES-GCM-SIV | 128 / 256 | RFC 8452 | Nonce-misuse resistant |
| AES-CCM | 128 / 192 / 256 | SP 800-38C | Per-variant nonce and tag lengths, e.g. `AES_128_CCM_13_8` |
| AES-OCB | 128 / 192 / 256 | RFC 7253 | e.g. `AES_256_OCB_TAGLEN96` |
| AES-SIV | 128 / 192 / 256 | RFC 5297 | Nonce-misuse resistant |
| ChaCha20-Poly1305 | 256 | RFC 8439 | |
| XChaCha20-Poly1305 ★ | 256 | draft-irtf-cfrg-xchacha-03 | 24-byte nonces, safe to pick at random |
| QUIC header protection | AES-128, AES-256, ChaCha20 | RFC 9001 §5.4 | `aead::quic` |
| `chacha20-poly1305@openssh.com` | 512 | OpenSSH `PROTOCOL.chacha20poly1305` | `aead::chacha20_poly1305_openssh` |

- **Usage limits.** Every key counts what it seals and the forgeries it
  rejects, and refuses to work once an attacker's advantage could exceed
  `2^-57` (draft-irtf-cfrg-aead-limits). Past the forgery limit it still
  seals. That limit is 64 failed opens for 8-byte tags: a protocol that drops
  bad messages and keeps its key must rekey before then.
- **Length limits.** Each standard's limits on plaintext and associated data
  are enforced.
- **TLS keys.** `TlsRecordSealingKey` / `TlsRecordOpeningKey` (TLS 1.2 and
  1.3, AES-GCM) refuse a sequence number that does not increase.
- **Random nonces.** `RandomizedNonceKey` draws every nonce itself, at most
  `2^32` per key for nonces under 128 bits (SP 800-38D §8.3).
- Keys derive from HKDF directly (`UnboundKey::from(okm)`), as in `ring`.

### Ciphers, MACs and key wrapping

| Module | Algorithms | Standard |
|---|---|---|
| `cipher` | AES CTR, CFB128, CBC, ECB, CBC/ECB with PKCS#7; streaming keys | SP 800-38A |
| `cipher` | XTS-AES-128 / 256 | SP 800-38E, IEEE 1619 |
| `chacha` ★ | Raw ChaCha20, XChaCha20 from any block counter (fails, never wraps, past `2^32 - 1`) | RFC 8439 |
| `hmac` | HMAC over every hash in the [hash table](#hash-coverage) | FIPS 198-1 |
| `cmac` | AES-CMAC | SP 800-38B |
| `gmac` ★ | AES-GMAC, 96-bit nonces | SP 800-38D |
| `kmac` ★ | KMAC128, KMAC256 and their XOF form | SP 800-185 |
| `poly1305` ★ | Poly1305 one-time authenticator, single-use keys | RFC 8439 |
| `key_wrap` | AES-KW, AES-KWP | RFC 3394, RFC 5649 |
| `constant_time` | `verify_slices_are_equal` | — |

### Hashes and XOFs — `digest`

| Algorithm | Standard | API |
|---|---|---|
| SHA-1 (legacy) | FIPS 180-4 | `SHA1_FOR_LEGACY_USE_ONLY` |
| SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/224, SHA-512/256 | FIPS 180-4 | `digest::digest`, `Context` |
| SHA3-224, SHA3-256, SHA3-384, SHA3-512 | FIPS 202 | `digest::digest`, `Context` |
| SHAKE128, SHAKE256 | FIPS 202 | `XofContext` |
| cSHAKE128, cSHAKE256 ★ | SP 800-185 | `XofContext::new_cshake` |
| TurboSHAKE128, TurboSHAKE256 ★ | RFC 9861 | `XofContext::new_turboshake` |
| SHAKE on 4 or 8 inputs at once ★ | FIPS 202 | `ParallelXofContext` |

### Key derivation

| Module | Algorithm | Standard |
|---|---|---|
| `hkdf` | HKDF | RFC 5869 |
| `pbkdf2` | PBKDF2-HMAC | RFC 8018 |
| `kdf` | KBKDF, counter mode with HMAC | SP 800-108r1 |
| `kdf` | One-step KDF over a hash or HMAC | SP 800-56C r2 |
| `tls_prf` | TLS 1.2 PRF over SHA-256 / 384 / 512 (secrets and outputs up to 1024 bytes, inline) | RFC 5246 §5 |

#### Hash coverage

| Hash | `hmac` | `hkdf` | `pbkdf2` | `kdf` |
|---|:---:|:---:|:---:|:---:|
| SHA-1 (legacy) | ✓ | ✓ | ✓ | |
| SHA-224 | ✓ | ✓ ★ | ✓ ★ | ✓ |
| SHA-256, SHA-384, SHA-512 | ✓ | ✓ | ✓ | ✓ |
| SHA-512/224, SHA-512/256 | ✓ ★ | ✓ ★ | ✓ ★ | ✓ ★ |
| SHA3-224 / 256 / 384 / 512 | ✓ ★ | ✓ ★ | ✓ ★ | ✓ ★ |

### Key agreement — `agreement`

| Algorithm | Standard | Notes |
|---|---|---|
| X25519 | RFC 7748 | |
| X448 ★ | RFC 7748 | |
| ECDH P-256, P-384 | SP 800-56A | |
| ECDH P-521 | SP 800-56A | Not in `ring` |
| ECDH secp256k1 ★ | SEC 1 | `ECDH_P256K1` |

Both APIs are available: `ring`'s `agree_ephemeral` with uncompressed SEC 1
keys, and `aws-lc-rs`'s reusable `PrivateKey` / `agree`, whose
`ParsedPublicKey` also reads compressed and hybrid points and X.509
`SubjectPublicKeyInfo`. Keys import and export through `encoding`.

### Signatures — `signature`, `rsa`

| Algorithm | Standard | Key formats | Notes |
|---|---|---|---|
| Ed25519 | RFC 8032 | PKCS#8 v1 / v2, raw seed | Hedged signing |
| Ed448 ★ | RFC 8032 | PKCS#8, raw seed | Hedged signing, empty context |
| ECDSA P-256, P-384 | FIPS 186-5 | PKCS#8, RFC 5915, raw scalar | Fixed-length and ASN.1; hedged |
| ECDSA P-521 | FIPS 186-5 | PKCS#8, RFC 5915, raw scalar | Not in `ring` |
| ECDSA secp256k1 ★ | SEC 1 | PKCS#8, RFC 5915, raw scalar | Accepts high `s` |
| RSA PKCS#1 v1.5, PSS | RFC 8017 | PKCS#8, PKCS#1, components | Verify 1024–8192 bits, sign 2048–8192 |
| ML-DSA-44 / 65 / 87 | FIPS 204 | PKCS#8 seed, expanded, both (RFC 9881) | `PqdsaKeyPair` |
| SLH-DSA, all 12 sets ★ | FIPS 205 | RFC 9909 | SHA2 and SHAKE, 128 / 192 / 256, `s` and `f` |

- **Hedged signing.** Ed25519, Ed448 and ECDSA mix fresh randomness into the
  deterministic nonce (draft-irtf-cfrg-det-sigs-with-noise) against fault
  attacks. Signatures are standard and verify everywhere; signing the same
  message twice gives two different signatures.
- **Precomputed digests** (`aws-lc-rs` API): `EcdsaKeyPair::sign_digest`,
  RSA `sign_digest`, and `verify_digest` / `verify_digest_sig` for ECDSA and RSA.
- **Key import / export** (`aws-lc-rs` API): `generate`, `from_private_key_der`,
  `to_pkcs8`, `to_pkcs8v1`, `private_key()`, `seed()`; public keys as X.509
  `SubjectPublicKeyInfo` or SEC 1 points (`encoding::AsDer`,
  `encoding::AsBigEndian`). `ParsedPublicKey` validates a key once.

### RSA encryption and key generation — `rsa`

| Operation | Variants | API |
|---|---|---|
| OAEP | SHA-1, SHA-256, SHA-384, SHA-512 | `OaepPublicEncryptingKey`, `OaepPrivateDecryptingKey` |
| PKCS#1 v1.5 (legacy) | Implicit rejection on decryption | `Pkcs1PublicEncryptingKey`, `Pkcs1PrivateDecryptingKey` |
| Key generation | 2048, 3072, 4096, 8192 bits, `e = 65537` (FIPS 186-5 §A.1.3) | `RsaKeyPair::generate`, `PrivateDecryptingKey::generate` |

All RSA runs on constant-time Montgomery arithmetic, in pure Rust. PKCS#1 v1.5
signatures are byte-identical to `ring`'s.

### Post-quantum and hybrid KEMs — `kem`

| Algorithm | Standard |
|---|---|
| ML-KEM-512, ML-KEM-768, ML-KEM-1024 | FIPS 203 |
| X-Wing (ML-KEM-768 + X25519) ★ | draft-connolly-cfrg-xwing-kem-11 |
| MLKEM768-P256, MLKEM1024-P384 ★ | draft-irtf-cfrg-concrete-hybrid-kems-03 |

`aws-lc-rs`'s API (`DecapsulationKey`, `EncapsulationKey`, `Ciphertext`),
with FIPS 203 §7's input checks on every key.

### HPKE ★ — `hpke`

RFC 9180 / draft-ietf-hpke-hpke-05, base and PSK modes, sender and recipient
contexts and the exporter, allocation-free.

| Component | Algorithms |
|---|---|
| KEM | DHKEM over P-256, P-384, P-521, X25519, X448; ML-KEM and the hybrids above (draft-ietf-hpke-pq-05) |
| KDF | HKDF-SHA256 / 384 / 512; single-stage SHAKE128/256, TurboSHAKE128/256 |
| AEAD | AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305, export-only |

Left out: the authenticated modes (dropped by draft-ietf-hpke-hpke) and
`DeriveKeyPair`.

## Randomness

Every random value glomar draws itself (keys, nonces, IVs, blinding,
signature hedging) and every `SystemRandom` comes from one source:

| Build | Default | Override (final binary only) |
|---|---|---|
| `std` (default) | Per-thread `rand::Drbg`: SP 800-90A `HMAC_DRBG`, reseeded from the OS before every request | `--cfg glomar_rng="os"`: the OS CSPRNG directly |
| `no_std` | The OS CSPRNG directly | `--cfg glomar_rng="drbg"`: a fresh `Drbg` per call (slower: each collects about 5-8 ms of CPU jitter) |

`Drbg` is `HMAC_DRBG` with SHA-512 and prediction resistance, over-seeded from
the OS and personalized with zero-credit CPU jitter, machine identifiers and
the caller's bytes (`Drbg::with_personalization`).

The OS CSPRNG is `getrandom`'s. Where there is none (`wasm32-unknown-unknown`,
bare metal), enable `wasm-js` for Web Crypto or register a
[custom backend](https://docs.rs/getrandom/latest/getrandom/#custom-backend).

## Platform support

### Targets

Every Rust target builds, `no_std` included (`default-features = false`).
Guarantees differ:

| Targets | Constant time | Zeroization |
|---|---|---|
| x86-64 | Checked on the machine code (`scripts/ct.sh`) | `asm!`-kept wipes |
| AArch64, 32-bit x86 | Same constructions and `asm!` barriers; not checked on machine code | `asm!`-kept wipes |
| Arm, RISC-V, LoongArch, s390x, Arm64EC | `asm!` barriers, software tiers only | `asm!`-kept wipes |
| **Everything else** (WebAssembly, PowerPC, MIPS, SPARC, …) | **Best effort:** volatile reads in place of barriers | Volatile writes |

> [!WARNING]
> On WebAssembly, constant time is not something a library can provide: the
> engine (V8, SpiderMonkey, Wasmtime, …) recompiles the module with
> optimisations no Rust-side barrier reaches. Don't rely on it for secrets an
> attacker on the same machine can time.

On AArch64 (Linux, Android, Apple platforms), every operation on secrets runs
with `PSTATE.DIT` set where the CPU has `FEAT_DIT`, restoring the caller's
value afterwards.

### Hardware acceleration

| Family | x86 / x86-64 | AArch64 | Fallback |
|---|---|---|---|
| AES | VAES-512, VAES-256, AES-NI | AESE / AESD / AESMC / AESIMC | Bitsliced software |
| GHASH, POLYVAL | VPCLMULQDQ-512, VPCLMULQDQ-256, PCLMULQDQ | PMULL | Integer multiply (32-bit multiplies on 32-bit targets) |
| ChaCha20, XChaCha20 | AVX-512 (16 blocks), AVX2 (8), SSSE3 (4) | Advanced SIMD (4) | Software |
| SHA-1 | SHA-NI | SHA1C/P/M/H/SU0/SU1 | Software |
| SHA-224 / 256 | SHA-NI, AVX2 + BMI2 | SHA256H/H2/SU0/SU1 | Software |
| SHA-384 / 512 | SHA512 extension, AVX2 + BMI2 | `FEAT_SHA512` | Software |
| Keccak-f[1600] | BMI1 (ANDN) | — | Software |
| Keccak-f[1600] × 4 / 8 | AVX-512 (8), AVX2 (4) | `FEAT_SHA3` (2: EOR3, RAX1, XAR, BCAX) | Software |

The tier is chosen per family:

1. A feature the target enables (`-C target-cpu`, `-C target-feature`) is used
   unconditionally; lower tiers are not compiled in.
2. Otherwise features are detected once at runtime, without `std`: CPUID on
   x86, `AT_HWCAP` on AArch64 Linux and Android. Elsewhere (macOS, Windows,
   the BSDs) only target features count; Apple's AArch64 targets enable all
   of the above.
3. `--cfg glomar_static_dispatch` turns runtime detection off entirely. Use it
   when the build targets exactly the machine it runs on.

Other architectures use the software implementations.

> [!NOTE]
> Intel's DOIT list (revision 2026-02-23) does not yet include the SHA512
> extension (`VSHA512RNDS2`, `VSHA512MSG1`, `VSHA512MSG2`). That is an absence
> of a guarantee, not a known leak; the extension is used where available.

### Differences from `ring` and `aws-lc-rs`

| Area | Glomar behaviour |
|---|---|
| Signature nonces | Hedged, not purely deterministic: Ed25519 / Ed448 per draft-irtf-cfrg-det-sigs-with-noise-05 §3, ECDSA per §4 on top of RFC 6979. Falls back to the deterministic nonce if the RNG fails. |
| `EcdsaKeyPair` | Follows `ring` 0.17: `from_pkcs8` and `from_private_key_and_public_key` take an RNG (`aws-lc-rs`'s don't). |
| `open_in_place_separate_tag` | Takes `ring`'s `Tag` and ciphertext range, not `aws-lc-rs`'s tag slice. |
| `LessSafeKey` | Not `Clone`: a clone would carry its own copy of the usage limits. |
| `Nonce` | No `AsRef<[u8; 12]>`: it holds 1 to 128 bytes. |
| Scatter seals | `extra_in` only for GCM and (X)ChaCha20-Poly1305; other modes return `Err` on non-empty `extra_in`. |
| `pbkdf2::derive`, OpenSSH `seal_in_place` | Zero their output (and tag) where `ring` panics: past `(2^32 - 1) * HashLen` bytes, or a packet shorter than its length field. The matching `verify` / `open_in_place` return `Err`. |
| EC public keys | Uncompressed SEC 1 only, as in `ring`, except `agreement::ParsedPublicKey`, which reads every form. Export can be compressed. |
| Ed25519, Ed448 verification | Rejects non-canonical keys and small-order `A` and `R`, which `ring` accepts. |
| RSA keys | One trial private operation at import, so a key `ring` would accept but never sign with fails early. `ring`'s rules extended to 8192 bits: private keys two-prime, 2048–8192 bits, primes a multiple of 512 bits, `65537 <= e < 2^33`; verification 1024–8192 bits, `3 <= e < 2^33`. |
| RSA PKCS#1 v1.5 decryption | Implicit rejection (as OpenSSL ≥ 3.2): bad padding yields a pseudo-random message, byte-identical to OpenSSL's, instead of `Err`. Prefer OAEP. |
| ML-DSA, SLH-DSA | Pure, empty context, as in `aws-lc-rs`: no HashML-DSA, HashSLH-DSA or external `μ`. |
| ML-KEM keys | `DecapsulationKey::new` runs FIPS 203's hash check (`aws-lc-rs` checks length only); `encapsulation_key()` works on restored keys. |
| secp256k1 ECDSA | Accepts high `s`, as FIPS 186-5 and SEC 1 define it; low-`s` is Bitcoin's protocol rule. |

### Left out on purpose

- **3DES:** withdrawn, and not constant time without bitslicing.
- **`untrusted` types** in any signature.
- **AWS-LC / FIPS introspection** (`awslc_version`, `fips_version`, NIDs),
  which glomar could only answer falsely. `try_fips_mode` always fails;
  `init` does nothing.

### Seeds in, randomness never

Every private key can be built from and exported as the key material its
standard defines: ML-KEM's `d || z`, hybrid KEM and EdDSA seeds, ML-DSA's `ξ`,
SLH-DSA's seeds, raw X25519, X448 and EC scalars. `generate()` is the same
path with a random seed.

Per-operation randomness — ML-KEM's encapsulation `m`, ML-DSA's `rnd`, ECDSA's
nonce — is never an input, since reusing one leaks the shared secret or the
key. `SecureRandom` stays sealed, so callers cannot supply their own
"randomness". secp256r1, secp384r1 and secp521r1 are P-256, P-384 and P-521
and have no separate API.

### Verification

| Command | What it does |
|---|---|
| `tools/vendor.sh [--check]` | Fetch `vendor/` and `vectors/` from pinned upstream; `--check` diffs against the tree |
| `scripts/check.sh` | Hashes, fmt, clippy, tests (x86, AArch64, s390x, PowerPC under QEMU), every-target builds, panic audit |
| `scripts/ct.sh` | Constant-time matrix: machine-code audit + Valgrind |
| `scripts/api-compat.sh` | Drop-in API check against `ring` and `aws-lc-rs` (nightly rustdoc JSON) |
| `scripts/miri.sh` | x86 and AArch64 hardware paths under Miri (nightly) |
| `scripts/fuzz.sh [secs] [target…]` | Differential fuzzing (nightly + cargo-fuzz) |

Requires Valgrind, GNU binutils (`objdump`, `readelf`), `rg`, `python3`,
qemu-user, the Debian cross toolchains for AArch64, s390x and PowerPC
(`gcc-<arch>-linux-gnu`, `libc6-dev-<arch>-cross`), and the Rust targets
`scripts/check.sh` names.

### Benchmarks

Criterion benches, one per algorithm family:

```sh
scripts/bench.sh --bench aes      # glomar only
BENCH_TARGET=all scripts/bench.sh # every provider, every bench
BENCH_TARGET=glomar,ring scripts/bench.sh --bench p256
```

`BENCH_TARGET` is a comma-separated list of `glomar` (default), `ring`,
`aws-lc`, `rustcrypto`, `dalek` or `all`. The script builds with
`--cfg glomar_rng="os"` so all providers draw from the OS CSPRNG; a plain
`cargo bench` refuses to run.

| Bench | `ring` | `aws-lc-rs` | RustCrypto / dalek |
|---|:---:|:---:|:---:|
| `aes` (GCM, GCM-SIV) | GCM | ✓ | ✓ |
| `chacha` (ChaCha20-Poly1305) | ✓ | ✓ | ✓ |
| `hashing` (SHA-256, SHA-512, SHA3-256) | SHA-2 | ✓ | ✓ |
| `hmac`, `hkdf` (SHA-256, SHA-512) | ✓ | ✓ | ✓ |
| `curve25519` (X25519, Ed25519) | ✓ | ✓ | dalek |
| `p256`, `p384` | ✓ | ✓ | ✓ |
| `p521` | — | ✓ | ✓ |
| `secp256k1` | — | ECDSA | ✓ |
| `rsa` (PKCS#1 v1.5, 2048 and 3072 bits) | ✓ | ✓ | — |
| `mlkem`, `mldsa` | — | ✓ | ✓ |
| `curve448`, `slhdsa` | — | — | ✓ |

`aws-lc-rs` runs on x86-64 and AArch64 only. RustCrypto's `ml-kem`, `ml-dsa`,
`slh-dsa`, `x448` and `ed448-goldilocks` are unaudited or pre-release, for
speed comparison only; its `rsa` (open Marvin advisory) is left out.

## License

Licensed under either [0BSD](https://opensource.org/license/0bsd) or
[Apache-2.0](https://opensource.org/license/apache-2-0), at your option. Unless
you explicitly state otherwise, any contribution intentionally submitted for
inclusion in this crate shall be licensed as above, without any additional
terms or conditions.

Vendored code and test vectors keep their upstream licenses, next to them in
`vendor/` and `vectors/`.

Glomar is an independent project, not affiliated with or endorsed by
the developers of `ring` or AWS-LC. Those names are used only to describe
compatibility.
