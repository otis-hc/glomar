# Tachyon Crypto

Constant-time cryptography in Rust, with formally verified assembly for
elliptic curves, and an API compatible with both `ring` and `aws-lc-rs`.

> **Status: unaudited, pre-release.** Do not use it to protect real data yet.

## Why

- **Rust, plus proven assembly.** No C, no build script. The only assembly is
  AWS's s2n-bignum for elliptic-curve scalar multiplication on x86-64 and
  AArch64 Linux, vendored and linked with `global_asm!`; other targets, and
  Miri, run the Rust implementation. `unsafe` is limited to an empty `asm!`
  optimisation barrier and one after each wipe (volatile accesses where
  inline asm is unstable), the declarations of
  s2n-bignum's functions, on x86 / x86-64 calls into CPU-feature-gated
  intrinsics, unaligned vector loads and stores, and `XGETBV`, and on AArch64
  calls into CPU-feature-gated intrinsics, Advanced SIMD loads and stores,
  reading and writing `PSTATE.DIT`, declaring libc's `getauxval` and calling
  Apple's `sysctlbyname`. Each use
  is allowed individually, with its reason.
- **Proven arithmetic where tests are weakest.** Field and scalar arithmetic
  for every curve (Curve25519, Curve448, P-256, P-384, P-521, secp256k1) is
  fiat-crypto's generated Rust, machine-checked in Coq for functional
  correctness: the rare-carry bugs that test vectors miss.
  X25519, Ed25519 and P-384/521 scalar multiplication on x86-64 and
  AArch64 Linux is s2n-bignum's assembly, whose object code is proven in
  HOL Light correct, memory safe and constant time. Functions without the
  memory-safety proof are never vendored.
- **Constant time checked on the machine code.** For eight compiler
  configurations (opt-levels, LTO, codegen units, target CPUs), the gate
  disassembles the binary and requires straight-line kernels and only
  instructions from Intel's data-operand-independent timing list on every
  secret path, then runs it under Valgrind with secrets tainted.
- **No reachable panics.** Lints forbid panicking constructs, and a link-time
  audit fails if any panic path survives optimisation.
- **Checked against standards and established implementations:** NIST ACVP,
  Wycheproof and RFC vectors, byte-for-byte agreement with `ring`,
  x25519-dalek, ed25519-dalek and RustCrypto (`sha1`, `sha2`, `sha3`, `shake`,
  `hmac`, `hkdf`, `aes` and its modes; `p256`, `p384`, `p521` and `k256` in
  fuzzing; `aws-lc-rs` for ML-KEM and ML-DSA), and differential fuzzing.
- **One runtime dependency:** `getrandom` (and wasm-bindgen under the opt-in
  `wasm-js` feature, on `wasm32-unknown-unknown` only).
- **Drop-in for `ring` and for `aws-lc-rs`.** Module paths, types and
  signatures follow both, so either rename works:

  ```toml
  ring = { package = "tachyon-crypto", version = "0.0.1" }
  aws-lc-rs = { package = "tachyon-crypto", version = "0.0.1" }
  ```

  This holds for the algorithms implemented so far (see below). Algorithms
  neither crate has (e.g. `hmac::HMAC_SHA3_256`) sit next to the compatible
  ones, as `aws-lc-rs` adds its own beyond `ring`; their docs say so.

## Hardware acceleration

| Family | x86 / x86-64 | AArch64 | Floor |
|---|---|---|---|
| AES | VAES 512-bit, VAES 256-bit, AES-NI | AESE/AESD/AESMC/AESIMC | bitsliced software |
| GHASH, POLYVAL | VPCLMULQDQ 512-bit, VPCLMULQDQ 256-bit, PCLMULQDQ | PMULL | integer-multiply software (32-bit multiplies on 32-bit targets) |
| ChaCha20, XChaCha20 | AVX-512 (16 blocks at once), AVX2 (8), SSSE3 (4) | Advanced SIMD (4) | software |
| SHA-1 | SHA-NI | SHA1C/P/M/H/SU0/SU1 | software |
| SHA-224/256 | SHA-NI, AVX2 + BMI2 (schedule of 2 blocks in AVX2) | SHA256H/H2/SU0/SU1 | software |
| SHA-384/512 | SHA512 extension, AVX2 + BMI2 (schedule of 2 blocks in AVX2) | `FEAT_SHA512` | software |
| Keccak-f[1600] | BMI1 (ANDN) | | software |
| Keccak-f[1600], 4 or 8 states | AVX-512 (8 at once), AVX2 (4 at once) | `FEAT_SHA3` (2 at once: EOR3, RAX1, XAR, BCAX) | software |

The choice is per family:

- A feature the target enables (`-C target-cpu=...` or
  `-C target-feature=...`) is used unconditionally, and the implementations
  below it are not compiled in.
- Other features are detected once at runtime (no `std` needed): with CPUID
  on x86, and with the kernel's `AT_HWCAP` on AArch64 Linux and Android.
  Elsewhere (macOS, whose AArch64 targets enable all of the above, Windows,
  the BSDs) only target features count.
- `--cfg tachyon_static_dispatch` turns runtime detection off: only what the
  target enables is used, and the detection code is not compiled in. Use it
  when the build targets exactly the machine it runs on.

Other architectures use the software implementations. On AArch64 (Linux,
Android, Apple platforms) every operation on secrets runs with `PSTATE.DIT` set where
the CPU has `FEAT_DIT`, and restores the caller's value afterwards; Arm's
A64 ISA marks every instruction above a data-independent-time instruction
under it.

Note: Intel's data-operand-independent timing (DOIT) list, revision of
2026-02-23, does not yet include the SHA512 extension (VSHA512RNDS2,
VSHA512MSG1, VSHA512MSG2), nor the other 2023–24 crypto additions (SM3, SM4,
Key Locker). That is an absence of a guarantee, not a known leak; the
extension is used where available.
[SECURITY.md](SECURITY.md) spells out what is and isn't guaranteed.

### Targets

Every Rust target builds, `no_std` included (`default-features = false`). How much is guaranteed differs:

| Targets | Constant time | Zeroization |
| --- | --- | --- |
| x86-64 | checked on the machine code (`scripts/ct.sh`) | `asm!`-kept wipes |
| AArch64, 32-bit x86 | same constructions and `asm!` barriers, not checked on the machine code | `asm!`-kept wipes |
| Arm, RISC-V, LoongArch, s390x, Arm64EC | `asm!` barriers, software tiers only | `asm!`-kept wipes |
| **Everything else** (WebAssembly, PowerPC, MIPS, SPARC, ...) | **best effort:** volatile reads in place of the barriers, and a wasm engine recompiles the code | volatile writes |

> [!WARNING]
> On WebAssembly, constant time is not something the library can provide:
> the engine (V8, SpiderMonkey, Wasmtime, ...) compiles the module again,
> with optimisations no Rust-side barrier reaches. Don't rely on it for
> secrets an attacker on the same machine can time.

## Randomness

Every random value tachyon draws itself (keys, nonces, IVs, blinding,
signature hedging) and every `SystemRandom` comes from one source:

| Build | Default | Override (final binary only) |
|---|---|---|
| `std` feature (default) | a per-thread `rand::Drbg`: SP 800-90A `HMAC_DRBG`, reseeded from the OS before every request | `--cfg tachyon_rng="os"`: the OS CSPRNG directly |
| `default-features = false` | the OS CSPRNG directly | `--cfg tachyon_rng="drbg"`: a fresh `Drbg` per call (slower: each collects CPU jitter) |

> [!NOTE]
> The override is a `--cfg`, not a cargo feature, so no dependency can
> switch it on for you. Set it in the application's `.cargo/config.toml`:
>
> ```toml
> [build]
> rustflags = ['--cfg', 'tachyon_rng="os"']
> ```

The OS CSPRNG is `getrandom`'s. Where there is none
(`wasm32-unknown-unknown`, bare metal), the application chooses one:
enable tachyon's `wasm-js` feature for Web Crypto (browsers, workers,
Node.js), or register a
[custom backend](https://docs.rs/getrandom/latest/getrandom/#custom-backend).

## Available now

- `agreement`: X25519, X448, and ECDH on P-256, P-384, P-521 and secp256k1
  (`ECDH_P256`, ..., `ECDH_P256K1`): `ring`'s `agree_ephemeral` with
  uncompressed SEC 1 public keys, and `aws-lc-rs`'s reusable `PrivateKey`
  and `agree`, whose `ParsedPublicKey` also reads compressed and hybrid
  points and X.509 `SubjectPublicKeyInfo`. Keys import and export through
  `encoding`, as in `aws-lc-rs`.
- `signature`: Ed25519 and Ed448 (`Ed25519KeyPair`, `Ed448KeyPair`), and
  ECDSA on P-256, P-384, P-521 and secp256k1 (`EcdsaKeyPair`;
  `ECDSA_P256_SHA256_ASN1`, `ECDSA_P521_SHA512_FIXED`,
  `ECDSA_P256K1_SHA256_ASN1`, ...), in fixed-length and ASN.1 formats, with
  `pkcs8::Document`, all in `ring`'s formats. Signing hedges its nonce with
  fresh randomness (draft-irtf-cfrg-det-sigs-with-noise) against fault
  attacks; the signatures are standard RFC 8032 / FIPS 186-5 ones that
  every verifier accepts, but signing a message twice gives two different
  signatures.
  - Key import and export in `aws-lc-rs`'s API: `EcdsaKeyPair::generate`,
    `from_private_key_der` (RFC 5915, bare or in PKCS#8), `to_pkcs8v1` and
    `private_key()` (`EcPrivateKeyBin`, `EcPrivateKeyRfc5915Der`);
    `Ed25519KeyPair::generate`, `to_pkcs8` and `to_pkcs8v1` (also as
    `Pkcs8V2Der` and `Pkcs8V1Der`) and `seed()`; public keys as X.509
    `SubjectPublicKeyInfo` and, for ECDSA, compressed or uncompressed SEC 1
    points (`encoding::AsDer`, `encoding::AsBigEndian`).
  - `ParsedPublicKey`: a key validated once, from its raw encoding or an
    X.509 `SubjectPublicKeyInfo`, as in `aws-lc-rs`.
  - Precomputed digests, as in `aws-lc-rs`: `EcdsaKeyPair::sign_digest`,
    and `verify_digest` / `verify_digest_sig` for ECDSA and RSA.
- `rsa` and `signature`: RSA (RFC 8017) in pure Rust, on constant-time
  Montgomery arithmetic.
  - Signatures, PKCS#1 v1.5 and PSS: verification with 1024- to 8192-bit
    moduli (`RSA_PKCS1_2048_8192_SHA256`, `RSA_PSS_2048_8192_SHA384`,
    `RsaPublicKeyComponents`, ...); signing with `RsaKeyPair` (`from_pkcs8`,
    `from_der`, `from_components`) and `RSA_PKCS1_SHA256`, ...,
    `RSA_PSS_SHA512`, plus `aws-lc-rs`'s `sign_digest`. PKCS#1 v1.5
    signatures are byte-identical to `ring`'s.
  - Encryption, in `aws-lc-rs`'s API: OAEP with SHA-1/256/384/512
    (`OaepPublicEncryptingKey`, `OaepPrivateDecryptingKey`) and PKCS#1 v1.5
    (`Pkcs1PublicEncryptingKey`, `Pkcs1PrivateDecryptingKey`, legacy only).
  - Key generation (`RsaKeyPair::generate`, `PrivateDecryptingKey::generate`)
    of 2048, 3072, 4096 and 8192 bits with `e = 65537`, FIPS 186-5 §A.1.3,
    as in `aws-lc-rs`; `encoding::AsDer` serializes keys to PKCS#8 and
    X.509 `SubjectPublicKeyInfo`.
- `hmac`: HMAC over SHA-1 (legacy), SHA-224/256/384/512, SHA-512/224,
  SHA-512/256 and SHA3-224/256/384/512; `hkdf`: HKDF over the same.
- `pbkdf2`: PBKDF2 (RFC 8018) over HMAC with the same hashes, as in `ring`.
  Neither crate has the SHA-512/t or SHA-3 ones, nor SHA-224 for HKDF and
  PBKDF2.
- `kdf`: KBKDF in counter mode with HMAC (SP 800-108r1) and the one-step
  KDF over a hash or HMAC (SP 800-56C r2), in `aws-lc-rs`'s API, over
  SHA-224/256/384/512 and, beyond it, SHA-512/224, SHA-512/256 and
  SHA3-224/256/384/512.
- `tls_prf`: the TLS 1.2 PRF (RFC 5246 §5) over SHA-256/384/512, in
  `aws-lc-rs`'s API, with secrets and outputs up to 1024 bytes held
  inline.
- `aead`: AES-GCM, AES-GCM-SIV, AES-CCM, AES-OCB and AES-SIV with
  AES-128/192/256 (GCM-SIV: 128/256), in `ring`'s API, with per-algorithm
  nonce and tag lengths (e.g. `AES_128_CCM_13_8`, `AES_256_OCB_TAGLEN96`) and
  each standard's limits on plaintext and associated-data length. Keys
  derive from HKDF directly (`UnboundKey::from(okm)`), as in `ring`.
  - Every key enforces usage limits (draft-irtf-cfrg-aead-limits): once the
    data it sealed or the forgeries it rejected could give an attacker more
    than `2^-57` advantage, it refuses to seal or open (see the `aead` docs).
  - `TlsRecordSealingKey` and `TlsRecordOpeningKey`, as in `aws-lc-rs`:
    AES-GCM for TLS 1.2 and 1.3 records, refusing to seal under a sequence
    number that does not increase, so nonces cannot repeat.
  - `RandomizedNonceKey`, as in `aws-lc-rs`: the key draws every nonce
    itself, at most `2^32` per key under 128 bits (SP 800-38D §8.3).
  - ChaCha20-Poly1305 (`CHACHA20_POLY1305`, RFC 8439), as in `ring`, and
    XChaCha20-Poly1305 (`XCHACHA20_POLY1305`, draft-irtf-cfrg-xchacha-03),
    whose 24-byte nonces can be random; neither `ring` nor `aws-lc-rs` has
    the latter.
  - QUIC header protection (`aead::quic`, RFC 9001 §5.4) with AES-128,
    AES-256 and ChaCha20, as in `ring`.
  - `chacha20-poly1305@openssh.com` (`aead::chacha20_poly1305_openssh`), as
    in `ring`.
- `chacha`: raw ChaCha20 and XChaCha20 from any block counter, failing
  rather than wrapping past block `2^32 - 1`; `poly1305`: the one-time
  authenticator, on fiat-crypto's verified arithmetic, with single-use keys.
  Neither crate exposes these.
- `constant_time::verify_slices_are_equal`.
- `cipher`: AES CTR, CFB128, CBC, ECB, CBC/ECB with PKCS#7, and XTS-AES-128/256,
  in `aws-lc-rs`'s API, including its streaming keys
  (`StreamingEncryptingKey`, `StreamingDecryptingKey`).
- `cmac`: AES-CMAC; `key_wrap`: AES-KW and AES-KWP (RFC 5649). All in
  `aws-lc-rs`'s API.
- `gmac`: AES-GMAC (SP 800-38D), with 96-bit nonces; `kmac`: KMAC128 and
  KMAC256 and their XOF form (SP 800-185). Neither crate has these.
- `digest`: SHA-1 (`SHA1_FOR_LEGACY_USE_ONLY`), SHA-224/256/384/512,
  SHA-512/224, SHA-512/256, SHA3-224/256/384/512, SHAKE128/256
  (`XofContext`), cSHAKE128/256 (`XofContext::new_cshake`, SP 800-185), and
  TurboSHAKE128/256 (`XofContext::new_turboshake`, RFC 9861).
- `rand`: `SystemRandom`, `SecureRandom`, `generate`, and `Drbg`:
  `HMAC_DRBG` with SHA-512 (SP 800-90A) with prediction resistance,
  over-seeded from the OS and personalized with zero-credit CPU timing
  jitter, machine identifiers and the caller's own bytes
  (`Drbg::with_personalization`).
- `digest::ParallelXofContext`: SHAKE128/256 on 4 or 8 inputs at once.
- `kem`: ML-KEM-512, ML-KEM-768 and ML-KEM-1024 (FIPS 203), in
  `aws-lc-rs`'s API (`DecapsulationKey`, `EncapsulationKey`, `Ciphertext`),
  with FIPS 203 §7's input checks on every key; and, through the same
  types, which `aws-lc-rs` lacks, the hybrids X-Wing (`X_WING`,
  draft-connolly-cfrg-xwing-kem-11), ML-KEM-768 with X25519, and
  MLKEM768-P256 and MLKEM1024-P384 (`ML_KEM_768_P256`, `ML_KEM_1024_P384`,
  draft-irtf-cfrg-concrete-hybrid-kems-03).
- `hpke`: HPKE (RFC 9180, draft-ietf-hpke-hpke-05) in base and PSK modes,
  with sender and recipient contexts and the exporter, allocation-free:
  DHKEM over P-256, P-384, P-521, X25519 and X448, the ML-KEM and hybrid
  KEMs above (draft-ietf-hpke-pq-05), HKDF-SHA256/384/512 and the
  single-stage SHAKE and TurboSHAKE KDFs, and AES-GCM, ChaCha20-Poly1305 or
  export-only. Not in `ring` or `aws-lc-rs`. The authenticated modes, which
  draft-ietf-hpke-hpke drops, and `DeriveKeyPair` are left out.
- `signature`: ML-DSA-44, ML-DSA-65 and ML-DSA-87 (FIPS 204) in
  `aws-lc-rs`'s API (`PqdsaKeyPair`, `ML_DSA_44`, `ML_DSA_44_SIGNING`, ...),
  with seed, expanded and `both` PKCS#8 keys (RFC 9881); and all twelve
  SLH-DSA sets (FIPS 205; `SLH_DSA_SHA2_128S`, ..., `SLH_DSA_SHAKE_256F`,
  RFC 9909 keys) through the same types, which `aws-lc-rs` lacks.

## Design decisions

These are deliberate, not findings:

- **Signatures are hedged, not deterministic** (see above): Ed25519 and
  Ed448 as draft-irtf-cfrg-det-sigs-with-noise-05 §3 specifies, ECDSA as its
  §4 does, on top of RFC 6979. If the RNG fails, the deterministic nonce is
  used.
- **secp256r1, secp384r1 and secp521r1 are P-256, P-384 and P-521** (SEC 2
  and SP 800-186 define the same curves), so they have no separate API.
- **`EcdsaKeyPair` follows `ring` 0.17**, whose `from_pkcs8` and
  `from_private_key_and_public_key` take an RNG; `aws-lc-rs`'s take none.
  Code written for `aws-lc-rs` needs that one argument added. So does
  `LessSafeKey::open_in_place_separate_tag`: it takes `ring`'s `Tag` and
  ciphertext range, where `aws-lc-rs` takes a tag slice and no range.
- **Left out of the `aws-lc-rs` API on purpose:** 3DES (withdrawn, and not
  constant-time without bitslicing), anything taking `untrusted` types, and
  AWS-LC and FIPS introspection (`awslc_version`, `fips_version`, NIDs),
  which tachyon could only answer falsely. `try_fips_mode` is kept and
  always fails, and `init` does nothing. `LessSafeKey` is not `Clone`, as
  a clone would carry its own copy of the key's usage limits, and `Nonce`
  has no `AsRef<[u8; 12]>`, as it holds 1 to 128 bytes. `tools/api-compat.allow` lists
  every such difference.
- **Scatter seals take `extra_in` for GCM and (X)ChaCha20-Poly1305 only**;
  for the other modes a non-empty `extra_in` returns `Err`, as `aws-lc-rs`
  does for AES-GCM-SIV.
- **Infallible APIs zero their output where `ring` panics**:
  `pbkdf2::derive` past RFC 8018's `(2^32 - 1) * HashLen` bytes (80 GiB and
  up), and the OpenSSH `SealingKey::seal_in_place` on a packet shorter
  than its length field, which zeroes the tag too. The matching `verify`
  and `open_in_place` return `Err`.
- **ECDSA and ECDH public keys are read as uncompressed points only**, as
  in `ring`, except through `agreement::ParsedPublicKey`, which reads every
  SEC 1 form as `aws-lc-rs` does. Keys can be exported compressed.
- **RSA keys follow `ring`'s rules**, extended to `aws-lc-rs`'s 8192 bits:
  private keys are two-prime, 2048 to 8192 bits (`ring`: 4096), with primes
  of a multiple of 512 bits and `65537 <= e < 2^33`; verification takes
  1024 to 8192 bits and `3 <= e < 2^33`. Multi-prime keys are rejected.
- **RSA PKCS#1 v1.5 decryption rejects bad padding implicitly**, as
  OpenSSL 3.2 and later do by default (draft-irtf-cfrg-rsa-guidance §7.2),
  where `aws-lc-rs` returns `Err`: it returns a pseudo-random message
  derived from the key and ciphertext, byte for byte OpenSSL's, so there
  is no Bleichenbacher oracle to observe. The protocol notices only when
  the message fails to authenticate. Prefer OAEP for new designs.
- **ML-DSA and SLH-DSA are pure, with an empty context**, as in
  `aws-lc-rs`: no HashML-DSA, HashSLH-DSA or external `μ`. Signing is
  hedged (FIPS 204 §3.4) or randomized (FIPS 205 §9.2), falling back to
  the deterministic variant if the RNG fails.
- **ML-KEM keys are checked where `aws-lc-rs` checks lengths only**:
  `DecapsulationKey::new` rejects a key failing FIPS 203's hash check, and
  `encapsulation_key()` also works on restored keys, as `dk` contains `ek`.
- **Key seeds are public inputs; per-operation randomness is not.** Every
  private key can be built from, and exported as, the key material its
  standard defines: ML-KEM's `d || z` and the hybrids' 32-byte seeds
  (`DecapsulationKey::from_seed`, `seed_bytes`), ML-DSA's `ξ` and SLH-DSA's
  seeds (`PqdsaKeyPair::from_seed`), EdDSA seeds (`from_seed_unchecked`,
  `seed()` / `seed_bytes()`), and raw X25519, X448 and EC scalars
  (`agreement::PrivateKey::from_private_key`,
  `EcdsaKeyPair::from_private_key`). `generate()` is the same path with a
  fresh random seed. ML-KEM's encapsulation `m`, ML-DSA's `rnd` and ECDSA's
  nonce are never inputs, as reusing one leaks the shared secret or the
  key, and `SecureRandom` stays sealed so callers cannot supply their own
  "randomness". Known-answer tests for those stay inside the crate.
- **secp256k1 ECDSA accepts high `s`**, as FIPS 186-5 and SEC 1 define
  ECDSA; Bitcoin's low-`s` rule belongs to its protocol.

## Verifying locally

```sh
tools/vendor.sh                     # fetch vendor/ and vectors/ from pinned upstream (network)
tools/vendor.sh --check             # ... and diff against what is checked in
scripts/check.sh                    # hashes, fmt, clippy, tests (x86, AArch64, s390x, PowerPC under QEMU), every-target builds, panic audit
scripts/ct.sh                       # constant-time matrix: machine code + Valgrind
scripts/api-compat.sh               # drop-in API check against ring and aws-lc-rs (nightly rustdoc JSON)
scripts/miri.sh                     # x86 and AArch64 hardware paths under Miri (nightly)
scripts/fuzz.sh [secs] [target...]  # differential fuzzing (nightly + cargo-fuzz)
```

The gates need Valgrind, GNU binutils (`objdump`, `readelf`), `rg`,
`python3`, qemu-user, the Debian cross toolchains for AArch64, s390x and
PowerPC (`gcc-<arch>-linux-gnu`, `libc6-dev-<arch>-cross`), and the Rust
targets `scripts/check.sh` names.

## Benchmarks

Criterion benches, one per algorithm family as in `fuzz/`:

```sh
scripts/bench.sh --bench aes                 # ours only
BENCH_TARGET=all scripts/bench.sh            # every provider, every bench
BENCH_TARGET=tachyon,ring scripts/bench.sh --bench p256
```

The script builds with `--cfg tachyon_rng="os"`, so tachyon draws its
randomness from the OS CSPRNG as the other providers do, not from the
per-request reseeding `Drbg`; a plain `cargo bench` refuses to run.

`BENCH_TARGET` takes a comma-separated list: `tachyon` (default), `ring`,
`aws-lc`, `rustcrypto`, `dalek` (`x25519-dalek`, `ed25519-dalek`), or
`all`. A provider runs only where it has the algorithm, and aws-lc-rs only
on x86-64 and AArch64:

| Bench | ring | aws-lc-rs | RustCrypto / dalek |
| :--- | :---: | :---: | :---: |
| `aes` (GCM, GCM-SIV) | GCM | ✅ | ✅ |
| `aes_extended` (CCM, OCB, SIV, CTR, CBC, CFB, ECB, XTS, CMAC, GMAC, KW) | ❌ | CTR, CBC, CFB, ECB, CMAC, KW | CCM, OCB, SIV |
| `chacha` (ChaCha20-Poly1305) | ✅ | ✅ | ✅ |
| `hashing` (SHA-256, SHA-512, SHA3-256) | SHA-2 | ✅ | ✅ |
| `hmac`, `hkdf` (SHA-256, SHA-512) | ✅ | ✅ | ✅ |
| `curve25519` (X25519, Ed25519) | ✅ | ✅ | dalek |
| `p256`, `p384` | ✅ | ✅ | ✅ |
| `p521` | ❌ | ✅ | ✅ |
| `secp256k1` | ❌ | ECDSA | ✅ |
| `rsa` (PKCS#1 v1.5, 2048 and 3072 bits) | ✅ | ✅ | ❌ |
| `mlkem`, `mldsa` | ❌ | ✅ | ✅ |
| `curve448`, `slhdsa` | ❌ | ❌ | ✅ |

RustCrypto's `ml-kem`, `ml-dsa`, `slh-dsa`, `x448` and `ed448-goldilocks`
are unaudited or pre-release, for speed comparison only. Its `rsa` (open
Marvin advisory) is left out.

## License

Licensed under the [0BSD license](https://opensource.org/license/0bsd).

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in
this crate shall be licensed as above, without any additional terms or conditions.

Tachyon Crypto is an independent project, not affiliated with or endorsed by developer(s) of ring or aws-lc.
"ring" or "aws-lc" or "aws-lc-rs" is used only to describe what Tachyon Crypto is compatible with.

Vendored code and test vectors keep their upstream licenses, next to
them in `vendor/` and `vectors/`.
