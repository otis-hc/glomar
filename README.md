# Tachyon Crypto

Constant-time cryptography in Rust, with formally verified assembly for
elliptic curves, and an API compatible with both `ring` and `aws-lc-rs`.

> **Status: unaudited, pre-release.** Do not use it to protect real data yet.

## Why

- **Rust, plus proven assembly.** No C, no build script. The only assembly is
  AWS's s2n-bignum for elliptic-curve scalar multiplication on x86-64 and
  AArch64 Linux, vendored and linked with `global_asm!`; other targets, and
  Miri, run the Rust implementation. `unsafe` is limited to an empty `asm!`
  optimisation barrier, volatile writes for zeroization, the declarations of
  s2n-bignum's functions, on x86 / x86-64 calls into CPU-feature-gated
  intrinsics, unaligned vector loads and stores, and `XGETBV`, and on AArch64
  reading and writing `PSTATE.DIT` and declaring libc's `getauxval`. Each use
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
  fuzzing), and differential fuzzing.
- **One runtime dependency:** `getrandom`.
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

| Family | Implementations, best first |
|---|---|
| AES | VAES on 512-bit registers, VAES on 256-bit registers, AES-NI, bitsliced software |
| GHASH, POLYVAL | VPCLMULQDQ 512-bit, VPCLMULQDQ 256-bit, PCLMULQDQ, integer-multiply software |
| ChaCha20, XChaCha20 | AVX-512 (16 blocks at once), AVX2 (8), SSSE3 (4), software |
| SHA-1 | SHA-NI, software |
| SHA-224/256 | SHA-NI, software |
| SHA-384/512 | SHA512 extension, software |
| Keccak-f[1600] | BMI1 (ANDN), software |
| Keccak-f[1600], 4 or 8 states | AVX-512 (8 at once), AVX2 (4 at once), software |

The choice is per family, on x86 and x86-64:

- A feature the target enables (`-C target-cpu=...` or
  `-C target-feature=...`) is used unconditionally, and the implementations
  below it are not compiled in.
- Other features are detected once at runtime with CPUID (no `std`
  needed).
- `--cfg tachyon_static_dispatch` turns runtime detection off: only what the
  target enables is used, and the detection code is not compiled in. Use it
  when the build targets exactly the machine it runs on.

Other architectures use the software implementations. On AArch64 (Linux,
Android, macOS) every operation on secrets runs with `PSTATE.DIT` set where
the CPU has `FEAT_DIT`, and restores the caller's value afterwards.

Note: Intel's data-operand-independent timing (DOIT) list, revision of
2026-02-23, does not yet include the SHA512 extension (VSHA512RNDS2,
VSHA512MSG1, VSHA512MSG2), nor the other 2023–24 crypto additions (SM3, SM4,
Key Locker). That is an absence of a guarantee, not a known leak; the
extension is used where available.
[SECURITY.md](SECURITY.md) spells out what is and isn't guaranteed.

## Available now

- `agreement`: X25519, X448, and ECDH on P-256, P-384, P-521 and secp256k1
  (`ECDH_P256`, ..., `ECDH_P256K1`), with uncompressed SEC 1 public keys.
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
    `private_key()` (`EcPrivateKeyBin`, `EcPrivateKeyRfc5915Der`); public
    keys as X.509 `SubjectPublicKeyInfo` and, for ECDSA, compressed or
    uncompressed SEC 1 points (`encoding::AsDer`, `encoding::AsBigEndian`).
  - `ParsedPublicKey`: a key validated once, from its raw encoding or an
    X.509 `SubjectPublicKeyInfo`, as in `aws-lc-rs`.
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
- `hmac`: HMAC over SHA-1 (legacy), SHA-224/256/384/512 and
  SHA3-224/256/384/512; `hkdf`: HKDF over the same, bar SHA-224.
- `aead`: AES-GCM, AES-GCM-SIV, AES-CCM, AES-OCB and AES-SIV with
  AES-128/192/256 (GCM-SIV: 128/256), in `ring`'s API, with per-algorithm
  nonce and tag lengths (e.g. `AES_128_CCM_13_8`, `AES_256_OCB_TAGLEN96`) and
  each standard's limits on plaintext and associated-data length. Keys
  derive from HKDF directly (`UnboundKey::from(okm)`), as in `ring`.
  - ChaCha20-Poly1305 (`CHACHA20_POLY1305`, RFC 8439), as in `ring`, and
    XChaCha20-Poly1305 (`XCHACHA20_POLY1305`, draft-irtf-cfrg-xchacha-03),
    whose 24-byte nonces can be random; neither `ring` nor `aws-lc-rs` has
    the latter.
- `chacha`: raw ChaCha20 and XChaCha20 from any block counter, failing
  rather than wrapping past block `2^32 - 1`; `poly1305`: the one-time
  authenticator, on fiat-crypto's verified arithmetic, with single-use keys.
  Neither crate exposes these.
- `constant_time::verify_slices_are_equal`.
- `cipher`: AES CTR, CFB128, CBC, ECB, CBC/ECB with PKCS#7, and XTS-AES-128/256,
  in `aws-lc-rs`'s API.
- `cmac`: AES-CMAC; `key_wrap`: AES-KW. Both in `aws-lc-rs`'s API.
- `digest`: SHA-1 (`SHA1_FOR_LEGACY_USE_ONLY`), SHA-224/256/384/512,
  SHA-512/224, SHA-512/256, SHA3-224/256/384/512, and SHAKE128/256
  (`XofContext`).
- `rand`: `SystemRandom`, `SecureRandom`, `generate`.
- `digest::ParallelXofContext`: SHAKE128/256 on 4 or 8 inputs at once,
  for ML-KEM, ML-DSA and SLH-DSA.

## Design decisions

These are deliberate, not findings:

- **AES-GCM accepts IVs of 1 to 128 bytes**, as SP 800-38D §5.2.1.1 defines
  them and ACVP and Wycheproof test them. `nonce_len()` and
  `Nonce::assume_unique_for_key` stay at the recommended 12 bytes; a
  non-96-bit IV is hashed into the counter block, so random IVs then have
  SP 800-38D §8.3's weaker collision bounds. `ring` accepts only 12 bytes.
- **Signatures are hedged, not deterministic** (see above): Ed25519 and
  Ed448 as draft-irtf-cfrg-det-sigs-with-noise-05 §3 specifies, ECDSA as its
  §4 does, on top of RFC 6979. If the RNG fails, the deterministic nonce is
  used.
- **secp256r1, secp384r1 and secp521r1 are P-256, P-384 and P-521** (SEC 2
  and SP 800-186 define the same curves), so they have no separate API.
- **`EcdsaKeyPair` follows `ring` 0.17**, whose `from_pkcs8` and
  `from_private_key_and_public_key` take an RNG; `aws-lc-rs`'s take none.
  Code written for `aws-lc-rs` needs that one argument added.
- **ECDSA and ECDH public keys are read as uncompressed points only**, as
  in `ring`; ECDSA keys can be exported compressed.
- **RSA keys follow `ring`'s rules**, extended to `aws-lc-rs`'s 8192 bits:
  private keys are two-prime, 2048 to 8192 bits (`ring`: 4096), with primes
  of a multiple of 512 bits and `65537 <= e < 2^33`; verification takes
  1024 to 8192 bits and `3 <= e < 2^33`. Multi-prime keys are rejected.
- **RSA PKCS#1 v1.5 decryption returns `Err` on bad padding**, as
  `aws-lc-rs` does. Its check is constant time (no Marvin-style timing
  leak), but the `Ok`/`Err` result is itself Bleichenbacher's padding
  oracle wherever an attacker can observe it: use OAEP.
- **secp256k1 ECDSA accepts high `s`**, as FIPS 186-5 and SEC 1 define
  ECDSA; Bitcoin's low-`s` rule belongs to its protocol.

## Verifying locally

```sh
tools/vendor.sh                     # fetch vendor/ and vectors/ from pinned upstream (network)
tools/vendor.sh --check             # ... and diff against what is checked in
scripts/check.sh                    # hashes, fmt, clippy, tests, panic audit
scripts/ct.sh                       # constant-time matrix: machine code + Valgrind
scripts/miri.sh                     # hardware paths under Miri, for CPUs this one lacks (nightly)
scripts/fuzz.sh [secs] [target...]  # differential fuzzing (nightly + cargo-fuzz)
```

The gates need Valgrind, GNU binutils (`objdump`, `readelf`), `rg`,
`python3` and the `i686-unknown-linux-gnu` Rust target.

## License

Licensed under the [0BSD license](LICENSE).

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in
this crate shall be licensed as above, without any additional terms or conditions.

Tachyon Crypto is an independent project, not affiliated with or endorsed by developer(s) of ring or aws-lc.
"ring" or "aws-lc" or "aws-lc-rs" is used only to describe what Tachyon Crypto is compatible with.

Vendored code and test vectors keep their upstream licenses, next to
them in `vendor/` and `vectors/`.
