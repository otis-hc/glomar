# tachyon-crypto

Constant-time cryptography in Rust, with formally verified assembly for
elliptic curves, and a `ring` / `aws-lc-rs` compatible API.

> **Status: unaudited, pre-release.** Do not use it to protect real data yet.

## Why

- **Rust, plus proven assembly.** No C, no build script. The only assembly is
  AWS's s2n-bignum for elliptic-curve scalar multiplication on x86-64 and
  AArch64 Linux, vendored and linked with `global_asm!`; other targets, and
  Miri, run the Rust implementation. `unsafe` is limited to an empty `asm!`
  optimisation barrier, volatile writes for zeroization, the declarations of
  s2n-bignum's functions and, on x86 / x86-64, calls into CPU-feature-gated
  intrinsics, unaligned vector loads and stores, and `XGETBV`. Each use is
  allowed individually, with its reason.
- **Proven arithmetic where tests are weakest.** Curve25519 field and scalar
  arithmetic is fiat-crypto's generated Rust, machine-checked in Coq for
  functional correctness: the rare-carry bugs that test vectors miss.
  X25519, Ed25519 and P-256/384/521 scalar multiplication on x86-64 and
  AArch64 Linux is s2n-bignum's assembly, whose object code is proven
  correct in HOL Light.
- **Constant time checked on the machine code.** For eight compiler
  configurations (opt-levels, LTO, codegen units, target CPUs), the gate
  disassembles the binary and requires straight-line kernels and only
  instructions from Intel's data-operand-independent timing list on every
  secret path, then runs it under Valgrind with secrets tainted.
- **No reachable panics.** Lints forbid panicking constructs, and a link-time
  audit fails if any panic path survives optimisation.
- **Checked against standards and established implementations:** NIST ACVP,
  Wycheproof and RFC vectors, byte-for-byte agreement with `ring`,
  x25519-dalek, ed25519-dalek and RustCrypto (`sha2`, `sha3`, `shake`, `aes`
  and its modes), and differential fuzzing. Hardware paths this machine
  lacks (VAES, VPCLMULQDQ, AVX-512, SHA-NI) run under Miri.
- **One runtime dependency:** `getrandom`.
- **Drop-in.** `ring = { package = "tachyon-crypto", version = "0.0.1" }`.

Only NIST- and IETF-standardized algorithms are implemented (so no
XTS-AES-192 or AES-192-GCM-SIV, which no standard defines).

## Hardware acceleration

| Family | Implementations, best first |
|---|---|
| AES | VAES on 512-bit registers, VAES on 256-bit registers, AES-NI, bitsliced software |
| GHASH, POLYVAL | VPCLMULQDQ 512-bit, VPCLMULQDQ 256-bit, PCLMULQDQ, integer-multiply software |
| SHA-224/256 | SHA-NI, software |
| SHA-384/512 | SHA512 extension, software |

The choice is per family, on x86 and x86-64:

- A feature the target enables (`-C target-cpu=...` or
  `-C target-feature=...`) is used unconditionally, and the implementations
  below it are not compiled in.
- Other features are detected once at runtime with CPUID (no `std`
  needed).
- `--cfg tachyon_static_dispatch` turns runtime detection off: only what the
  target enables is used, and the detection code is not compiled in. Use it
  when the build targets exactly the machine it runs on.

Other architectures use the software implementations.

Note: Intel's data-operand-independent timing (DOIT) list, revision of
2026-02-23, does not yet include the SHA512 extension (VSHA512RNDS2,
VSHA512MSG1, VSHA512MSG2), nor the other 2023–24 crypto additions (SM3, SM4,
Key Locker). That is an absence of a guarantee, not a known leak; the
extension is used where available.
[SECURITY.md](SECURITY.md) spells out what is and isn't guaranteed.

## Available now

- `agreement`: X25519.
- `signature`: Ed25519 (`Ed25519KeyPair`, `UnparsedPublicKey::verify`), and
  `pkcs8::Document`, all in `ring`'s formats.
- `aead`: AES-GCM, AES-GCM-SIV, AES-CCM, AES-OCB and AES-SIV with
  AES-128/192/256 (GCM-SIV: 128/256), in `ring`'s API, with per-algorithm
  nonce and tag lengths (e.g. `AES_128_CCM_13_8`, `AES_256_OCB_TAGLEN96`).
- `cipher`: AES CTR, CFB128, CBC, ECB, CBC/ECB with PKCS#7, and XTS-AES-128/256,
  in `aws-lc-rs`'s API.
- `cmac`: AES-CMAC; `key_wrap`: AES-KW. Both in `aws-lc-rs`'s API.
- `digest`: SHA-224/256/384/512, SHA-512/224, SHA-512/256, SHA3-224/256/384/512,
  and SHAKE128/256 (`XofContext`).
- `rand`: `SystemRandom`, `SecureRandom`, `generate`.

## Layout

```
src/        the library (`tachyon_crypto`)
vendor/     fiat-crypto's Rust and s2n-bignum's preprocessed assembly, pinned and hash-checked; never edited
vectors/    pinned NIST ACVP and Wycheproof test vectors (not packaged)
fuzz/       cargo-fuzz targets: x25519, ed25519, hashing, aes (separate nightly workspace)
tools/      ct-audit, asm-audit.py, ctgrind, panic-audit, vendor.sh
scripts/    the local gates
```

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

To add a fuzz target, run `cargo +nightly fuzz add <name>` and write
`fuzz/fuzz_targets/<name>.rs`. `scripts/fuzz.sh` picks it up automatically.

## License

0BSD. Vendored code and test vectors keep their upstream licenses, next to
them in `vendor/` and `vectors/`.
