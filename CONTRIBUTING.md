# Contributing

## Checks

```sh
tools/vendor.sh --check    # vendor/ and vectors/ match their pinned upstreams
scripts/check.sh           # hashes, fmt, clippy, tests, every-target builds, panic audit
scripts/ct.sh              # constant-time matrix: machine-code audit and Valgrind
scripts/api-compat.sh      # drop-in API check against ring and aws-lc-rs
scripts/miri.sh            # x86 and AArch64 hardware paths under Miri
scripts/fuzz.sh 60 aes     # differential fuzzing: [secs] [target...]
```

`tools/vendor.sh` without `--check` fetches `vendor/` and `vectors/` again.
`scripts/check.sh` runs the tests on x86, and on AArch64, s390x and PowerPC
under QEMU. The API check, Miri and fuzzing need nightly, and fuzzing also
needs cargo-fuzz.

You'll need Valgrind, GNU binutils (`objdump`, `readelf`), `rg`, `python3`,
qemu-user, the Debian cross toolchains for AArch64, s390x and PowerPC
(`gcc-<arch>-linux-gnu`, `libc6-dev-<arch>-cross`), and the Rust targets named
in `scripts/check.sh`.

## Benchmarks

There's one Criterion bench per algorithm family:

```sh
scripts/bench.sh --bench aes       # glomar only
BENCH_TARGET=all scripts/bench.sh  # every provider, every bench
BENCH_TARGET=glomar,ring scripts/bench.sh --bench p256
```

`BENCH_TARGET` is a comma-separated list of `glomar` (the default), `ring`,
`aws-lc`, `rustcrypto`, `dalek` or `all`. The script builds with
`--cfg glomar_rng="os"` so every provider draws from the OS CSPRNG, and a plain
`cargo bench` refuses to run.

| Bench | `ring` | `aws-lc-rs` | RustCrypto / dalek |
|---|:---:|:---:|:---:|
| `aes` (GCM, GCM-SIV) | GCM | ✓ | ✓ |
| `chacha` (ChaCha20-Poly1305) | ✓ | ✓ | ✓ |
| `hashing` (SHA-256, SHA-512, SHA3-256) | SHA-2 | ✓ | ✓ |
| `hmac`, `hkdf` (SHA-256, SHA-512) | ✓ | ✓ | ✓ |
| `curve25519` (X25519, Ed25519) | ✓ | ✓ | dalek |
| `p256`, `p384` | ✓ | ✓ | ✓ |
| `p521` | | ✓ | ✓ |
| `secp256k1` | | ECDSA | ✓ |
| `rsa` (PKCS#1 v1.5, 2048 and 3072 bits) | ✓ | ✓ | |
| `mlkem`, `mldsa` | | ✓ | ✓ |
| `curve448`, `slhdsa` | | | ✓ |

`aws-lc-rs` runs on x86-64 and AArch64 only. RustCrypto's `ml-kem`, `ml-dsa`,
`slh-dsa`, `x448` and `ed448-goldilocks` are unaudited or pre-release, so
they're here for speed comparison only. Its `rsa` crate is left out because of
the open Marvin advisory.
