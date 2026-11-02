# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Pre-1.0, a minor bump (`0.x`) is where breaking changes land; patch releases stay
compatible.

## [Unreleased]

### Changed

- Rewrote the README and `SECURITY.md`, moved reference tables into the crate
  docs, and added `CONTRIBUTING.md` for the checks and benchmarks.
- `scripts/check.sh` now covers only the machine it runs on, x86-64 or AArch64.
  Cross-target builds and the big-endian tests under QEMU moved to
  `scripts/cross.sh`, and AArch64 is tested on real hardware (`c8g`) instead of
  QEMU.
- AES key expansion no longer depends on how `core`'s `Zip` is specialised.
- The AES fuzz target decrypts CTR and CFB.
- `tools/asm-audit.py` accepts `VEXTRACTF32X4`, which Intel's DOIT table lists.
- Each dispatch tier now lists its target features, public name and `Accel` in
  one table. Detection, `glomar::cpu` and the tier tests are derived from it.
- `cpu::backends()` returns ten entries, adding `cpu::keccak_parallel()` for the
  multi-state Keccak used by ML-KEM, ML-DSA, SLH-DSA and the parallel XOFs.
- CPU detection requires everything rustc enables with a target feature,
  including FMA and F16C for AVX-512, and SSE3, SSE4.1 and SSE4.2 for AVX.

### Fixed

- One-shot AES-CFB128 decryption returned wrong bytes for the last partial
  segment of any message not a whole number of blocks.
- `poly1305::Context::with_key` sets `PSTATE.DIT` while it loads the key.
- The `aead` docs no longer say that GCM refuses opens past its data limit.
- secp256k1 ECDSA is no longer listed as missing from `aws-lc-rs`.

## [0.1.0] - 2026-11-02

Initial release of `glomar` and `glomar-rustls`.
