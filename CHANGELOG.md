# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Pre-1.0, a minor bump (`0.x`) is where breaking changes land; patch releases stay
compatible.

## [Unreleased]

### Added

- `glomar::with_scrubbed_stack` loads a long-lived key so that no copy of it is
  left on the stack.
- `tests/stack_residue.rs` scans dead stack for secrets after each public
  call that handles a key.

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
- `DecapsulationKey::new` applies FIPS 203 §7.2's modulus check to the `ek`
  inside `dk`.
- `PqdsaKeyPair::from_raw_private_key` rejects an SLH-DSA key whose `PK.root`
  doesn't match its seeds. Loading one now costs as much as generating it.
- `scripts/ct.sh` also audits the portable tier, with detection compiled out.
- Key generation, loading and export, and private-key operations, use more
  stack, as they wipe what they used. See the table in `SECURITY.md`.

### Security

- Public calls that handle private keys no longer leave copies of them in dead
  stack. Whole ML-KEM, ML-DSA, SLH-DSA, RSA and AES keys survived `drop` in
  moved-from slots, and a working ML-KEM key could be recovered from a dump.
  Long-lived keys should load through `with_scrubbed_stack`.
- ML-KEM decapsulation no longer leaves `m` on the stack, which on a forged
  ciphertext is the value implicit rejection hides.
- ML-KEM's internal decapsulation rejects wrong lengths itself: an empty
  ciphertext gave a secret computable from `ek`. No public path reached it.
- GCM and GMAC keys wipe all of their GHASH key. A smaller variant's unused
  tail kept stale stack past `drop`, including a copy of the AES key.
- A `None` seed in an ML-KEM or post-quantum signature key is wiped too.
- AEAD tag checks reject an empty tag themselves.

### Fixed

- One-shot AES-CFB128 decryption returned wrong bytes for the last partial
  segment of any message not a whole number of blocks.
- `poly1305::Context::with_key` sets `PSTATE.DIT` while it loads the key.
- The `aead` docs no longer say that GCM refuses opens past its data limit.
- secp256k1 ECDSA is no longer listed as missing from `aws-lc-rs`.

## [0.1.0] - 2026-11-02

Initial release of `glomar` and `glomar-rustls`.
