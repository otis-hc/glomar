# Security policy

`tachyon-crypto` is **unaudited** and has no released versions.

## Reporting a vulnerability

Email **hacer.bark@proton.me** privately. Please don't open a public issue.
Include the affected algorithm, the target CPU and compiler settings, and a
reproducer if you have one.

## Threat model

A claim is **guaranteed** only when a gate checks it: `scripts/check.sh`,
`scripts/ct.sh` or `scripts/fuzz.sh`.

### Guaranteed

**Hostile public inputs.** The adversary controls every public input: keys,
signatures, peer public keys, encoded documents. For any of them the library
has no undefined behaviour, never panics and never reads out of bounds.
- Safe Rust: `unsafe` is denied crate-wide and allowed per item, with a
  reason, only for the `ct` optimisation barrier, `zeroize`'s volatile
  writes, and on x86 / x86-64: calls into `#[target_feature]` functions,
  each behind a token that exists only once the feature is known present
  (enabled by the target or reported by CPUID); unaligned vector loads and
  stores of whole arrays (`src/simd.rs`); and `XGETBV` after CPUID reports
  OSXSAVE.
- Lints deny panicking constructs, indexing, unchecked arithmetic, `as` casts
  and integer division. Only the vendored fiat-crypto modules may use `as`.
- `tools/panic-audit` links the whole public API only if no panic path survives
  optimisation, with 1 and 16 codegen units; a probe with a deliberate panic
  must fail to link.

**Timing side channels.** The adversary shares the core or an SMT sibling,
runs cache attacks, and has precise timers. Secrets never influence control
flow, memory addresses, or operands of variable-latency instructions.
- By construction: secrets flow through `ct::Choice` masks behind an
  optimisation barrier; table lookups scan every entry; division is forbidden.
  Software AES is bitsliced (no tables); software GHASH and POLYVAL use
  integer multiplication on masked operands. AES-NI, VAES, PCLMULQDQ,
  VPCLMULQDQ and SHA-NI are all in Intel's DOIT list.
  Which implementation runs depends only on CPUID, never on data.
  Ed25519 verification is variable time on purpose: every input to it
  (key, message, signature) is public.
- Authentication verdicts (AEAD tags, PKCS#7 padding, the KW integrity
  check) stay `Choice`s until the final `Ok`/`Err`; on failure the output
  buffer is zeroed with a mask, not a branch.
- Checked by `scripts/ct.sh` on the machine code of `tools/ct-audit`, for eight
  configurations of opt-level, LTO, codegen units and target CPU:
  - `tools/asm-audit.py`: every function reachable from a secret-handling
    entry point uses only instructions in Intel's data-operand-independent
    timing (DOIT) table, or a reviewed exception the run prints (VEX forms of
    listed moves, `movbe`, and `bzhi` for constant masks on BMI2 targets).
    The field, scalar, point and ladder kernels must also be straight-line.
  - Valgrind memcheck runs every operation with tainted secrets: no branch or
    address may depend on them.
  - Both tools first prove they catch a planted secret branch and `div`.

  The checks cover x86-64 with the gate's toolchain; rerun them after every
  toolchain upgrade. Valgrind executes only the implementations the gate's
  CPU has (and Valgrind supports); the others (VAES, VPCLMULQDQ, AVX-512
  and SHA-NI on the current gate machine) are linked
  into the runtime-dispatch builds, so asm-audit checks their instructions,
  and `scripts/miri.sh` checks them for correctness and undefined behaviour.

**Functional correctness.**
- Proven: field and scalar arithmetic is fiat-crypto's output, machine-checked
  in Coq, used within its stated preconditions (`Scalar` can only hold
  reduced values; every `Fe` is tight-bounded).
- Tested: the hand-written code on top (Edwards points, the X25519 ladder,
  Ed25519, SHA-2, Keccak, AES and its modes) against Wycheproof, NIST ACVP
  and RFC 7748/8032/7253/8452 vectors; the group laws on random inputs;
  byte-identical keys and signatures to `ring` and ed25519-dalek; agreement
  of every AES, GHASH/POLYVAL and SHA-2 implementation with RustCrypto; and
  differential fuzzing of X25519, Ed25519, every hash and the AES modes
  against independent implementations.
- The SHA512-extension path has run only under
  Miri, through transcriptions of the instructions' pseudocode in the Intel
  Intrinsics Guide: no CPU the gate has seen implements them.

**Misuse resistance, at least as strong as `ring`.**
- X25519 ephemeral keys are consumed by agreement and wiped; low-order peer
  keys (all-zero shared secret) are rejected.
- Ed25519 verification is `ring`'s cofactorless check, except that public keys
  must be canonical (RFC 8032 §5.1.3). `ring` also accepts e.g. `p + 1` for the
  identity, under which any `([S]B, S)` verifies.
- PKCS#8 parsing matches `ring`'s two byte layouts exactly; `from_pkcs8`
  requires v2 and checks the public key against the seed.
- `SecureRandom` is sealed.
- AEADs never release unauthenticated plaintext. GCM-SIV and SIV tolerate
  nonce reuse (revealing only message equality); for GCM, CCM and OCB it is
  catastrophic, and short tags (CCM's 4 and 8 bytes) weaken forgery
  resistance, as their standards say.
- XTS keys whose halves are equal are rejected (FIPS 140-3 IG C.I).
- The unauthenticated `cipher` modes provide no integrity. CBC-PKCS#7
  decryption checks the padding in constant time, but whether it failed is
  returned: protocols must authenticate first or risk a padding oracle. ECB
  reveals equal blocks.

**Supply chain.** The only runtime dependency is `getrandom`. The fiat-crypto
code is vendored from a pinned commit, hash-checked on every gate run and
reproducible with `tools/vendor.sh --check`; its one transformation deletes
attribute lines. Oracle crates are dev- and fuzz-only and never ship.

### Requirements on your build

- **Overflow checks off for this crate** (Cargo's release default). fiat's
  generated arithmetic uses plain `+` and `*`; with `overflow-checks = true`,
  or in debug builds, each gains a branch whose condition is computed from
  secrets. fiat proves those branches are never taken, but such builds are
  outside what `scripts/ct.sh` checks. To keep overflow checks elsewhere:

  ```toml
  [profile.release.package.tachyon-crypto]
  overflow-checks = false
  ```

### Best effort

- **Zeroization.** Keys and shared secrets are wiped on drop with volatile
  writes. Copies in registers or spilled stack slots are not.
- **Hardware timing modes.** Intel Ice Lake and newer only guarantee
  data-independent timing with DOITM enabled by the kernel.
- **Other architectures.** The code is portable (32-bit x86 shares the
  SIMD code), but constant time is checked only on x86-64.

### Out of scope

Physical side channels, fault injection (deterministic Ed25519 signing is a
known target), speculative execution, frequency side channels (Hertzbleed), a
compromised OS or kernel CSPRNG, and quantum adversaries.
