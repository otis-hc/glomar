# Security Policy

> [!CAUTION]
> **No independent audit, not a stable release.** No third party has reviewed
> this code, and while it is 0.x any release may break the API.

## Reporting a vulnerability

Email **hacer.bark@proton.me** privately. Please don't open a public issue.

Include:

- the affected algorithm and API;
- the target CPU, OS and compiler settings (`target-cpu`, opt-level, LTO);
- a reproducer, if you have one.

## Contents

- [Threat model](#threat-model)
- [Guaranteed](#guaranteed)
  - [Memory safety and panics](#memory-safety-and-panics)
  - [Timing side channels](#timing-side-channels)
  - [Functional correctness](#functional-correctness)
  - [Misuse resistance](#misuse-resistance)
  - [Supply chain](#supply-chain)
- [Requirements on your build](#requirements-on-your-build)
- [Best effort](#best-effort)
- [Out of scope](#out-of-scope)

## Threat model

A claim is **guaranteed** only when a gate checks it.

| Level | Meaning | Checked by |
|---|---|---|
| **Guaranteed** | Enforced on every gate run | `scripts/check.sh`, `scripts/ct.sh`, `scripts/fuzz.sh` |
| **Best effort** | Built to hold, but not machine-checked | — |
| **Out of scope** | Not defended against | — |

| Adversary | Capability |
|---|---|
| Network / input | Controls every public input: keys, signatures, peer public keys, encoded documents |
| Co-located | Shares the core or an SMT sibling, runs cache attacks, has precise timers |

## Guaranteed

### Memory safety and panics

For any public input the library has no undefined behaviour, never panics and
never reads out of bounds.

**`unsafe` is denied crate-wide** and allowed per item, with a reason, only for:

| Use | Location |
|---|---|
| Optimiser barriers: empty `asm!`, or volatile accesses on targets without stable inline asm | `src/platform/barrier.rs` |
| Entry into `#[target_feature]` functions: one `unsafe` call inside `kernel!`, behind a tier token | `src/platform/cpu/mod.rs` |
| Unaligned vector loads and stores of whole arrays, sizes checked at compile time | `src/platform/simd.rs`, `src/platform/neon.rs` |
| `XGETBV`, after CPUID reports OSXSAVE | `src/platform/cpu/detect.rs` |
| Reading and writing `PSTATE.DIT`, once the OS reports `FEAT_DIT` | `src/platform/dit.rs` |
| Declaring libc's `getauxval`; calling `sysctlbyname` on Apple platforms | `src/platform/cpu/detect.rs` |

**Tier tokens.** A token exists only once every feature of its tier is known
present (enabled by the target, or reported by CPUID on x86 / x86-64 and by
`AT_HWCAP` on AArch64). Each tier's features are listed once and `kernel!`
enables exactly those. The compiler checks that a tier implies the tiers it
claims to, and a test checks each detected tier against `std`'s detection. A
512-bit x86 token also stands for AVX2, which its tails use, so AVX-512 counts
as present only with AVX2.

**No linked assembly.** Inline `asm!` is limited to the optimiser barriers,
`PSTATE.DIT`, Valgrind client requests and the jitter source's AArch64 counter
read.

**Lints** deny panicking constructs, indexing, unchecked arithmetic, `as`
casts and integer division. Only the vendored fiat-crypto modules may use `as`.

**Panic audit.** `tools/panic-audit` links the whole public API only if no
panic path survives optimisation, across: 1 and 16 codegen units,
software-only dispatch, the `x86-64-v3` floor, opt-level `s`, and AArch64.
Every public function must be called there (`scripts/check.sh` checks by
name), and a probe with a deliberate panic must fail to link.

### Timing side channels

Secrets never influence control flow, memory addresses, or operands of
variable-latency instructions.

#### By construction

| Technique | Applies to |
|---|---|
| `ct::Choice` masks behind an optimiser barrier | All secret-dependent selection |
| Table lookups scan every entry | All tables indexed by secrets |
| Division forbidden (lint) | Everywhere |
| Bitsliced, table-free | Software AES |
| Integer multiplication on masked operands; only 32×32→32 multiplies on 32-bit targets (some cores' 32×32→64 are variable time) | Software GHASH, POLYVAL |
| Intel DOIT-listed instructions only | AES-NI, VAES, PCLMULQDQ, VPCLMULQDQ, SHA-NI, ANDN, AVX2 / AVX-512 integer ops in Keccak and fused AES kernels |
| Arm DIT-listed instructions under `PSTATE.DIT` (A64 ISA, 2026-09) | AESE, AESD, AESMC, AESIMC, PMULL, SHA-1 / SHA-256 / SHA-512 instructions, EOR3, RAX1, XAR, BCAX |
| Vector arithmetic, never branches | Fused kernels' counters and tweaks |

- Implementation choice depends only on CPUID, never on data.
- Every public operation on secrets sets `PSTATE.DIT` on AArch64. Asymmetric
  primitives (scalar multiplication, signing, key generation, decapsulation,
  the RSA private operation) take the DIT guard as a parameter, so a path that
  skips it does not compile.
- **Verification is public.** Ed25519, Ed448, ECDSA and RSA verification may
  be variable time: every input (key, message, signature) is public.

#### Elliptic curves

- Rejection sampling reveals one bit per rejected candidate, as FIPS 186-5
  §A.2.2 and §A.3.2 allow: EC key generation and RFC 6979's nonce loop branch
  on whether a candidate is in `[1, n - 1]` (rejection probability below
  `2^-32`).
- Everything else on a secret scalar is branch-free; `Field::from_be_ct`
  validates without branching.

#### RSA

- **Blinding.** Signing and decryption share one constant-time core, blinded
  as in BoringSSL and AWS-LC: it computes on `x · r^e` for a fresh random `r`,
  then multiplies by `r^-1` (constant-time binary extended GCD).
- **Core.** Montgomery multiplication with a masked final subtraction, a fixed
  4-bit window read by scanning the whole table, and Garner's CRT
  recombination, all on masks. Results are fixed-length big-endian, never
  trimmed.
- **Key validation** reveals only its verdicts, the bit lengths of `p` and `q`
  (fixed by `n`), and the low bits of `d`, `dP`, `dQ` (1 in every valid key),
  as in `ring`. The public self-check `y^e = x` is constant time in `y`.
- **Padding (OAEP, PKCS#1 v1.5)** scans the whole block on masks and folds
  every failure into one verdict: no Manger or Marvin timing oracle. PKCS#1
  v1.5 returns no verdict at all ([implicit rejection](#rsa-1)).
- **Key generation** reveals only why discarded candidates were rejected
  (below `√2` bound, too close to `p`, small factor, `e | w - 1`, a
  Miller-Rabin witness); each is drawn independently. Miller-Rabin, GCD, LCM,
  division and `e^-1` on kept values are constant time.

#### Authentication verdicts

AEAD tags, PKCS#7 padding, KW / KWP integrity checks, GMAC, KMAC, HMAC and
CMAC tags stay `Choice`s until the final `Ok` / `Err`. On failure the output is
zeroed with a mask, not a branch, and the expected tag is wiped. AEAD usage
counters are charged from public lengths only; a failed open is charged once
its `Err` is returned.

#### Post-quantum

ML-KEM, ML-DSA and SLH-DSA are in `scripts/ct.sh`'s matrix.

- **Arithmetic** is Barrett (ML-KEM) or Montgomery (ML-DSA) reduction by
  multiplication, never division (KyberSlash).
- **ML-KEM decapsulation** compares the re-encrypted ciphertext and selects the
  implicit-rejection secret on masks; message bits pass an optimiser barrier
  (Clangover).
- **Declassified values.** Values the algorithm makes public mid-operation are
  declassified inside the library (`platform::ct::declassify`: a Valgrind
  request in audit builds, a no-op otherwise):

  | Value | Why it is safe |
  |---|---|
  | `ρ`, the public key | Public by definition |
  | SLH-DSA's `R` and each signature part (and thus tree indices and chain lengths) | Part of the signature |
  | Number of rejected ML-DSA signing attempts (one verdict per attempt, not which bound failed) | Rejected challenges stay secret: `SampleInBall` is constant time in `c̃` |
  | Which SHAKE256 nibbles ML-DSA's `RejBoundedPoly` discarded | Independent of the kept ones, as in the reference implementation |
  | Which SHAKE256 bytes ML-DSA's `SampleInBall` rejected | Independent of the kept ones: an accepted `j` is uniform in `[0, i]` whatever came before it |

#### Machine-code verification — `scripts/ct.sh`

Runs on the machine code of `tools/ct-audit`, for eight configurations of
opt-level, LTO, codegen units and target CPU.

| Check | What it enforces |
|---|---|
| `tools/asm-audit.py` | Every function reachable from a secret-handling entry point uses only instructions in Intel's DOIT table, or a reviewed exception the run prints (VEX forms of listed moves, `movbe`, `bzhi` for constant masks on BMI2). Field, scalar, point and ladder kernels must be straight-line. |
| Valgrind memcheck | Every operation runs with tainted secrets; no branch or address may depend on them. |
| Self-test | Both tools must first catch planted leaks: a secret branch (both), a secret `div` and an unresolvable indirect call (asm-audit). |

asm-audit follows every call and jump, conditional ones included. An indirect
one must resolve, by a dataflow over its function, to known functions or the
function's own jump tables (read from the binary), or the check fails. The
audit build aborts on panic, so it has no landing pads; panic paths are ruled
out by panic-audit.

Operations covered for RSA and ECC are the secret cores:

| Family | Checked | Not checked (public) |
|---|---|---|
| RSA | CRT core, blinding's inversion, OAEP and PKCS#1 v1.5 decoders (with and without implicit rejection) | Key checks, public self-check, key generation's rejection loop |
| ECDSA, ECDH | Nonce derivation, `(r, s)`, `[d]Q` | Public success checks around them |

**Coverage limits.**

- x86-64 only, with the gate's toolchain: rerun after every toolchain upgrade.
- AArch64 machine code is not checked. It uses the same constant-time
  constructions and is run for correctness under QEMU and Miri.
- Valgrind runs only the implementations the gate's CPU has (and Valgrind
  supports). The others (VAES, VPCLMULQDQ, AVX-512 and SHA-NI on the current
  gate machine) are linked into the runtime-dispatch builds, so asm-audit
  checks their instructions and `scripts/miri.sh` checks them for correctness
  and undefined behaviour.

### Functional correctness

#### Proven

Field and scalar arithmetic is fiat-crypto's output, machine-checked in Coq and
used within its stated preconditions (`Scalar` holds only reduced values;
every `Fe` is tight-bounded). This covers Curve25519, Curve448, P-256, P-384,
P-521 and secp256k1; the Weierstrass curves and Curve448 use fiat's Montgomery
code (and, for P-521 and P-448, its unsaturated code).

fiat-crypto publishes no Rust for the P-521 and edwards448 scalars.
`tools/vendor.sh` generates them with fiat's generator, built by the CI run
that checked fiat's proofs at the pinned commit, after requiring that binary
to reproduce every published file it vendors byte for byte.

#### Tested

Everything hand-written on top of the proven arithmetic:

| Component | Checked against |
|---|---|
| Edwards and Weierstrass points | Group laws on random inputs |
| X25519, X448, Ed25519, Ed448 | RFC 7748 / 8032, Wycheproof; byte-identical keys and deterministic signatures to `ring` and ed25519-dalek; hedged signatures verified by both |
| ECDSA, ECDH | RFC 6979, Wycheproof, NIST ACVP; keys, PKCS#8 documents and signatures against `ring` in both directions |
| RSA | ACVP PKCS#1 v1.5 SigVer / SigGen, RSASP1, RSADP on CRT keys; Wycheproof signature, OAEP and PKCS#1 v1.5 sets; key acceptance identical to `ring`'s, apart from keys only the trial private operation rejects; PKCS#1 v1.5 signatures identical to `ring`'s; PSS verified both ways; generated keys accepted by `ring`; Montgomery and key-generation arithmetic against long division |
| SHA-1, SHA-2, Keccak | FIPS 180-4 vectors, ACVP; every SHA-2 implementation against RustCrypto; every Keccak tier against the portable code |
| HMAC, HKDF | Every hash against RustCrypto |
| AES and its modes | RFC 7253 / 8452, ACVP, Wycheproof; every AES, GHASH and POLYVAL implementation against RustCrypto; every fused CTR, XEX and GCM kernel against the portable code |
| KWP, GMAC | ACVP, Wycheproof (KWP also RustCrypto) |
| KMAC, cSHAKE | SP 800-185 samples, Wycheproof, ACVP byte-aligned cases |
| AArch64 tiers | QEMU user mode (every extension; Cortex-A53 without SHA-3 and SHA-512; software only); Miri, via line-by-line transcriptions of Arm's pseudocode for instructions Miri lacks |

**Differential fuzzing** against independent implementations: X25519, Ed25519,
every hash, the AES modes, RSA (parsing, signing, verification vs `ring`),
ML-KEM and ML-DSA (vs `aws-lc-rs`, including implicit rejection and key
checks). SLH-DSA, which has no audited independent implementation, is fuzzed
by its algebra.

### Misuse resistance

At least as strong as `ring`.

#### Key agreement and signatures

| Area | Guarantee |
|---|---|
| X25519, X448 | Ephemeral keys are consumed by agreement and wiped; low-order peer keys (all-zero shared secret) are rejected. |
| ECDH peer keys | Fully validated (SP 800-56A §5.6.2.3.3): uncompressed SEC 1 only, coordinates below `p`, on the curve. Every curve has cofactor 1, so small-subgroup and invalid-curve attacks are excluded. |
| ECDSA signing | RFC 6979 nonce hedged with fresh randomness (draft-irtf-cfrg-det-sigs-with-noise-05 §4). |
| ECDSA signatures | ASN.1 must be strict DER; `r` and `s` in `[1, n - 1]`. |
| EC PKCS#8 | `ring`'s structure only (v1, named curve, public key present, parameters absent or matching); public key checked against private key. |
| Ed25519, Ed448 signing | Nonce hedged with 32 fresh random bytes (§3), so a fault cannot yield two signatures sharing `r`. Falls back to RFC 8032's deterministic nonce if the RNG fails. |
| Ed25519, Ed448 verification | The cofactorless check, plus canonical public keys (RFC 8032 §5.1.3) and no `A` or `R` of small order, as ed25519-dalek's `verify_strict`. `ring` accepts both: e.g. `p + 1` for the identity, under which any `([S]B, S)` verifies, and small-order keys under which one signature verifies for every message. |
| EdDSA PKCS#8 | `ring`'s two byte layouts exactly; `from_pkcs8` requires v2 and checks the public key against the seed. |

#### RSA

| Area | Guarantee |
|---|---|
| Private key import | `ring`'s checks: two primes of a multiple of 512 bits, `p · q = n`, `qInv · q = 1 mod p`, ranges of `d`, `dP`, `dQ`, `e >= 65537`. Beyond them, one trial private operation rejects `dP` and `dQ` inconsistent with `e`. Primality is not tested. |
| Fault attacks | Every private-key result is checked against `e` before use, so a fault in one CRT half cannot reveal a prime (Bellcore). |
| Signature verification | Re-encodes the expected PKCS#1 v1.5 block and compares it whole: no lax `DigestInfo` parsing (Bleichenbacher `e = 3`, BERserk). Signatures must be exactly modulus length and in `[1, n - 1]`. |
| Decryption input | Rejects ciphertexts outside `1 < c < n - 1` (SP 800-56B rev. 2 §7.1.2.1). OAEP failures are one undifferentiated error. |
| PKCS#1 v1.5 decryption | Implicit rejection, as OpenSSL ≥ 3.2 by default (draft-irtf-cfrg-rsa-guidance-08 §7.2, checked against its Appendix B): invalid padding yields a synthetic message of synthetic length, `IRPRF` output under `KDK = HMAC-SHA256(SHA256(d), C)`. Validity is never returned, closing Bleichenbacher's 1998 oracle. `d` is used as stored, as the draft asks. |
| Key generation | FIPS 186-5 §A.1.3: primes above `√2 · 2^(bits - 1)`, `|p - q| >= 2^(bits - 99)`, trial division by 1024 primes, AWS-LC's Miller-Rabin round counts, `d > 2^(nlen / 2)`, and a pairwise signature test before return. |

#### Symmetric

| Area | Guarantee |
|---|---|
| AEAD lengths | Each standard's plaintext and associated-data limits (e.g. OCB's offsets are defined below `2^32` blocks). |
| AEAD usage limits | Each key counts sealed data and rejected forgeries, by length, and fails closed once attacker advantage could pass `2^-57`: draft-irtf-cfrg-aead-limits-13 (GCM, ChaCha20-Poly1305, CCM), RFC 8452 §9 (GCM-SIV), OCB3 and SIV birthday bounds. A 4-byte CCM tag cannot meet that bound and gets `2^-20` (2048 failed opens). Past the forgery limit only opens fail, so a key can still seal a rekey or a close. Counters live in the key: a second key from the same bytes starts afresh. |
| Forgery-limit denial of service | Anyone who can inject messages can spend a key's forgery limit: 64 failed opens for 8-byte tags, 2048 for 4-byte ones. Protocols that drop bad messages and keep the key must rekey before then; TLS over TCP closes on the first. `CCM_8` is not in `glomar-rustls`'s default suites, and is never offered for QUIC. |
| Random nonces | `RandomizedNonceKey` allows `2^32` nonces per key below 128 bits (SP 800-38D §8.3). |
| Unauthenticated plaintext | Never released. |
| Nonce reuse | GCM-SIV and SIV reveal only message equality. For GCM, CCM and OCB it is catastrophic; short tags (CCM's 4 and 8 bytes) weaken forgery resistance, as their standards say. |
| KMAC, GMAC | KMAC refuses tags under 32 bits (SP 800-185 §8.4.2); GMAC takes 96-bit nonces only. |
| XTS | Keys with equal halves are rejected (FIPS 140-3 IG C.I). |
| `cipher` modes | No integrity. CBC-PKCS#7 checks padding in constant time and zeroes the buffer on failure, but returns whether it failed: authenticate first or risk a padding oracle. ECB reveals equal blocks. |

#### Randomness

`rand::Drbg` is SP 800-90A `HMAC_DRBG` with SHA-512 at 256-bit strength.

- Entropy is credited to the OS CSPRNG only: 512 bits plus a 256-bit nonce at
  instantiation (twice the minimum), and a 512-bit reseed before every request
  (prediction resistance), so a copied state (`fork`) does not repeat output.
- CPU-jitter samples, the cycle counter, ASLR addresses, the x86 CPUID identity
  and the caller's bytes form the personalization string, credited with **no**
  entropy. `scripts/jitter.sh` gathers the SP 800-90B data. Measured on one
  quiet EC2 instance of each type in November 2026, in min-entropy per 8-bit
  sample, with `ea_non_iid` and `ea_restart` passing on all four: 0.98 on
  `c8a.large` (EPYC 9R45, whose TSC moves in steps of 26), 4.22 on `c8i.large`,
  4.32 on `c8g.large` and 4.78 on `c7i.large`. These figures describe those
  setups only, and a hypervisor can control the counter, so they justify no
  entropy credit.
- Checked against NIST ACVP `hmacDRBG` vectors, with and without prediction
  resistance.

### Supply chain

- The only runtime dependency is `getrandom` (plus its wasm-bindgen backend
  under the opt-in `wasm-js` feature, on `wasm32-unknown-unknown`).
- fiat-crypto is vendored from a pinned commit, hash-checked on every gate run
  and reproducible with `tools/vendor.sh --check`. Its one transformation
  deletes attribute lines.
- Oracle crates are dev- and fuzz-only and never ship.

## Requirements on your build

**Overflow checks off for this crate** (Cargo's release default). fiat's
generated arithmetic uses plain `+` and `*`; with `overflow-checks = true`, or
in debug builds, each gains a branch whose condition is computed from secrets.
fiat proves those branches are never taken, but such builds are outside what
`scripts/ct.sh` checks. To keep overflow checks elsewhere:

```toml
[profile.release.package.glomar]
overflow-checks = false
```

**Stack for the post-quantum algorithms.** Keys, matrices and signatures live
on the stack, with no allocator. Measured peaks (x86-64, release):

| Operation | Peak stack |
|---|---|
| ML-DSA-87 signing | ~320 KiB |
| ML-DSA-87 key generation | ~240 KiB |
| ML-KEM-1024 | ~120 KiB |
| SLH-DSA | ~40 KiB |

Rust's spawned threads get 2 MiB by default; size embedded and green-thread
stacks accordingly.

## Best effort

| Area | Status |
|---|---|
| **Zeroization** | Keys, shared secrets, hash and sponge states (keyed once HMAC and KDFs use them), unexposed `rand::Random` values, and the expanded-key copies AES kernels load into vector registers and spill are wiped on drop. Byte buffers: `memset` followed by an empty `asm!` that may read them, so they are not dead stores. Fixed-size values: one volatile store. Other copies in registers or spilled stack slots are not wiped. |
| **Hardware timing modes** | Intel Ice Lake and newer guarantee data-independent timing only with DOITM enabled by the kernel, which a user-space library cannot do. On Apple M1 and M2, `PSTATE.DIT` does not disable the data memory-dependent prefetcher (GoFetch); on M3 and later it does. |
| **SHA512 extension** | Intel's DOIT list (2026-02-23) does not include `VSHA512RNDS2`, `VSHA512MSG1`, `VSHA512MSG2`. An absence of a guarantee, not a known leak. |
| **AArch64** | Same constant-time constructions; hardware tiers tested under QEMU and Miri, not on silicon by the gate. `PSTATE.DIT` is set for every operation on secrets where the CPU has `FEAT_DIT` (Linux / Android: `HWCAP_DIT`; Apple: `hw.optional.arm.FEAT_DIT`, every Apple silicon Mac), restoring the caller's value. Not set on Windows or the BSDs. |
| **Other inline-asm targets** | Portable code (32-bit x86 shares the SIMD code); constant time is checked only on x86-64. |
| **Targets without stable inline asm** (WebAssembly, PowerPC, MIPS, SPARC, …) | Barriers fall back to volatile accesses: a volatile read in place of the empty `asm!` (LLVM may not assume its value, but nothing checks the machine code) and a volatile write per byte for wiping. Big-endian correctness is tested on s390x and PowerPC under QEMU. |
| **WebAssembly** | The engine recompiles the module with its own optimiser, which no Rust-side barrier reaches. **Treat constant time as absent.** |

## Out of scope

- Physical side channels (power, EM, acoustic)
- Fault injection, beyond the nonce hedging and RSA result checks above
- Speculative execution
- Frequency side channels (Hertzbleed)
- A compromised OS or kernel CSPRNG
- Quantum adversaries against the classical algorithms (ML-KEM, ML-DSA and
  SLH-DSA are designed against them)
