# Security Policy

> [!CAUTION]
> Nobody independent has audited this code yet, and while it's on 0.x any
> release may break the API.

## Reporting a vulnerability

Email **hacer.bark@proton.me** privately. Please don't open a public issue.

Include the affected algorithm and API, the target CPU, OS and compiler
settings (`target-cpu`, opt-level, LTO), and a reproducer if you have one.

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

Two adversaries are considered. One controls every public input: keys,
signatures, peer public keys, encoded documents. The other shares the core or
an SMT sibling, runs cache attacks and has precise timers.

Claims in this document come in three levels:

- **Guaranteed** claims are enforced by `scripts/check.sh`, `scripts/cross.sh`,
  `scripts/ct.sh` and `scripts/fuzz.sh`. If no script checks it, it doesn't get
  this label.
- **Best effort** means it's built to hold, but no machine checks it.
- **Out of scope** means it isn't defended against.

## Guaranteed

### Memory safety and panics

For any public input the library has no undefined behaviour, never panics and
never reads out of bounds.

`unsafe` is denied crate-wide. It's allowed per item, with a reason, only for:

| Use | Location |
|---|---|
| Optimiser barriers: empty `asm!`, or volatile accesses on targets without stable inline asm | `src/platform/barrier.rs` |
| Entry into `#[target_feature]` functions: one `unsafe` call inside `kernel!`, behind a tier token | `src/platform/cpu/mod.rs` |
| Unaligned vector loads and stores of whole arrays, sizes checked at compile time | `src/platform/simd.rs`, `src/platform/neon.rs` |
| `XGETBV`, after CPUID reports OSXSAVE | `src/platform/cpu/detect.rs` |
| Reading and writing `PSTATE.DIT`, once the OS reports `FEAT_DIT` | `src/platform/dit.rs` |
| Declaring libc's `getauxval`; calling `sysctlbyname` on Apple platforms | `src/platform/cpu/detect.rs` |

A tier token exists only once every feature of its tier is known present,
either enabled by the target or reported at runtime (CPUID on x86 and x86-64,
`AT_HWCAP` on AArch64). Each tier's features are listed once and `kernel!`
enables exactly those. The compiler checks that a tier implies the tiers it
claims to, and a test checks each detected tier against `std`'s detection. A
512-bit x86 token also stands for AVX2, which its tails use, so AVX-512 counts
as present only with AVX2.

There is no linked assembly. Inline `asm!` is limited to the optimiser barriers,
`PSTATE.DIT`, Valgrind client requests and the jitter source's AArch64 counter
read.

Lints deny panicking constructs, indexing, unchecked arithmetic, `as` casts and
integer division. Only the vendored fiat-crypto modules may use `as`.

`tools/panic-audit` links the whole public API only if no panic path survives
optimisation. It runs natively on x86-64 and AArch64, with 1 and 16 codegen
units, software-only dispatch, opt-level `s`, and fixed CPU targets
(`x86-64-v3` and `x86-64-v4` on x86-64, `neoverse-v2` on AArch64), each with
overflow checks off and on. Counters over public lengths are
bounded ranges (`(0..len).zip(..)`, `0..=u32::MAX`) rather than `enumerate` or
open ranges, whose increments keep an overflow check the optimiser can't remove.
A probe with a deliberate panic must fail to link.

Every public function and trait-impl method (`Drop`, `TryFrom`, `Debug`, …) must
be called there. `tools/panic-coverage.py` takes the list from rustdoc's JSON
and matches it, by definition path and trait arguments, against the symbols of
panic-audit built at opt-level 0. Derived and blanket impls don't count.

Debug assertions are outside the proof: they add `core`'s checks of unsafe
preconditions, which panic only on undefined behaviour, and getrandom's own
assertions.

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
| S-boxes computed, not looked up | Camellia (inversion in GF(2^8) over GF(2^4)), Twofish (key-dependent S-boxes each round; `q0`, `q1` through masked selects) |
| Additions, rotations and xors only | Threefish, ChaCha20, MD5, RIPEMD-160 |
| Integer multiplication on masked operands; only 32×32→32 multiplies on 32-bit targets (some cores' 32×32→64 are variable time) | Software GHASH, POLYVAL, Argon2's `BlaMka` |
| Intel DOIT-listed instructions only | AES-NI, VAES, PCLMULQDQ, VPCLMULQDQ, SHA-NI, ANDN, AVX2 / AVX-512 integer ops in Keccak, NTRU Prime, BLAKE2, Argon2 and fused AES kernels |
| Arm DIT-listed instructions under `PSTATE.DIT` (A64 ISA, 2026-09) | AESE, AESD, AESMC, AESIMC, PMULL, SHA-1 / SHA-256 / SHA-512 instructions, EOR3, RAX1, XAR, BCAX |
| Vector arithmetic, never branches | Fused kernels' counters and tweaks |

The choice of implementation depends only on CPUID, never on data.

Every public operation on secrets sets `PSTATE.DIT` on AArch64. Asymmetric
primitives (scalar multiplication, signing, key generation, decapsulation, the
RSA private operation) take the DIT guard as a parameter, so a path that skips
it doesn't compile.

Verification is public. Ed25519, Ed448, ECDSA and RSA verification may be
variable time, because every input (key, message, signature) is public.

Two algorithms break the rule by design, and say so in their docs. Argon2d,
and Argon2id after the first half of its first pass, pick the block they read
from the password (RFC 9106 §3.4.1.1), so a spy sharing the cache can test
guesses much faster; Argon2i reads only parameter-chosen blocks and is in
`scripts/ct.sh`'s matrix. `digest::Sha1CheckedContext`'s collision detection
branches on the message and is for public data, as in Git.

#### Elliptic curves

Rejection sampling reveals one bit per rejected candidate, as FIPS 186-5 §A.2.2
and §A.3.2 allow: EC key generation and RFC 6979's nonce loop branch on whether
a candidate is in `[1, n - 1]` (rejection probability below `2^-32`). Everything
else on a secret scalar is branch-free, and `Field::from_be_ct` validates
without branching.

#### RSA

Signing and decryption share one constant-time core, blinded as in BoringSSL and
AWS-LC: it computes on `x · r^e` for a fresh random `r`, then multiplies by
`r^-1` (constant-time binary extended GCD).

The core is Montgomery multiplication with a masked final subtraction, a fixed
4-bit window read by scanning the whole table, and Garner's CRT recombination,
all on masks. Results are fixed-length big-endian and never trimmed.

Key validation reveals only its verdicts, the bit lengths of `p` and `q` (fixed
by `n`), and the low bits of `d`, `dP`, `dQ` (1 in every valid key), as in
`ring`. The public self-check `y^e = x` is constant time in `y`.

OAEP and PKCS#1 v1.5 padding scan the whole block on masks and fold every
failure into one verdict, so there's no Manger or Marvin timing oracle. PKCS#1
v1.5 returns no verdict at all ([implicit rejection](#rsa-1)). The message
reaches the output by a shift of the whole block on masks, as in OpenSSL, so
the time doesn't show its length either: copying just the message would tell
a valid one of a known length (TLS's 48 bytes) from implicit rejection's
pseudo-random one.

Key generation reveals only why discarded candidates were rejected (below the
`√2` bound, too close to `p`, a small factor, `e | w - 1`, a Miller-Rabin
witness), and each is drawn independently. Miller-Rabin, GCD, LCM, division and
`e^-1` on kept values are constant time.

#### DSA and ElGamal

Both run on `bignum`'s constant-time Montgomery arithmetic, as RSA does.
DSA signing reveals only whether `x`, a nonce or `(r, s)` was out of range
and redrawn, as ECDSA's does. ElGamal decryption computes `c1^(p - 1 - x)`
in constant time and rejects bad PKCS#1 v1.5 padding implicitly, keyed by
`HMAC-SHA256(SHA256(x), c1 || c2)`, so it reveals only the length of the
message it returns. Both are in `scripts/ct.sh`'s matrix (`op_ffc`), as are
Camellia, Twofish, Threefish, MD5, RIPEMD-160 and the Brainpool curves.

#### Authentication verdicts

AEAD tags, PKCS#7 padding, KW and KWP integrity checks, GMAC, KMAC, BLAKE2,
HMAC and CMAC tags, and PBKDF2 and Argon2 hashes stay `Choice`s until the final `Ok` or `Err`. On failure the output is
zeroed with a mask rather than a branch, and the expected tag is wiped. AEAD
usage counters are charged from public lengths only, and a failed open is
charged once its `Err` is returned.

#### Post-quantum

ML-KEM, NTRU Prime, ML-DSA and SLH-DSA are in `scripts/ct.sh`'s matrix.

Arithmetic is Barrett (ML-KEM) or Montgomery (ML-DSA) reduction by
multiplication, or NTRU Prime's division by a reciprocal (its AVX2 kernels add
Barrett and Montgomery), never division, which rules out KyberSlash. ML-KEM and NTRU Prime decapsulation compare the
re-encrypted ciphertext and select the implicit-rejection secret on masks, and
message bits pass an optimiser barrier (Clangover). NTRU Prime's inversion is
Bernstein and Yang's constant-time division steps, and its short polynomials
come from a sorting network (Batcher's, or bitonic with AVX2). Every step
works on a coefficient count that depends on the step number alone.

Values the algorithm makes public mid-operation are declassified inside the
library with `platform::ct::declassify`, a Valgrind request in audit builds and
a no-op otherwise:

| Value | Why it's safe |
|---|---|
| `ρ`, the public key | Public by definition |
| SLH-DSA's `R` and each signature part (and thus tree indices and chain lengths) | Part of the signature |
| Number of rejected ML-DSA signing attempts (one verdict per attempt, not which bound failed) | Rejected challenges stay secret: `SampleInBall` is constant time in `c̃` |
| Which SHAKE256 nibbles ML-DSA's `RejBoundedPoly` discarded | Independent of the kept ones, as in the reference implementation |
| Which SHAKE256 bytes ML-DSA's `SampleInBall` rejected | Independent of the kept ones: an accepted `j` is uniform in `[0, i]` whatever came before it |
| Pass-or-fail verdicts: tags, MACs, padding, key wrap integrity, consistency of imported keys | The caller gets them anyway, as `Ok` or `Err` |
| Streaming CBC and ECB decryption's unpadded length, once the padding is valid | The caller gets it as the plaintext's length |
| Whether a random draw was discarded: ECDSA nonces, RSA primes and blinding, Streamlined NTRU Prime's non-invertible `g` | Independent of the draw that's kept |

Every call site is listed, per file, in `tools/declassify.allow`, and
`scripts/ct.sh` fails if the counts change.

#### Machine-code verification

`scripts/ct.sh` works on the machine code of `tools/ct-audit`, on x86-64 and
AArch64 alike, for eight configurations of opt-level, LTO, codegen units and
target CPU, plus one with detection compiled out, one with overflow checks on,
and a debug build (opt-level 0, overflow checks and debug assertions on). The
debug build gets Valgrind only: unoptimised `core` keeps a `div` by a public
constant and calls through vtables, which asm-audit rejects. Fixed CPU targets
add what `native` would on the machines glomar runs on: on x86-64, AVX2
(`x86-64-v2`, `x86-64-v3`) and AVX-512 (`x86-64-v4`, `sapphirerapids`,
`znver5`); on AArch64, SVE (`neoverse-v1`, `neoverse-v2`) and Apple's FP16
and SHA-3 (`apple-m4`). Valgrind can't run AVX-512, so those targets get
asm-audit only. A build beyond the baseline that stops Valgrind at an
instruction it can't decode (Valgrind 3.22 lacks SVE, SHA-512 and SHA-3) gets
asm-audit only too, and says so; on the baseline that fails the check.

`tools/asm-audit` requires every function reachable from a secret-handling
entry point to use only data-independent-timing instructions: Intel's DOIT
table on x86-64, Arm's `PSTATE.DIT` list (2026-09, SVE included) on AArch64.
Anything else must be a reviewed exception, which every run prints:

- x86-64: VEX forms of listed moves, `movbe`, `bzhi` for constant masks on
  BMI2; on AVX-512 targets, the byte permutes, dword compares, 16-bit moves
  and field extracts whose listed counterparts it names.
- AArch64: `MOVI`, `ADR` and other instructions with no data operand; `FMOV`
  between registers; reading and writing `PSTATE.DIT`; `MRS` and `MSR` of
  `NZCV`, LLVM's spill of the carry flag in fiat-crypto's carry chains;
  `FNEG` on 16-bit lanes, LLVM's XOR of each lane's top bit on FP16 targets;
  and on SVE, the vector length, loop predicates and the `UDIV` of a loop's
  length by the vector length, which the dataflow must prove is the divisor.
  `getauxval` is the one call out of the binary besides `memcpy`, `memmove`
  and `memset`; outlined atomics are callable only from the AEAD counters.

No x86 gathers, which aren't listed and leak through Gather Data Sampling.
Field, scalar, point and ladder kernels must be straight-line.

It follows every call and jump, conditional ones included. An indirect one must
resolve, by a dataflow over its function, to known functions or the function's
own jump tables (read from the binary), or the check fails. The audit build
aborts on panic, so it has no landing pads, and panic-audit rules out panic
paths.

Valgrind memcheck then runs every operation with tainted secrets. No branch or
address may depend on them. Each operation runs on several public lengths
around block boundaries (0, 1, 15, 16, 17 bytes and a long one), and every
AEAD also opens a forged tag.

Both tools must first catch planted leaks: a secret branch (both), a secret
`div` and an unresolvable indirect call (asm-audit).

For RSA and ECC, the operations covered are the secret cores:

| Family | Checked | Not checked (public) |
|---|---|---|
| RSA | CRT core, blinding's inversion, OAEP and PKCS#1 v1.5 decoders (with and without implicit rejection) | Key checks, public self-check, key generation's rejection loop |
| ECDSA, ECDH | Nonce derivation, `(r, s)`, `[d]Q` | Public success checks around them |

These checks have limits:

- They cover x86-64 and AArch64 Linux, with the toolchain they ran on, so
  rerun them after every toolchain upgrade.
- Valgrind runs only the implementations the host CPU has (and Valgrind
  supports). The others (VAES, VPCLMULQDQ, AVX-512 and SHA-NI on the current
  machine) are linked into the runtime-dispatch builds, so asm-audit checks
  their instructions, and `scripts/miri.sh` checks them for correctness and
  undefined behaviour. Valgrind never runs AVX-512 or SVE code.
- Intel's DOIT guarantees hold, on CPUs that enumerate DOITM
  (`IA32_ARCH_CAPABILITIES[12]`, Ice Lake and later), only while the OS sets
  `IA32_UARCH_MISC_CTL[DOITM]`. A library can't set it: Linux doesn't by
  default, and an EC2 `c7i` guest (Sapphire Rapids, which enumerates DOITM)
  can't even read it. On those CPUs, DOIT-listed means listed, not
  guaranteed.

### Functional correctness

#### Proven

Field and scalar arithmetic is fiat-crypto's output, machine-checked in Coq and
used within its stated preconditions (`Scalar` holds only reduced values, every
`Fe` is tight-bounded). This covers Curve25519, Curve448, P-256, P-384, P-521
and secp256k1. The Weierstrass curves and Curve448 use fiat's Montgomery code
(and, for P-521 and P-448, its unsaturated code).

fiat-crypto publishes no Rust for the P-521 and edwards448 scalars.
`tools/vendor.sh` generates them with fiat's generator, built by the CI run that
checked fiat's proofs at the pinned commit, after requiring that binary to
reproduce every published file it vendors byte for byte.

`tools/fiat-wrap.py` then turns each `+`, `-` and `*` of fiat's output into
`wrapping_add`, `wrapping_sub` and `wrapping_mul`. fiat proves that none
overflows, so the two agree on every input, and at opt-level 3 the machine code
is byte-identical. It fails on any expression not in fiat's fully
parenthesized form, and `clippy::arithmetic_side_effects` keeps raw
arithmetic out of the vendored files.

#### Tested

Everything hand-written on top of the proven arithmetic:

- **Edwards and Weierstrass points:** group laws on random inputs.
- **X25519, X448, Ed25519, Ed448:** RFC 7748 and 8032, Wycheproof. Keys and
  deterministic signatures are byte-identical to `ring` and ed25519-dalek, and
  both verify hedged signatures.
- **ECDSA, ECDH:** RFC 6979, Wycheproof, NIST ACVP. Keys, PKCS#8 documents and
  signatures are checked against `ring` in both directions. Brainpool:
  Wycheproof's ECDH and ECDSA sets.
- **DSA, ElGamal:** RFC 6979 §A.2 and Wycheproof for DSA; an ElGamal
  ciphertext built outside glomar.
- **RSA:** ACVP PKCS#1 v1.5 SigVer and SigGen, RSASP1, and RSADP on CRT keys.
  Wycheproof signature, OAEP and PKCS#1 v1.5 sets. Key acceptance matches
  `ring`'s, apart from keys only the trial private operation rejects. PKCS#1
  v1.5 signatures match `ring`'s, PSS is verified both ways, and `ring` accepts
  generated keys. Montgomery and key-generation arithmetic are checked against
  long division.
- **SHA-1, SHA-2, Keccak:** FIPS 180-4 vectors and ACVP. Every SHA-2
  implementation runs against RustCrypto and every Keccak tier against the
  portable code.
- **HMAC, HKDF:** every hash against RustCrypto.
- **BLAKE2:** RFC 7693's examples and the BLAKE2 team's keyed and unkeyed
  known answers for every message length to 255 bytes; RustCrypto, keyed and
  not, at lengths from 1 to 64 bytes.
- **Argon2:** RFC 9106 §5 for all three variants, with secret key and
  associated data; RustCrypto on random parameters, inputs and tag lengths.
- **SHA-1 collision detection:** both halves of `SHAttered` are caught (as
  was `SHA-mbles`, checked once by hand: its vectors aren't licensed for
  redistribution); random messages hash as `ring`'s SHA-1 and aren't. The
  detector is generated from sha1collisiondetection's C by
  `tools/sha1dc-gen.py`, one Rust line per C statement, and refuses any
  construct outside the grammar it translates.
- **AES and its modes:** RFC 7253 and 8452, ACVP, Wycheproof (EAX's included). Every AES, GHASH
  and POLYVAL implementation runs against RustCrypto, and every fused CTR, XEX
  and GCM kernel against the portable code.
- **KWP, GMAC:** ACVP and Wycheproof, and RustCrypto for KWP.
- **Legacy hashes and ciphers:** RFC 1321 (MD5), the RIPEMD-160 authors'
  vectors, RFC 2202 and 2286 (their HMACs), RFC 3713, NTT's known answers and
  Wycheproof (Camellia), the Twofish team's known answers, and the Skein
  team's traced Threefish encryptions.
- **KMAC, cSHAKE:** SP 800-185 samples, Wycheproof, ACVP byte-aligned cases.
- **AArch64 tiers:** `scripts/check.sh` on AWS `c8g.large` hardware (the tiers its CPU
  has; software only), and Miri, via line-by-line transcriptions of Arm's
  pseudocode for instructions Miri lacks.

Differential fuzzing runs against independent implementations for X25519,
Ed25519, every hash, the AES modes, RSA (parsing, signing and verification vs
`ring`), ML-KEM and ML-DSA (vs `aws-lc-rs`, including implicit rejection and
key checks), and the legacy algorithms (MD5, RIPEMD-160, Camellia, Twofish,
DSA, brainpoolP256r1 and P384r1 vs RustCrypto). ElGamal and brainpoolP512r1
have no audited independent implementation and are fuzzed for consistency. SLH-DSA has no audited independent implementation, so it's fuzzed
by its algebra.

### Misuse resistance

At least as strong as `ring`.

#### Key agreement and signatures

X25519 and X448 ephemeral keys are consumed by agreement and wiped. Low-order
peer keys, which give an all-zero shared secret, are rejected.

ECDH peer keys are fully validated (SP 800-56A §5.6.2.3.3): uncompressed SEC 1
only, coordinates below `p`, on the curve. Every curve has cofactor 1, which
excludes small-subgroup and invalid-curve attacks.

ECDSA nonces are RFC 6979's, hedged with fresh randomness
(draft-irtf-cfrg-det-sigs-with-noise-05 §4). ASN.1 signatures must be strict
DER, with `r` and `s` in `[1, n - 1]`. EC PKCS#8 accepts `ring`'s structure only
(v1, named curve, public key present, parameters absent or matching) and checks
the public key against the private key.

Ed25519 and Ed448 hedge their nonces with 32 fresh random bytes (§3), so a fault
can't yield two signatures sharing `r`. If the RNG fails they fall back to
RFC 8032's deterministic nonce. ML-DSA and SLH-DSA likewise fall back to their
deterministic variants (FIPS 204 §3.4, FIPS 205 §9.2). Those signatures are
still secure, but without the hedge's protection against faults.

Their verification is the cofactorless check, plus canonical public keys
(RFC 8032 §5.1.3) and no `A` or `R` of small order, as in ed25519-dalek's
`verify_strict`. `ring` accepts both. It takes `p + 1` for the identity, under
which any `([S]B, S)` verifies, and small-order keys, under which one signature
verifies for every message.

EdDSA PKCS#8 matches `ring`'s two byte layouts exactly. `from_pkcs8` requires v2
and checks the public key against the seed.

#### RSA

Private key import runs `ring`'s checks: two primes of a multiple of 512 bits,
`p · q = n`, `qInv · q = 1 mod p`, ranges of `d`, `dP`, `dQ`, and `e >= 65537`.
On top of them, one trial private operation rejects `dP` and `dQ` inconsistent
with `e`. Primality is not tested.

Every private-key result is checked against `e` before use, so a fault in one
CRT half can't reveal a prime (Bellcore).

Signature verification re-encodes the expected PKCS#1 v1.5 block and compares it
whole, with no lax `DigestInfo` parsing (Bleichenbacher `e = 3`, BERserk).
Signatures must be exactly modulus length and in `[1, n - 1]`.

Decryption rejects ciphertexts outside `1 < c < n - 1` (SP 800-56B rev. 2
§7.1.2.1). OAEP failures are one undifferentiated error.

PKCS#1 v1.5 decryption uses implicit rejection, as OpenSSL ≥ 3.2 does by default
(draft-irtf-cfrg-rsa-guidance-08 §7.2, checked against its Appendix B). Invalid
padding yields a synthetic message of synthetic length, `IRPRF` output under
`KDK = HMAC-SHA256(SHA256(d), C)`. Validity is never returned, which closes
Bleichenbacher's 1998 oracle. `d` is used as stored, as the draft asks.

Key generation follows FIPS 186-5 §A.1.3: primes above `√2 · 2^(bits - 1)`,
`|p - q| >= 2^(bits - 99)`, trial division by 1024 primes, AWS-LC's Miller-Rabin
round counts, `d > 2^(nlen / 2)`, and a pairwise signature test before return.

#### Symmetric

AEADs enforce each standard's plaintext and associated-data limits. OCB's
offsets, for example, are defined below `2^32` blocks.

Each AEAD key also counts sealed data and rejected forgeries, by length, and
fails closed once an attacker's advantage could pass `2^-57`. The bounds come
from draft-irtf-cfrg-aead-limits-13 (GCM, ChaCha20-Poly1305, CCM), RFC 8452 §9
(GCM-SIV), the OCB3 and SIV birthday bounds, and EAX's (Bellare, Rogaway and
Wagner, Corollary 6, counting each message's nonce). A 4-byte CCM tag can't meet
that bound and gets `2^-20`, or 2048 failed opens. Seals are counted against
the confidentiality bound alone. CCM, OCB, EAX, GCM-SIV and SIV's integrity bounds
also count failed opens' data, against a separate counter, so failed opens can
only ever stop opens, and a key can still seal a rekey or a close. Counters
live in the key, so a second key from the same bytes starts afresh.

Those open limits can be used for denial of service: anyone who can inject
messages can spend them, at 64 failed opens for 8-byte tags and 2048 for 4-byte
ones, or about 128 GiB of forgeries for OCB and EAX (256 GiB for CCM, 512 GiB for
GCM-SIV and SIV). Protocols that drop bad messages and keep the key must rekey
before then.
TLS over TCP closes on the first. `CCM_8` isn't in `glomar-rustls`'s default
suites and is never offered for QUIC.

`RandomizedNonceKey` allows `2^32` nonces per key below 128 bits (SP 800-38D
§8.3). Unauthenticated plaintext is never released.

A repeated nonce reveals only message equality under GCM-SIV and SIV. For GCM,
CCM, OCB and EAX it's catastrophic. Short tags (CCM's 4 and 8 bytes) weaken forgery
resistance, as their standards say.

KMAC refuses tags under 32 bits (SP 800-185 §8.4.2). GMAC takes 96-bit nonces
only. XTS rejects keys with equal halves (FIPS 140-3 IG C.I).

The `cipher` modes have no integrity. CBC-PKCS#7 checks padding in constant time
and zeroes the buffer on failure, but still returns whether it failed, so
authenticate first or risk a padding oracle. ECB reveals equal blocks.

#### Randomness

Every `Drbg`, and so `SystemRandom`, is a leaf of a DRBG tree after SP 800-90C
§7, at a 256-bit security strength, and trusts neither the OS nor the CPU
alone:

- **Root** (`src/rand/root.rs`): an RBG2(NP) construction (§5), SP 800-90A
  `HMAC_DRBG` with SHA-512, instantiated once per process (with `std`) from 512
  bits of the OS CSPRNG concatenated with 512 full-entropy bits of the jitter
  source (§2.3, Method 2), a 256-bit OS nonce, and the cycle counter, ASLR
  addresses and x86 CPUID identity as the personalization string. Each source
  alone exceeds the 384 bits instantiation needs (3s/2, §5.2.1), so the root
  stays secure while either does. Each request reseeds it from the OS first.
- **Leaves** (`src/rand/drbg.rs`): AES-256 `CTR_DRBG` without a derivation
  function, instantiated from 384 bits of root output (the caller's
  personalization is that request's additional input), and reseeded with 384
  OS bits before every request (prediction resistance), so a copied state
  (`fork`) doesn't repeat output.
- **Self-tests**: known-answer tests of both mechanisms through instantiate,
  reseed and generate run before the root's first instantiation; both are also
  checked against every NIST ACVP `hmacDRBG` and AES-256 `ctrDRBG` (no df)
  vector, with and without prediction resistance.

The **jitter source** (`src/rand/jitter.rs`) times a random walk of 16384
updates over 64 KiB with the cycle counter (x86 `RDTSC`, `AArch64`
`CNTVCT_EL0`). Every raw sample passes SP 800-90B §4.4's repetition count
(cutoff 121) and adaptive proportion (window 512, cutoff 477) tests at
α = 2^-30, computed without branching on the samples. Each output restarts
the tests and releases nothing until all its samples pass, so its first 1024
are the start-up test and every output is an on-demand test (§4.3). SHA-512, a
vetted conditioning function, compresses 2304 samples credited 1/4 bit each,
576 bits, into 512 full-entropy bits (90C §2.6, item 11). A failure fails the
call and the next call starts over; a counter that barely varies fails every
time, and then the default source returns errors (`--cfg glomar_rng="os"`
opts out). Targets without a counter seed the root from the OS alone.

`scripts/jitter.sh` measures the source: 1 000 000 samples for `ea_non_iid`,
1000 restarts of 1000 samples for `ea_restart` at H_I = min(estimate, 1/4)
(§3.1.3), and 1000 whole outputs, which must all pass. On one EC2 instance
of each type, November 2026, min-entropy per 8-bit sample against the walk
length (production: 16384):

| Instance | CPU | 4096 | 8192 | 16384 | Restart test | Output, median | Health failures |
|---|---|---|---|---|---|---|---|
| `c8a.large` | EPYC 9R45 | 0.28 | 0.40 | 0.76 | pass | 38 ms¹ | 0 / 1000 |
| `c7a.large` | EPYC 9R14 | 0.76 | 1.12 | 1.57 | pass | 48 ms¹ | 0 / 1000 |
| `c8i.large` | Xeon 6975P-C | 3.09 | 3.71 | 4.51 | pass | 62 ms | 0 / 1000 |
| `c7i.large` | Xeon 8488C | 3.26 | 3.34 | 4.33 | pass | 75 ms | 0 / 1000 |
| `c8g.large` | Neoverse-V2 | 3.08 | 2.60 | 3.18 | pass | 43 ms | 0 / 1000 |

¹ Measured at the earlier 1/3-bit credit (1728 samples); 2304 take a third
longer.

AMD is the hard case: EPYC 9R45's TSC moves in steps of 26, and shorter walks
fall below the credit. Its restart rows also vary: in the worst of 1000
process starts the most common symbol took 66% of samples (about 0.6 bits),
which failed `ea_restart`'s sanity check at the estimator's 0.76 and is why
the credit is 1/4, not 1/3. These figures describe those setups only, and a
hypervisor controls the counter, so the OS source is kept alongside.

### Supply chain

The only runtime dependency is `getrandom`, plus its wasm-bindgen backend under
the opt-in `wasm-js` feature on `wasm32-unknown-unknown`.

fiat-crypto is vendored from a pinned commit, hash-checked by `scripts/check.sh`
and reproducible with `tools/vendor.sh --check`. It's transformed twice:
reason-less attribute lines are deleted, and its arithmetic is made wrapping
(see [Proven](#proven)). sha1collisiondetection's disturbance vectors and
unavoidable-condition check are generated into Rust from its pinned
`lib/ubc_check.c` the same way.

Oracle crates are dev- and fuzz-only and never ship.

## Requirements on your build

**Give the post-quantum algorithms enough stack.** Keys, matrices and signatures
live on the stack, with no allocator, and each call wipes a fixed depth below
itself (see [Zeroization](#zeroization)). The stack a call needs, which covers
its peak on x86-64 and AArch64:

| Operation | Stack |
|---|---|
| `with_scrubbed_stack` | 384 KiB |
| ML-DSA signing | 320 KiB |
| ML-DSA and SLH-DSA key generation and loading | 256 KiB |
| KEM key generation and loading | 240 KiB |
| RSA key generation and loading | 128 KiB |
| KEM encapsulation and decapsulation, HPKE setup, SLH-DSA signing | 56 KiB |
| RSA private-key operations | 52 KiB |

Rust's spawned threads get 2 MiB by default. Size embedded and green-thread
stacks accordingly.

## Best effort

### Zeroization

Keys, shared secrets, hash and sponge states (keyed once HMAC and KDFs use
them), unexposed `rand::Random` values, and the expanded-key copies AES kernels
load into vector registers and spill to named locals are wiped on drop. Byte buffers get
`memset` followed by an empty `asm!` that may read them, so they aren't dead
stores. Fixed-size values get one volatile store.

A Rust move is a `memcpy`, and nothing wipes the place moved from. Kernels
also spill round keys and states to their frames, where no source-level wipe
reaches, and leave them in registers, which a signal frame, a context switch or
a later function's callee-saved spill can write to memory. So each public call
that handles a secret wipes the stack it used before it returns, whatever the
compiler did with its frames, then zeroes the vector and mask registers
(`XMM`/`YMM`/`ZMM` and `K0`-`K7` on x86, `V0`-`V31` on AArch64) and the
caller-saved general-purpose ones; the callee-saved ones hold the caller's
values again. That covers key loading, generation, export and derivation,
private-key operations, and every symmetric operation: seal, open, encrypt,
decrypt, MAC, KDF output and random bytes.

On x86-64 and AArch64 the wipe is inline assembly that zeroes a fixed depth
below the calling frame, stepping the stack pointer down a page at a time as a
stack probe does. Each depth covers its calls' peak with a quarter and 1 KiB to
spare, the peak being the highest of four builds: fat LTO, no LTO with 16
codegen units (Cargo's default release profile, so most dependents' build),
opt-level `s`, and the portable tier, on x86-64 with every hardware tier,
AVX-512 included. The test in `src/platform/stack/tests.rs`
fails if any call site goes without a case, if a call reaches deeper than its
wipe allows with that margin, whatever its bytes hold, or if a known secret
(key, round keys, GCM's `H` and `E(J0)`, HMAC's padded-key states, plaintext)
is left anywhere in the stack under the caller or in the vector registers.

| Operations | Wipe |
|---|---|
| A context's key setup and update, Poly1305, SipHash, Threefish blocks, key wrapping, QUIC header protection | 4 KiB |
| Random bytes from a DRBG already instantiated | 6 KiB |
| AES-GCM, CCM, OCB, SIV and EAX, `cipher` but XTS, CMAC, GMAC | 7 KiB |
| HMAC, KMAC, BLAKE2, ChaCha20, XTS, Elligator 2 | 8 KiB |
| ChaCha20-Poly1305, AES-GCM-SIV, HKDF output | 9 KiB |
| Key setup, loading, export and derivation (Argon2 too, whose memory is wiped as well), DRBG instantiation | 24 KiB |
| Classical private-key operations | 32 KiB |

A short message pays most for this, as a wipe costs the same whatever the
length.

Elsewhere, and under Miri, the wipe is a zeroed local of the same size, which
starts below its own frame, and general-purpose registers are not wiped. These
wipes are sized for optimised builds, so debug builds can leave copies behind.

**The library can't wipe your frames.** A key returned by value lands in your
frame, and moving it there (`?`, `unwrap`, `Box::new`) leaves a copy that lasts
until something overwrites it. So does a key passed by value, as to
`key_wrap`'s `wrap` and `BoundKey::new`, and the inlined `Ed25519KeyPair::seed`.
For a long-lived key, build and store it inside
`glomar::with_scrubbed_stack`:

```rust
let key = glomar::with_scrubbed_stack(|| {
    DecapsulationKey::new(&ML_KEM_768, &bytes).map(Box::new)
})?;
```

### Hardware timing modes

Intel Ice Lake and newer guarantee data-independent timing only with DOITM
enabled by the kernel, which a user-space library can't do. On Apple M1 and M2,
`PSTATE.DIT` doesn't disable the data memory-dependent prefetcher (GoFetch). On
M3 and later it does.

Intel's DOIT list (2026-02-23) doesn't include `VSHA512RNDS2`, `VSHA512MSG1` or
`VSHA512MSG2`. Nothing is known to leak, but Intel makes no promise either.

Arm's DIT list (2026-09) doesn't include `MRS` and `MSR` of `NZCV`, `FMOV`
between registers, `FNEG`, or SVE's `LASTB`, `LASTA` and `SPLICE`, all of
which LLVM emits on secrets (flag spills in carry chains; 16-bit sign flips
on FP16 targets; vectorised loops on SVE targets). They move or select bits
and are fixed latency in Arm's Neoverse V1 and V2 Software Optimization
Guides, but Arm makes no promise either.

### AArch64

It uses the same constant-time constructions, and `scripts/ct.sh` checks its
machine code as on x86-64. Hardware tiers are tested by `scripts/check.sh`
and `scripts/ct.sh` on `c8g` hardware (Graviton4), and under Miri.
`PSTATE.DIT` is set for every operation on secrets where the CPU has `FEAT_DIT` (Linux and Android:
`HWCAP_DIT`; Apple: `hw.optional.arm.FEAT_DIT`, every Apple silicon Mac), and
the caller's value is restored. It's not set on Windows or the BSDs.

### Other targets

Other inline-asm targets run the portable code (32-bit x86 shares the SIMD
code). Constant time is checked only on x86-64 and AArch64.

Targets without stable inline asm (WebAssembly, PowerPC, MIPS, SPARC, …) fall
back to volatile accesses: a volatile read in place of the empty `asm!`, whose
value LLVM may not assume but whose machine code nothing checks, and a volatile
write per byte for wiping. Big-endian correctness is tested on s390x and PowerPC
under QEMU by `scripts/cross.sh`.

On WebAssembly the engine recompiles the module with its own optimiser, which no
Rust-side barrier reaches. **Treat constant time as absent there.**

## Out of scope

- Physical side channels (power, EM, acoustic)
- Fault injection, beyond the nonce hedging and RSA result checks above
- Speculative execution
- Frequency side channels (Hertzbleed)
- A compromised OS or kernel CSPRNG
