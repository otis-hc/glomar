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
  `scripts/ct.sh`, `scripts/panic.sh` and `scripts/fuzz.sh`. If no script checks
  it, it doesn't get this label.
- **Best effort** means it's built to hold, but no machine checks it.
- **Out of scope** means it isn't defended against.

## Guaranteed

### Memory safety and panics

For any public input the library has no undefined behaviour, never panics and
never reads out of bounds.

`unsafe` is denied crate-wide. It's allowed per item, with a reason, only in
`src/platform`, and `scripts/check.sh` fails unless each site is listed, by
the function or macro it's in, in `tools/allow/unsafe.allow` (`tools/gate
unsafe`; `global_asm!`, which needs no `unsafe`, counts as a site too):

| Use | Location | Checked by |
|---|---|---|
| One volatile store through `&mut T`, for wiping; `MaybeUninit` slices and a `None` viewed as bytes to zero | `src/platform/zeroize.rs` | `tests/zeroize.rs` |
| Inline `asm!`: optimiser barriers, register and stack wipes, `PSTATE.DIT`, cycle counters | `src/platform/asm/` | asm-audit, the residue test |
| Declaring libc's `getauxval`; calling `sysctlbyname` on Apple platforms | `src/platform/auxv.rs`, `src/platform/dit.rs` | Review |
| s2n-bignum's P-256, P-384, P-521, X25519 and Ed25519 scalar multiplications, as naked functions | `src/platform/asm/s2n.rs` | Its HOL Light proofs; `tools/s2n-asm.py`, asm-audit's byte and table check |

Dispatch, entry into `#[target_feature]` functions and the SIMD loads and
stores are [cpu-dispatch](https://crates.io/crates/cpu-dispatch)'s, which
glomar calls without `unsafe`. A tier token is its `Cpu` token for the tier's
features: one exists only once every feature is known present, enabled by the
target or reported at runtime (CPUID and XCR0 on x86 and x86-64, `AT_HWCAP`
on AArch64), each with every feature rustc enables alongside it. Each tier's
features are listed once (`src/platform/cpu.rs`) and `kernel!` enables
exactly those; a wider tier's token enters a narrower tier's kernel only if
its features cover it, checked at compile time. cpu-dispatch's own Kani
proofs cover its detection, for any CPUID, XCR0 or `AT_HWCAP` values, and its
moves. glomar pins it to the exact version its gates ran on (`=0.1.5`).

Not proven: the inline asm, the static path (a feature
the target enables is trusted, as rustc trusts it), and CPUs whose cores
differ in features. Rustc and LLVM are trusted too.

The only linked assembly is sixteen functions of
[s2n-bignum](https://github.com/awslabs/s2n-bignum): `p256_montjscalarmul`,
`p384_montjscalarmul`, `p521_jscalarmul`; the field inversions
`bignum_montinv_p256`, `bignum_montinv_p384` and `bignum_inv_p521`; the
point operations `p256_montjadd`, `p256_montjdouble`, `p384_montjadd` and
`p384_montjdouble` (their `_alt` forms on `AArch64`), and `p521_jadd` and
`p521_jdouble` (x86-64 only: `AArch64` has no proven P-521 addition);
X25519's ladder and base-point multiplication (`curve25519_x25519` and
`curve25519_x25519base` on x86-64, their `_byte` forms on `AArch64`); and
edwards25519's `edwards25519_scalarmulbase` and
`edwards25519_scalarmuldouble`. They run on
x86-64 with BMI2 and ADX and on little-endian `AArch64`, both on Unix other
than Apple's: the ELF targets, as Mach-O has no form of the relocations
below. Elsewhere these curves run on fiat-crypto as before. The code is the literal byte list in
each function's HOL Light proof, not a reassembly of upstream's `.S`.
`tools/s2n-asm.py` extracts it and refuses a proof file that has
`CHEAT_TAC`, `new_axiom` or `mk_thm`, or no `_SUBROUTINE_CORRECT` theorem,
or a `_SUBROUTINE_SAFE` theorem that isn't in the form below:

- The event trace, every instruction address and memory address, is a
  function of the arguments' and the stack's addresses alone, whatever memory
  holds.
- Every access lies within the arguments' bounds and a stated frame below the
  stack pointer, and only the output and that frame are written.
- Only the calling convention's caller-saved registers change.
- It assumes nothing beyond a plain System V or AAPCS64 call, non-overlapping
  arguments, and (on `AArch64`) a 16-byte aligned stack pointer.

The binding provides those assumptions:

- `extern "C"`, on the targets where that convention is the one proven.
- References to arrays whose sizes are checked at compile time against the
  proof's bounds.
- A fresh output local behind `&mut`.
- A tier token for the CPU features.

The three base-point functions read a constant table (48576 bytes, or 768
for `edwards25519_scalarmuldouble`), which their theorems take as one more
argument: its bytes are a fixed list, read-only, apart from everything else,
and within range of each instruction addressing it, `RIP`-relative on
x86-64 and `ADRP` plus `ADD` on `AArch64`. The proof lists those
instructions with the address left to the linker. `tools/s2n-asm.py` emits
them as `.reloc` directives against a private static, and takes the table
from upstream's `.S`, hash-pinned like the proof, refusing one whose length
isn't the theorem's. The linker places the static and refuses a distance out
of range; asm-audit checks the static holds the table and each relocated
field holds that distance.

Before each call to a function whose proven frame is 2 KiB or more, the
stack is stepped down a page at a time to that frame plus a page, so a frame
wider than a guard page can't step over it. A smaller frame, with the
caller's own small one, which the caller has written, lies within a page of
mapped stack, so it reaches a guard page rather than passing it, as Rust's
unprobed frames do.
asm-audit requires each linked function to be exactly the vendored bytes.

The theorems are trusted as proven: HOL Light's kernel and s2n-bignum's ISA
models are in the trusted base, as upstream's
[SOUNDNESS.md](https://github.com/awslabs/s2n-bignum/blob/main/SOUNDNESS.md)
says. The memory-safety proofs don't forbid accesses below the code's own
stack pointer, which a signal handler on the same stack could overwrite.
That changes a result, not what is accessed. Upstream checks this with
Valgrind, which flags any such access (see
[Machine-code verification](#machine-code-verification)).

Lints deny panicking constructs, indexing, unchecked arithmetic, `as` casts and
integer division. Only the vendored fiat-crypto modules may use `as`.

`tools/panic-audit` links the whole public API only if no panic path survives
optimisation (`scripts/panic.sh`, part of `scripts/check.sh`). It runs natively
on x86-64 and AArch64, with 1 and 16 codegen units, software-only dispatch,
opt-level `s`, and fixed CPU targets (`x86-64-v3` and `x86-64-v4` on x86-64,
`neoverse-v2` on AArch64), each with overflow checks off and on. Counters over
public lengths are bounded ranges (`(0..len).zip(..)`, `0..=u32::MAX`) rather
than `enumerate` or open ranges, whose increments keep an overflow check the
optimiser can't remove. A probe with a deliberate panic must fail to link.

The link proves only what panic-audit calls, with no `std`. `tools/gate
panic-scan` also follows the relocations of each config's whole glomar rlib, of
a `std` build, and of the ELF cross targets' builds, and fails if any function
another crate can call reaches a panic. It can't see generic functions, which
their callers instantiate; those are panic-audit's.

Every public function and trait-impl method (`Drop`, `TryFrom`, `Debug`, …) must
be called there. `tools/gate panic-coverage` takes the list from rustdoc's JSON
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
| S-boxes computed, not looked up | Camellia (inversion in GF(2^8) over GF(2^4)), Twofish (key-dependent S-boxes each round; `q0`, `q1` through masked selects, or byte shuffles: PSHUFB, TBL) |
| S-boxes read by a tree of masked selects over every entry | CAST5 and Blowfish (four 8-to-32-bit boxes per select; Blowfish's key-dependent, in its key schedule too) |
| Truth tables as immediates, each output bit read by a rotation by the S-box input (`ROR` by a register); on 32-bit targets, whose `u64` rotations branch on the amount, a masked select of `u32` halves first | DES and Triple DES |
| No tables; branch-free multiplication mod `2^16 + 1` | IDEA |
| Additions, rotations and xors only | Threefish, ChaCha20, Salsa20, MD5, RIPEMD-160; CAST5's rotations by key bits are `ROL` by a register |
| Integer multiplication on masked operands; only 32×32→32 multiplies on 32-bit targets other than WebAssembly (some cores' 32×32→64 are variable time) | Software GHASH, POLYVAL, Argon2's `BlaMka` |
| `AESRound` on AES instructions or bitsliced | AEGIS-128L, AEGIS-256 and their X2 and X4 forms |
| 64-bit xor, and, not and rotations only (bitsliced S-box) | Ascon-AEAD128, Ascon-Hash256 |
| AES's field inversion through an isomorphism (GFNI, AES-NI, Arm SM4, or the bitsliced AES circuit) | SM4 |
| AES's S-box and its inverse between affine maps (GF2P8AFFINEQB and GF2P8AFFINEINVQB, AESENCLAST and AESDECLAST or AESE and AESD between PSHUFB or TBL nibble lookups, or the bitsliced AES circuit) | ARIA, SEED |
| Additions, rotations and logic only | SM3 |
| The S-box's decomposition over GF(2^4), on bit planes or through PSHUFB or TBL nibble lookups; VPERMI2B with GFNI and AVX-512 VBMI | Kuznyechik, Streebog |
| PSHUFB or TBL nibble lookups; VPERMB with AVX-512 VBMI; the S-boxes' algebraic normal forms on bit planes in software | Magma |
| Intel DOIT-listed instructions only | AES-NI, VAES, PCLMULQDQ, VPCLMULQDQ, SHA-NI, GFNI (SM4, ARIA, SEED, Kuznyechik, Streebog), ANDN, RORX, AVX2 / AVX-512 integer ops in Keccak, NTRU Prime, BLAKE2, Argon2, SHA-1, SHA-2, ARIA, SEED, GOST and fused AES kernels |
| Arm DIT-listed instructions under `PSTATE.DIT` (A64 ISA, 2026-09) | AESE, AESD, AESMC, AESIMC, PMULL, SHA-1 / SHA-256 / SHA-512 instructions, SM3 / SM4 instructions, EOR3, RAX1, XAR, BCAX |
| Vector arithmetic, never branches | Fused kernels' counters and tweaks |

The choice of implementation depends only on CPUID, never on data.

Every public operation on secrets sets `PSTATE.DIT` on AArch64: the stack
scrub every one runs in sets it too, so an operation can't miss it without
also missing the scrub, which the residue test would catch. Asymmetric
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

P-256, P-384, P-521, X25519 and Ed25519 multiply by a secret scalar with
s2n-bignum where `cpu::curves` reports it. Its constant time is a theorem (see
[Memory safety and panics](#memory-safety-and-panics)). On the NIST curves
the point still goes in blinded, as `(λ²x : λ³y : λ)`, with the scalar as
`λ`: the bytes differ between scalars, and a repeated scalar repeats them.
`[k]G` (key generation, signing) takes the blinded comb instead, which is
faster, on s2n-bignum's point addition and doubling where linked. ECDSA
verification runs `[u1]G + [u2]Q` as one variable-time loop on the same
addition and doubling, on public inputs. X25519 takes only the scalar and `u`,
so its ladder has no blind; fiat's ladder scales by the clamped scalar,
which is deterministic anyway. X25519 with the base point and Ed25519's
`[s]B` (signing, key generation) take only the scalar too, as
fiat's comb does. Ed25519 verification uses `edwards25519_scalarmuldouble`,
constant time on public inputs.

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

#### DSA, ElGamal and DHE

All three run on `bignum`'s constant-time Montgomery arithmetic, as RSA does.
DSA signing reveals only whether `x`, a nonce or `(r, s)` was out of range
and redrawn, as ECDSA's does. ElGamal decryption computes `c1^(p - 1 - x)`
in constant time and rejects bad PKCS#1 v1.5 padding implicitly, keyed by
`HMAC-SHA256(SHA256(x), c1 || c2)`, so it reveals only the length of the
message it returns. DHE computes `g^x` and `y^x` with a secret exponent of
public length, and reveals only whether an imported `x` is in range and
whether a random one is zero (redrawn). They are in `scripts/ct.sh`'s matrix
(`op_ffc`, `op_dhe`), as are Camellia, Twofish, Threefish, 3DES, CAST5,
IDEA, Blowfish, AEGIS, Ascon, MD5, RIPEMD-160, the Brainpool curves, and
SM2 (`op_sm2`: signing, encryption under a secret `k`, decryption), SM3,
SM4, ARIA, SEED and GOST (`op_gost_sign`; `op_gost_keg`: VKO, KEG and
`KExp15`; `op_gost_rekeying`: the KDF trees and CTR-ACPKM).

#### Authentication verdicts

AEAD tags, PKCS#7 padding, KW and KWP integrity checks, GMAC, KMAC, UMAC,
BLAKE2, HMAC and CMAC tags, and PBKDF2 and Argon2 hashes stay `Choice`s until
the final `Ok` or `Err`. On failure the output is
zeroed with a mask rather than a branch, and the expected tag is wiped.
AES-GCM is the exception: its verdict is made public as soon as the tag is
compared, and a failure's output is zeroed by a branch. The `Err` reveals
the verdict anyway, and masking every byte cost 6% of a 64 KiB open. AEAD
usage counters are charged from public lengths only, and a failed open is
charged once its `Err` is returned.

#### TLS 1.2 CBC records

`tls_cbc`'s opener takes the same time for every record of a given length, so
it is no padding or MAC oracle (Lucky Thirteen). It checks the last 256 bytes'
padding under masks, treats a bad padding as none, and computes the HMAC with
the raw SHA-1, SHA-256 or SHA-512 compression function (for HMAC-SHA-384,
over 128-byte blocks and 64-bit words) over every block the longest
possible fragment could need, building the end marker and length under masks
and keeping the state after the real last block (as BoringSSL's
`EVP_tls_cbc_digest_record`). It reads the received MAC by a masked pass over
each of its at most 257 possible offsets, and returns one `Err` for every
failure; the fragment length becomes public only on success. It is in
`scripts/ct.sh`'s matrix (`op_tls_cbc`: AES with each MAC, and Triple DES,
at body lengths that put the real end in different blocks). A dudect-style Welch's t-test on same-length records
with padding lengths 0 and 255 and a bad padding gave |t| < 3 over 10^6
samples per pair, for each MAC (|t| ≤ 1.2 for SHA-384, measured 2026-11-13
on an i7-8750H); the same harness flags an injected Lucky Thirteen leak at
|t| > 100, and a plain HMAC over the real fragment length at |t| ≈ 130.

#### Post-quantum

ML-KEM, NTRU Prime, HQC, FrodoKEM, ML-DSA, SLH-DSA and UOV are in
`scripts/ct.sh`'s matrix.

Arithmetic is Barrett (ML-KEM) or Montgomery (ML-DSA) reduction by
multiplication, or NTRU Prime's division by a reciprocal (its AVX2 kernels add
Barrett and Montgomery), never division, which rules out KyberSlash. ML-KEM and NTRU Prime decapsulation compare the
re-encrypted ciphertext and select the implicit-rejection secret on masks, and
message bits pass an optimiser barrier (Clangover). NTRU Prime's inversion is
Bernstein and Yang's constant-time division steps, and its short polynomials
come from a sorting network (Batcher's, or bitonic with AVX2). Every step
works on a coefficient count that depends on the step number alone.

HQC follows its reference's constant-time design (v5.1.0): fixed-weight vectors
are added to dense ones by masks over every word, the Reed-Muller decoder is a
fast Hadamard transform with a masked peak search, and the Reed-Solomon decoder
runs Berlekamp's algorithm and Forney's formula over every position, with field
products by shifts and masks; its one table, `alpha`'s powers, is read at
public exponents. Products in `GF(2)[X]/(X^n - 1)` are Karatsuba down to
carry-less multiplies (PCLMULQDQ, PMULL or integer). Where the reference
rejection-samples key generation's fixed-weight vectors one branch per
candidate, glomar runs a fixed batch of candidates through masks and makes
public only whether the batch fell short (below `2^-200`), which draws another.
Decapsulation compares the re-encrypted ciphertext on masks.

FrodoKEM's arithmetic is modulo a power of two, wrapping 16-bit words, with no
reduction at all. Its error sampler inverts the CDF by comparing every sample
against every table entry, on subtractions' sign bits. Decapsulation folds the
re-encrypted ciphertext's difference into one word, selects the
implicit-rejection secret on a mask from it, and rounds with shifts. `A` is
public; its rows come from AES (AES-NI or the bitsliced fallback) or SHAKE128.

UOV's secrets are the oil space `O` and, while signing, the vinegar values and
the linear system they give. Field products in GF(16) and GF(256) are shifts
and masks; the SSSE3, AVX2 and Advanced SIMD tiers multiply by 16-entry tables
of the coefficient's nibble products, looked up in registers (PSHUFB, TBL),
never in memory. Inverses are fixed exponentiations. The system is solved by
Gauss-Jordan elimination with no branch: each pivot is made nonzero by adding
every row below it under a mask, then scaled and cleared from all rows.
Whether the system was singular is made public, which draws the next vinegar
values, as in the specification; the discarded draw is in no signature. `P1`
and `P2` are public AES-128-CTR output.

Values the algorithm makes public mid-operation are declassified inside the
library with `platform::ct::declassify`: a compiler barrier in every build, so
LLVM can't turn the masks behind the value into a branch, and also a Valgrind
request in audit builds, so what ships is what the audit saw:

| Value | Why it's safe |
|---|---|
| `ρ`, the public key | Public by definition |
| SLH-DSA's `R` and each signature part (and thus tree indices and chain lengths) | Part of the signature |
| Number of rejected ML-DSA signing attempts (one verdict per attempt, not which bound failed) | Rejected challenges stay secret: `SampleInBall` is constant time in `c̃` |
| Which SHAKE256 nibbles ML-DSA's `RejBoundedPoly` discarded | Independent of the kept ones, as in the reference implementation |
| Which SHAKE256 bytes ML-DSA's `SampleInBall` rejected | Independent of the kept ones: an accepted `j` is uniform in `[0, i]` whatever came before it |
| Pass-or-fail verdicts: tags, MACs, padding, key wrap integrity, consistency of imported keys | The caller gets them anyway, as `Ok` or `Err` |
| Streaming CBC and ECB decryption's unpadded length, once the padding is valid | The caller gets it as the plaintext's length |
| Whether a random draw was discarded: ECDSA nonces, RSA primes and blinding, Streamlined NTRU Prime's non-invertible `g`, a batch of HQC key generation's fixed-weight candidates that fell short, a UOV vinegar draw that gave a singular system | Independent of the draw that's kept |

Every call site is listed, per function and by the expression it declassifies,
in `tools/allow/declassify.allow`, and `scripts/ct.sh` fails if they change. Those `tools/ct-audit` runs are marked:
its debug build records the sites it reaches, and that set must match.

#### Machine-code verification

`scripts/ct.sh` works on the machine code of `tools/ct-audit`, on x86-64 and
AArch64 alike: six combinations of opt-level, LTO, codegen units and target
CPU (`native` among them), one with detection compiled out, one with overflow
checks on, a debug build (opt-level 0, overflow checks and debug assertions
on), and fixed CPU targets, 14 builds on x86-64 and 12 on AArch64. The
debug build gets Valgrind only: unoptimised `core` keeps a `div` by a public
constant and calls through vtables, which asm-audit rejects. Fixed CPU targets
add what `native` would on the machines glomar runs on: on x86-64, AVX2
(`x86-64-v2`, `x86-64-v3`) and AVX-512 (`x86-64-v4`, `sapphirerapids`,
`znver5`); on AArch64, SVE (`neoverse-v1`, `neoverse-v2`) and Apple's FP16
and SHA-3 (`apple-m4`). Valgrind can't run AVX-512, so those targets get
asm-audit only. A build beyond the baseline that stops Valgrind at an
instruction it can't decode (Valgrind 3.22 lacks SVE, SHA-512 and SHA-3) gets
asm-audit only too. Each such skip is declared per target CPU in
`scripts/ct.sh`; any other fails, the baseline's included.

asm-audit doesn't check s2n-bignum's functions instruction by instruction,
since their theorems already cover that. It checks that each one in the
binary is byte for byte the code the proof is about, with its relocations
filled in for its own table, which must hold the vendored bytes. Valgrind's CPUID
hides ADX, so on x86-64 its runs with runtime detection take fiat's path.
A build that fixes the tier at compile time (`--cfg glomar_static_dispatch`
on an ADX target) does run s2n-bignum's code under Valgrind, but
`scripts/ct.sh` doesn't include such a build yet. The theorem makes the
address trace the same for every input, so a clean run would cover them all.

Functions `tools/ct-audit` never links are checked by neither tool. `tools/gate
ct-coverage` lists them by name, in the debug build of each architecture,
against `tools/allow/ct-coverage.allow`, under each file's tag: public
(public values only), glue (moves secrets in and out of audited kernels) or GAP
(computes on secrets outside the audit: key import and generation glue, some
KDFs, HPKE, and others listed there). A new function outside the audit fails
until it is reviewed there.

`tools/gate asm-audit` requires every function reachable from a secret-handling
entry point to use only data-independent-timing instructions: Intel's DOIT
table on x86-64, Arm's `PSTATE.DIT` list (2026-09, SVE included) on AArch64.
Anything else must be a reviewed exception, which every run prints:

- x86-64: VEX forms of listed moves, SSE2's scalar `movsd` (Table 1's MOVSD
  is the string move; VMOVSD is listed), `movbe`, `bzhi` for constant masks on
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

String instructions pass only at the widths Table 1 lists: `rep movs` and
`rep stos` of bytes, words and dwords, and `movs` alone, but not `rep stosq`
or `stos` alone. `rep movsq` is reviewed: the listed `rep movsd` by qwords,
whose latency, as for every listed `rep` form, varies with the count alone.
LLVM emits it at opt-level `s` to copy 65 to 128 aligned bytes. No x86 gathers, which aren't listed and leak
through Gather Data Sampling.
Field, scalar, point and ladder kernels must be straight-line.

It follows every call and jump, conditional ones included. An indirect one must
resolve, by a dataflow over its function, to known functions or the function's
own jump tables (read from the binary), or the check fails. The audit build
aborts on panic, so it has no landing pads, and panic-audit rules out panic
paths.

Valgrind memcheck then runs every operation with tainted secrets, once per
tier level: at level `n`, each family runs its `n`-th tier the CPU has, or the
portable code past its last, so every tier runs (the debug build runs the best
tiers only). No branch or address may depend on them. Each operation runs on several public lengths
around block boundaries (0, 1, 15, 16, 17 bytes and a long one), and every
AEAD also opens a forged tag.

Both tools must first catch planted leaks: a secret branch (both), a
secret-indexed load (Valgrind), a secret `div` and an unresolvable indirect
call (asm-audit). asm-audit's instruction lists must also give known verdicts
on variable- and constant-time instructions (`--self-test`).

For RSA and ECC, the operations covered are the secret cores:

| Family | Checked | Not checked (public) |
|---|---|---|
| RSA | CRT core, blinding's inversion, OAEP and PKCS#1 v1.5 decoders (with and without implicit rejection) | Key checks, public self-check, key generation's rejection loop |
| ECDSA, ECDH | Nonce derivation, `(r, s)`, `[d]Q` | Public success checks around them |

These checks have limits:

- They cover x86-64 and AArch64 Linux, with the toolchain they ran on, so
  rerun them after every toolchain upgrade.
- Valgrind runs every tier the host CPU has and Valgrind supports. The
  others (VAES, VPCLMULQDQ, GFNI, AVX-512 and SHA-NI on the current machine)
  are linked into the runtime-dispatch builds, so asm-audit checks their
  instructions; their results are tested on EC2 hardware that has them.
  Valgrind never runs AVX-512 or SVE code.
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
(and, for P-521 and P-448, its unsaturated code). UMAC's L2- and L3-HASH use
fiat's Montgomery multiply and add modulo 2^36 − 5, 2^64 − 59 and
2^128 − 159, on integers below each prime: a key stored as `k R mod p` makes
fiat's `a b / R` a plain multiply by `k`.

fiat-crypto publishes no Rust for the P-521 and edwards448 scalars, Brainpool
or UMAC's primes. `tools/vendor.sh` generates them with fiat's generator, built by the CI run that
checked fiat's proofs at the pinned commit, after requiring that binary to
reproduce every published file it vendors byte for byte.

`tools/fiat-wrap.py` then turns each `+`, `-` and `*` of fiat's output into
`wrapping_add`, `wrapping_sub` and `wrapping_mul`. fiat proves that none
overflows, so the two agree on every input, and at opt-level 3 the machine code
is byte-identical. It fails on any expression not in fiat's fully
parenthesized form, and `clippy::arithmetic_side_effects` keeps raw
arithmetic out of the vendored files.

s2n-bignum's scalar multiplications have `_SUBROUTINE_CORRECT` theorems
(HOL Light) for every scalar and every point in Jacobian coordinates, the
identity included; the edwards25519 ones for every 256-bit scalar and, for
the double multiplication, every point on the curve. Tests compare them with fiat's path on random scalars,
`0` and `n - 1`, and they pass the Wycheproof and ACVP vectors.

#### Tested

Everything hand-written on top of the proven arithmetic:

- **Edwards and Weierstrass points:** group laws on random inputs. The
  Weierstrass base-point combs in `src/weierstrass/comb/` are generated by
  `tools/comb-gen.py`, which checks each curve's `G` and `n` first, and a
  test recomputes every entry from `G`. Their mixed additions skip the
  complete formulas only where the sum provably has no exception
  (`Point::mul_base`); the tests also run the scalars at the edges of that
  argument.
- **X25519, X448, Ed25519, Ed448:** RFC 7748 and 8032, Wycheproof. Keys and
  deterministic signatures are byte-identical to `ring` and ed25519-dalek, and
  both verify hedged signatures.
- **ECDSA, ECDH:** RFC 6979, Wycheproof, NIST ACVP. Keys, PKCS#8 documents and
  signatures are checked against `ring` in both directions. Brainpool:
  Wycheproof's ECDH and ECDSA sets.
- **DSA, ElGamal:** RFC 6979 §A.2 and Wycheproof for DSA; an ElGamal
  ciphertext built outside glomar.
- **DHE:** known answers from Python's `pow` in `ffdhe2048` and MODP-2048,
  and agreement in all ten groups, whose primes were checked prime (and
  `(p - 1) / 2` too) when transcribed.
- **RSA:** ACVP PKCS#1 v1.5 SigVer and SigGen, RSASP1, and RSADP on CRT keys.
  Wycheproof signature, OAEP and PKCS#1 v1.5 sets. Key acceptance matches
  `ring`'s, apart from keys only the trial private operation rejects. PKCS#1
  v1.5 signatures match `ring`'s, PSS is verified both ways, and `ring` accepts
  generated keys. Montgomery and key-generation arithmetic are checked against
  long division.
- **SHA-1, SHA-2, Keccak:** FIPS 180-4 vectors and ACVP. Every SHA-2
  implementation runs against RustCrypto and every Keccak tier against the
  portable code.
- **HMAC, HKDF:** every hash against RustCrypto, Ascon-Hash256 included.
- **TLS 1.2 CBC records:** sealed records against RustCrypto's HMAC; records
  with every valid padding length, built with RustCrypto's HMAC, open; any
  tampering fails.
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
  team's traced Threefish encryptions; ACVP's TDES modes and CMAC-TDES, RFC 2144 (CAST5),
  Lai's IDEA example and Eric Young's Blowfish vectors, and RustCrypto's
  `des`, `cast5`, `idea` and `blowfish` on random keys. Camellia-GCM against
  RustCrypto's `AesGcm` over its `camellia`, and in TLS against GnuTLS.
- **AEGIS:** draft-irtf-cfrg-aegis-aead-18's Appendix A, AEGIS-128X and
  AEGIS-256X (A.4-A.7) included, on every AES tier the CPU has.
- **XAES-256-GCM:** C2SP's two vectors and its 10,000-message accumulated
  test, and a composition of RustCrypto's AES-256 and AES-256-GCM.
- **AES-CBC-HMAC-SHA2:** RFC 7518 Appendix B, and RustCrypto's `cbc` with
  `hmac` on random keys, messages and associated data.
- **secretstream, `crypto_box`:** libsodium 1.0.18's output (every tag, a
  rekey and a counter wrap; `crypto_box_easy` and a sealed box), and sealed
  boxes opened by RustCrypto's `x25519-dalek`, `salsa20`, `blake2` and
  `poly1305`.
- **SM2, SM3, SM4:** the standards' examples, RFC 8998 Appendix A
  (SM4-GCM, SM4-CCM), OpenSSL's SM2 ciphertext and signature, and
  RustCrypto's `sm2`, `sm3` and `sm4` both ways on random keys, messages and
  identifiers, on every tier the CPU has.
- **ARIA, SEED:** RFC 5794 Appendix A (and A.1's round keys), RFC 4269
  Appendix B (and its round keys), RFC 8269's ARIA-GCM and RFC 5669's
  SEED-GCM and SEED-CCM examples; every tier against table-driven
  references of the RFCs on random keys and blocks, and GCM and CCM against
  RustCrypto's `AesGcm` and `Ccm` over those references. ARIA-GCM in TLS
  against OpenSSL.
- **GOST:** the examples of RFC 6986 (Streebog), RFC 7801 and GOST R
  34.13-2015 (Kuznyechik and its modes), RFC 8891 (Magma), RFC 9058 (MGM),
  RFC 7836 (VKO, HMAC, PRF and KDF), RFC 9337 (PBKDF2), RFC 9189 (KEG,
  `KExp15`, the key tree), RFC 8645 (CTR-ACPKM), RFC 9215, RFC 9367 and RFC 9548 (signatures, keys and TLS 1.3
  records); every Streebog, Kuznyechik and Magma tier against the standards'
  definitions, written out with their tables, on random input. The GFNI and
  AVX-512 VBMI tiers have not run yet. Each curve's order and cofactor are
  checked with affine arithmetic of its own.
- **Ascon:** ACVP's SP 800-232 sets (whole-byte cases, truncated tags
  included) and the designers' `ascon-c` known answers.
- **KMAC, cSHAKE:** SP 800-185 samples, Wycheproof, ACVP byte-aligned cases.
- **AArch64 tiers:** `scripts/check.sh` on AWS `c8g.large` hardware (the tiers its CPU
  has; software only), and `scripts/cross.sh` under QEMU (`-cpu max`, every
  tier), each against the portable code.

Differential fuzzing runs against independent implementations for X25519,
Ed25519, P-256, P-384, P-521 and secp256k1, every hash, HMAC and HKDF, the
AES modes and AEADs (EAX against the paper's construction over RustCrypto's
`cmac` and `ctr`), ChaCha20-Poly1305, Ascon, TLS 1.2 CBC records (against a
reference over RustCrypto's `cbc` and `hmac`), RSA (parsing, signing and
verification vs `ring`, encryption vs `aws-lc-rs`), ML-KEM and ML-DSA (vs
`aws-lc-rs`, including implicit rejection and key checks), and the legacy
algorithms (MD5, RIPEMD-160, Camellia, Twofish, DES, 3DES, CAST5, IDEA,
Blowfish, DSA, brainpoolP256r1 and P384r1, SM2, SM3 and SM4 vs RustCrypto).
ARIA, SEED and GOST have no RustCrypto oracle in the fuzz targets and are
fuzzed for round trips across their batch widths.
X448, Ed448, ElGamal, DHE, brainpoolP512r1, UMAC, KMAC, HQC, FrodoKEM, NTRU
Prime, SLH-DSA and UOV have no audited independent implementation and are fuzzed for
consistency and by their algebra; AEGIS's AES-instruction tier is fuzzed
against its bitsliced one. glomar-pgp's and glomar-ssh's parsers are fuzzed
on untrusted input.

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

s2n-bignum is vendored from a pinned commit the same way: `tools/vendor.sh`
hashes each proof file (and the `.S` of a function with a table) into
`vendor/UPSTREAM.sha256`, refuses any function in
upstream's `non_ct_functions.txt`, and writes the bytes through
`tools/s2n-asm.py` (see [Memory safety and panics](#memory-safety-and-panics)).

Oracle crates are dev- and fuzz-only and never ship.

## Requirements on your build

**Give the post-quantum algorithms enough stack.** Keys, matrices and signatures
live on the stack, with no allocator, and each call wipes a fixed depth below
itself, and a signal frame below that (see [Zeroization](#zeroization)). The
stack a call needs below its caller is that depth plus the signal frame, 4 KiB
where the OS doesn't say (UEFI, bare metal); the depths:

| Operation | Stack |
|---|---|
| `with_scrubbed_stack` | 384 KiB |
| ML-DSA signing | 320 KiB |
| ML-DSA and SLH-DSA key generation and loading | 256 KiB |
| RSA and DSA key generation and loading; ElGamal and DHE keys, encryption, decryption and agreement | 163 KiB |
| FrodoKEM key generation, loading, encapsulation and decapsulation | 152 KiB |
| HQC key generation, loading, encapsulation and decapsulation; UOV public keys and signing | 128 KiB |
| Other KEMs' key generation and loading | 104 KiB |
| NTRU Prime encapsulation and decapsulation, HPKE setup, SLH-DSA signing | 70 KiB |
| RSA private-key operations, DSA parameters, signing and verification | 53 KiB |
| ML-KEM, X-Wing and ML-KEM-ECDH encapsulation and decapsulation | 48 KiB |

Rust's spawned threads get 2 MiB by default. Size embedded and green-thread
stacks accordingly. Below a guard page, too small a stack faults; without
one (UEFI, which guarantees 128 KiB in boot services, `x86_64-unknown-none`,
embedded targets), the wipe overwrites whatever lies below the stack, even
where the operation itself would fit.

## Best effort

### Zeroization

Keys, shared secrets, hash and sponge states (keyed once HMAC and KDFs use
them), unexposed `rand::Random` values, and the expanded-key copies AES kernels
load into vector registers and spill to named locals are wiped on drop. Buffers get
`memset` followed by an empty `asm!` that may read them, so they aren't dead
stores. The SIMD kernels' states get one volatile store, which LLVM can't
reschedule them around. The same wipes are public as `glomar::zeroize`, a
replacement for the `zeroize` crate's `Zeroize` and `Zeroizing`;
`tests/zeroize.rs` checks, through a global allocator, that every block a
wiped value frees is zero.

A Rust move is a `memcpy`, and nothing wipes the place moved from. Kernels
also spill round keys and states to their frames, where no source-level wipe
reaches, and leave them in registers, which a signal frame, a context switch or
a later function's callee-saved spill can write to memory. So each public call
that handles a secret wipes the stack it used before it returns, whatever the
compiler did with its frames, then zeroes the vector and mask registers
(`XMM`/`YMM`/`ZMM` and `K0`-`K7` on x86, `V0`-`V31` and, on SVE builds,
`P0`-`P15` on AArch64) and the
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
AVX-512 included. Opt-levels 1, 2 and `z`, and 32-bit x86, keep that
margin too, with one known gap: built at opt-level `s` or `z` for AVX-512,
AES-GCM, SEED-GCM and SEED-CCM, ChaCha20-Poly1305, Poly1305 and random bytes
peak inside their wipes but past the margin (up to 8.0 KiB under 9 KiB,
measured on Sapphire Rapids). The
test in `src/platform/stack/tests.rs`
fails if any call site goes without a case, if a call reaches deeper than its
wipe allows with that margin, whatever its bytes hold, or if a known secret
(key, round keys, GCM's `H` and `E(J0)`, HMAC's padded-key states, plaintext)
is left anywhere in the stack under the caller or in the vector registers.

| Operations | Wipe |
|---|---|
| A context's key setup and update, Poly1305 key setup, SipHash, Threefish blocks, key wrapping, QUIC header protection, Ascon-AEAD128 | 4 KiB |
| Random bytes from a DRBG already instantiated | 6 KiB |
| AES-GCM, CCM, OCB, SIV and EAX on AES-NI with PCLMULQDQ (x86 without VAES), whose 128-bit kernels keep smaller frames; AEGIS-128X2 and AEGIS-256X2 on hardware AES; AEGIS-128L and AEGIS-256 | 6 KiB |
| AES-GCM, CCM, OCB, SIV and EAX on other tiers, Camellia-GCM, ARIA-GCM, SEED-GCM and SEED-CCM, SM4-GCM and SM4-CCM, AEGIS-128X4 and AEGIS-256X4, AEGIS-128X2 and AEGIS-256X2 on the bitsliced tier, `cipher` but XTS, CMAC, GMAC, UMAC | 7 KiB |
| HMAC, KMAC, BLAKE2, SipHash, CMAC, AES key-wrap and QUIC header-protection keys; HKDF extract and the TLS PRF; Ed25519 expanded and Red25519 keys; key export but KEM decapsulation keys'; calls that only move a key built by a deeper wiped call (TLS record, randomized-nonce and OpenSSH keys, `BoundKey`, key generation wrappers) | 8 KiB |
| Poly1305, HMAC, KMAC, BLAKE2, ChaCha20, (X)Salsa20, HSalsa20, XTS, `cipher`'s other ciphers, `tls_cbc` records, secretstream, Elligator 2 | 9 KiB |
| ChaCha20-Poly1305, (X)Salsa20-Poly1305, AES-GCM-SIV, Magma-MGM, HKDF output | 9 KiB |
| AEADs built from others: XAES-256-GCM, which expands an AES-256-GCM key per message, and AES-CBC-HMAC-SHA2; Kuznyechik-MGM and Kuznyechik in `cipher`; GOST's KDFs and TLS key tree | 14 KiB |
| Classical private-key operations | 32 KiB |
| Other key setup, loading and derivation (Argon2 too, whose memory is wiped as well), KEM decapsulation key export, DRBG instantiation, AEAD and AES `cipher` keys, every `crypto_box` call (each agrees a key) | 33 KiB |
| Other `cipher` key setup, and `tls_cbc`'s (Blowfish's S-boxes make every key 4 KiB) | 43 KiB |

A short message pays most for this, as a wipe costs the same whatever the
length.

The wipe also covers a signal frame below that depth: a signal taken at a
call's peak writes every register just under it. On Linux and Android its
size is the kernel's `AT_MINSIGSTKSZ` (plus x86-64's red zone), elsewhere
4 KiB, rounded up to a KiB. The caller-saved general-purpose registers are
zeroed before the stack, and the stack pointer stays below the region being
cleared, so a signal during the wipe lands below it too. A wipe asked to
start at or above the stack pointer writes nothing, and on AArch64 the start
is rounded down to 16 bytes, so no store reaches the live stack. 32-bit x86
uses the same assembly. Vector registers are cleared before the stack; on AVX-512
without VL (Xeon Phi, or a VM that hides VL) the 512-bit form is used, and on
a target without SSE (i586), SSE's registers are cleared when the CPU has it.

Elsewhere the wipe is a zeroed local of the same size, which starts below
its own frame (on WebAssembly, in the shadow stack in linear memory), and
registers are not wiped. These wipes are sized for optimised builds, so
debug builds can leave copies behind.

**The library can't wipe your frames.** A key returned by value lands in your
frame, and moving it there (`?`, `unwrap`, `Box::new`) leaves a copy that lasts
until something overwrites it. So does a key passed by value, as to
`key_wrap`'s `wrap` and `BoundKey::new`, and the inlined `Ed25519KeyPair::seed`.
For a long-lived key, build and store it inside
`glomar::with_scrubbed_stack`, or `glomar::zeroize::scrub_stack` with a
depth of your own, which wipes your code's frames and registers as the
library wipes its own:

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

Arm's DIT list (2026-09) doesn't include `MRS` and `MSR` of `NZCV`, `FMOV`
between registers, `FNEG`, or SVE's `LASTB`, `LASTA` and `SPLICE`, all of
which LLVM emits on secrets (flag spills in carry chains; 16-bit sign flips
on FP16 targets; vectorised loops on SVE targets). They move or select bits
and are fixed latency in Arm's Neoverse V1 and V2 Software Optimization
Guides, but Arm makes no promise either.

### AArch64

It uses the same constant-time constructions, and `scripts/ct.sh` checks its
machine code as on x86-64. Hardware tiers are tested by `scripts/check.sh`
and `scripts/ct.sh` on `c8g` hardware (Graviton4), and under QEMU.
`PSTATE.DIT` is set for every operation on secrets where the CPU has `FEAT_DIT` (Linux and Android:
`HWCAP_DIT`; Apple: `hw.optional.arm.FEAT_DIT`, every Apple silicon Mac), and
the caller's value is restored. On Apple platforms `DSB NSH; ISB` follows
setting it, so no operation starts before it takes effect. It's not set on
Windows or the BSDs.

### Other targets

Other inline-asm targets run the portable code (32-bit x86 shares the SIMD
code). Constant time is checked only on x86-64 and AArch64.

Targets without stable inline asm (WebAssembly, PowerPC, MIPS, SPARC, …) fall
back to a volatile read in place of the empty `asm!`, whose value LLVM may
not assume but whose machine code nothing checks, and wipe with volatile
writes, one per element, which Rust guarantees are not removed: the
`zeroize` crate's guarantee. The stack wipe there is a local zeroed eight
bytes at a time. Big-endian correctness is tested on s390x and PowerPC
under QEMU by `scripts/cross.sh`.

On WebAssembly the engine recompiles the module with its own optimiser, which no
Rust-side barrier reaches. **Treat constant time as absent there.** Without
`asm!`, LLVM's WebAssembly backend turns mask arithmetic into `select`
(checked 2026-12-20), which the volatile reads prevent; `black_box`, behind
`clobber`, lowers to an empty inline-asm block there as elsewhere.
The stack wipe zeroes the shadow stack in linear memory, where LLVM keeps
every local whose address is taken and every array; locals the engine holds
in its own registers and stack can't be reached from the module.
`scripts/wasm.sh` runs every core test on `wasm32-wasip1` under Node's WASI:
on the default 1 MiB shadow stack, which every call fits, and the
stack-residue test above against the shadow stack, without the vector
register scan. Rust links the shadow stack below static data
(`--stack-first`), so an overflow traps instead of overwriting it.
WebAssembly takes the 64-bit targets' multiplies and rotations (POLYVAL,
Argon2, DES), not the 32-bit ones' constant-time substitutes: engines run
`i64.mul` and `i64.rotr` natively on 64-bit hosts, and the substitutes
promise nothing once recompiled. The `wasm-simd` tiers run with
`scripts/wasm.sh`'s tests and residue check as well.

## Out of scope

- Physical side channels (power, EM, acoustic)
- Fault injection, beyond the nonce hedging and RSA result checks above
- Speculative execution
- Frequency side channels (Hertzbleed)
- A compromised OS or kernel CSPRNG
