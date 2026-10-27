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
  reason, only for the optimiser barriers under `ct` and `zeroize`
  (`src/platform/barrier.rs`: empty `asm!` blocks, or volatile accesses on
  targets without stable inline asm), and on x86 / x86-64: calls into `#[target_feature]` functions,
  each behind a token that exists only once the feature is known present
  (enabled by the target or reported by CPUID); unaligned vector loads and
  stores of whole arrays (`src/platform/simd.rs`); and `XGETBV` after CPUID
  reports OSXSAVE. On AArch64: calls into `#[target_feature]` functions
  behind the same kind of token (enabled by the target or reported in the
  kernel's `AT_HWCAP`); Advanced SIMD loads and stores of whole arrays
  (`src/platform/neon.rs`); reading and writing `PSTATE.DIT` once the OS
  reports `FEAT_DIT`; and declaring libc's `getauxval` and, on Apple
  platforms, calling `sysctlbyname` (`src/platform/dit.rs`,
  `src/platform/cpu.rs`). A token for a 512-bit
  x86 tier also stands for AVX2, which its tails use, so AVX-512 counts as
  present only with AVX2. On x86-64 and AArch64 Linux, also the declarations of s2n-bignum's
  assembly (`src/s2n_bignum/`): every argument is a reference to a
  fixed-size array and the output a fresh local, which are the buffer sizes
  and non-aliasing its proofs assume of the caller. Those sizes are checked at
  compile time against the bounds in each proof, which `tools/vendor.sh`
  extracts. Under those assumptions
  each linked function is proven to access only its buffers and stack frame
  (its `_SUBROUTINE_SAFE` theorem); `tools/vendor.sh` refuses any function
  without one, which is why P-256 and secp256k1 run on fiat-crypto's Rust only.
- Lints deny panicking constructs, indexing, unchecked arithmetic, `as` casts
  and integer division. Only the vendored fiat-crypto modules may use `as`.
- `tools/panic-audit` links the whole public API only if no panic path survives
  optimisation, with 1 and 16 codegen units, software-only dispatch, the
  `x86-64-v3` floor, opt-level `s`, and for AArch64; every public function
  must be called there (`scripts/check.sh` checks by name), and a probe with
  a deliberate panic must fail to link on the panic sentinel.

**Timing side channels.** The adversary shares the core or an SMT sibling,
runs cache attacks, and has precise timers. Secrets never influence control
flow, memory addresses, or operands of variable-latency instructions.
- By construction: secrets flow through `ct::Choice` masks behind an
  optimisation barrier; table lookups scan every entry; division is forbidden.
  Software AES is bitsliced (no tables); software GHASH and POLYVAL use
  integer multiplication on masked operands (on 32-bit targets, only
  32x32->32-bit multiplies, as some cores' 32x32->64 ones are variable
  time). AES-NI, VAES, PCLMULQDQ, VPCLMULQDQ, SHA-NI, ANDN and the AVX2 /
  AVX-512 integer instructions of the Keccak and fused AES kernels are all
  in Intel's DOIT list. On AArch64, Arm's A64 ISA (2026-09) marks each
  instruction the Arm tiers use (AESE, AESD, AESMC, AESIMC, PMULL, the
  SHA-1, SHA-256 and SHA-512 instructions, EOR3, RAX1, XAR, BCAX) a
  data-independent-time instruction under `PSTATE.DIT`, which every public
  operation on secrets sets. The fused
  kernels' counters and tweaks are vector arithmetic, never branches.
  Which implementation runs depends only on CPUID, never on data.
  s2n-bignum's assembly is proven, by the same theorems, to take branches and
  memory addresses only from public values (pointers and sizes), assuming
  every other instruction's timing is data independent, and is checked
  below like the Rust code. Signature verification (Ed25519, Ed448, ECDSA,
  RSA) may be variable time (the Rust paths are): every input to it (key,
  message, signature) is public.
- RSA signing and decryption share one constant-time core, blinded as in
  `BoringSSL` and `aws-lc`: it sees `x * r^e` for a fresh random `r`, and
  its result is multiplied by `r^-1` (a constant-time binary extended GCD),
  so its input is uniform and unrelated to `x`. The core: Montgomery
  multiplication with a masked final subtraction, a fixed 4-bit window
  whose table entries are read by scanning the whole table, and Garner's
  CRT recombination, all on masks; results are written as fixed-length
  big-endian blocks, never trimmed of leading zeros. Key validation reveals
  only its verdicts, the bit lengths of `p` and `q` (fixed by `n` once
  valid), and the low bits of `d`, `dP` and `dQ` (1 in every valid key),
  as in `ring`. The public self-check (`y^e = x`) is constant time in `y`.
- RSA decryption's padding checks (OAEP and PKCS#1 v1.5) scan the whole
  block on masks and fold every failure into one verdict, so their timing
  reveals neither which check failed nor where the message starts until
  the verdict is returned: no Manger or Marvin timing oracle. PKCS#1 v1.5
  decryption returns no verdict at all: an invalid block selects, on masks,
  a synthetic message from an HMAC of the ciphertext under a key derived
  from `d` (implicit rejection, below).
- RSA key generation reveals only why discarded candidates were rejected
  (below the `√2` bound, too close to `p`, a small factor, `e | w - 1`, a
  Miller-Rabin witness); each is drawn independently. Miller-Rabin, GCD,
  LCM, division and `e^-1` on kept values are constant time.
- The gate's RSA operations are the CRT core and blinding's inversion on
  secret-derived moduli and exponents, and the padding decoders (OAEP,
  PKCS#1 v1.5 with and without implicit rejection) on secret blocks; not the key
  checks, the public self-check, or key generation's rejection loop.
- Rejection sampling reveals one bit per rejected candidate, as FIPS 186-5
  §A.2.2 and §A.3.2 allow: EC private key generation and RFC 6979's nonce
  loop branch on whether a candidate was in `[1, n - 1]` (probability of a
  rejection below `2^-32` per candidate). Everything else on a secret
  scalar is branch-free: `Field::from_be_ct` validates without branching,
  and the gate's ECDSA and ECDH operations are the constant-time cores
  (nonce derivation, `(r, s)`, `[d]Q`), not the public success checks around
  them.
- Authentication verdicts (AEAD tags, PKCS#7 padding, the KW and KWP
  integrity checks, GMAC, KMAC, HMAC and CMAC tags) stay `Choice`s until
  the final `Ok`/`Err`; on failure the output buffer is zeroed with a mask,
  not a branch, and the expected tag is wiped. An AEAD key's usage counts
  are charged from public lengths only, a failed open once its `Err` is
  returned.
- Checked by `scripts/ct.sh` on the machine code of `tools/ct-audit`, for eight
  configurations of opt-level, LTO, codegen units and target CPU:
  - `tools/asm-audit.py`: every function reachable from a secret-handling
    entry point uses only instructions in Intel's data-operand-independent
    timing (DOIT) table, or a reviewed exception the run prints (VEX forms of
    listed moves, `movbe`, and `bzhi` for constant masks on BMI2 targets).
    The field, scalar, point and ladder kernels must also be straight-line.
    Every call and jump is followed, conditional ones included; an indirect
    one must resolve, by a dataflow over its function, to known functions
    or to the function's own jump tables (read from the binary), or the
    check fails. The audit build aborts on panic, so it has no landing
    pads, and panic paths are not followed: panic-audit rules them out.
  - Valgrind memcheck runs every operation with tainted secrets: no branch or
    address may depend on them.
  - Both tools first prove they catch planted leaks, each for its own
    reason: a secret branch (both), a secret `div` and an unresolvable
    indirect call (asm-audit).

  The checks cover x86-64 with the gate's toolchain; rerun them after every
  toolchain upgrade. The AArch64 code is not checked on its machine code;
  it is built from the same constant-time constructions and run, for
  correctness, under QEMU and Miri (below). Valgrind executes only the implementations the gate's
  CPU has (and Valgrind supports); the others (VAES, VPCLMULQDQ, AVX-512
  and SHA-NI on the current gate machine) are linked
  into the runtime-dispatch builds, so asm-audit checks their instructions,
  and `scripts/miri.sh` checks them for correctness and undefined behaviour.

- **What the post-quantum algorithms reveal.** ML-KEM, ML-DSA and SLH-DSA
  are among `scripts/ct.sh`'s operations. Values that the algorithm makes
  public mid-operation are declassified inside the library
  (`platform::ct::declassify`, a Valgrind request in audit builds only, a
  no-op otherwise): `ρ`, the public key, SLH-DSA's `R` and each signature
  part (from which its tree indices and chain lengths follow), and these
  verdicts:
  - how many ML-DSA signing attempts were rejected, as one verdict per
    attempt, not which bound failed. The rejected attempts' challenges
    stay secret: `SampleInBall` is constant time in `c̃`, as leaking them
    is enough for key recovery;
  - which SHAKE256 nibbles ML-DSA's `RejBoundedPoly` discarded, which are
    independent of the kept ones, as in the reference implementation;
  - whether `SampleInBall` needed a second SHAKE256 block (probability
    below `2^-87`).

  Arithmetic is Barrett (ML-KEM) or Montgomery (ML-DSA) reduction by
  multiplication, never division (KyberSlash); decapsulation compares the
  re-encrypted ciphertext and selects the implicit-rejection secret on
  masks, and message bits pass an optimiser barrier (Clangover).

**Functional correctness.**
- Proven: field and scalar arithmetic is fiat-crypto's output, machine-checked
  in Coq, used within its stated preconditions (`Scalar` can only hold
  reduced values; every `Fe` is tight-bounded). Field and scalar
  arithmetic for P-256, P-384, P-521, secp256k1 and Curve448 is the same,
  on fiat's Montgomery (and, for P-521 and P-448, unsaturated) code. fiat-crypto publishes no Rust
  for the P-521 and edwards448 scalars; `tools/vendor.sh` generates them
  with fiat's generator, built by the CI run that checked fiat's proofs at
  the pinned commit, after requiring that binary to reproduce every
  published file it vendors byte for byte. On x86-64 and AArch64 Linux,
  X25519 and edwards25519 base and double-base scalar multiplication, and
  P-384/521 scalar multiplication (ECDH and ECDSA signing), are s2n-bignum's
  assembly, whose object code is machine-checked in HOL Light against a
  model of the instruction set. The Rust implementations, which run
  elsewhere and under Miri, are tested against it.
- Tested: the hand-written code on top (Edwards and Weierstrass points, the
  X25519 and X448 ladders, Ed25519, Ed448, ECDSA, ECDH, RSA and its
  Montgomery arithmetic, SHA-1, SHA-2, Keccak, HMAC, HKDF, AES and its
  modes) against Wycheproof, NIST ACVP and
  RFC 6979/7748/8032/7253/8452 and FIPS 180-4 vectors; the group laws on
  random inputs; ECDSA keys, PKCS#8 documents and signatures against `ring`
  in both directions; RSA key acceptance and PKCS#1 v1.5 signatures
  identical to `ring`'s, PSS signatures verified both ways, generated keys
  accepted by `ring`, NIST ACVP's PKCS#1 v1.5 SigVer/SigGen and its RSASP1
  and RSADP primitives on CRT keys, Wycheproof's signature, OAEP and
  PKCS#1 v1.5 decryption sets, and the Montgomery and key-generation
  arithmetic against long division; HMAC and HKDF over every hash against RustCrypto;
  byte-identical keys and deterministic signatures to `ring` and
  ed25519-dalek, and hedged signatures verified by both; agreement of every
  AES, GHASH/POLYVAL and SHA-2 implementation with RustCrypto; every fused
  CTR, XEX and GCM kernel, and every Keccak tier, against the portable code;
  KWP against NIST ACVP, Wycheproof and RustCrypto; GMAC against ACVP and
  Wycheproof; KMAC and cSHAKE against SP 800-185's samples, Wycheproof and
  ACVP's byte-aligned cases; the AArch64 tiers under QEMU user mode (every
  extension, a Cortex-A53 without SHA-3 and SHA-512, and software only),
  and under Miri through line-by-line transcriptions of Arm's pseudocode for
  the instructions Miri lacks;
  and differential fuzzing of X25519, Ed25519, every hash, the AES modes,
  RSA (key parsing, signing and verification, against `ring`), ML-KEM and
  ML-DSA (against `aws-lc-rs`, including implicit rejection and key checks)
  against independent implementations; SLH-DSA, which has no audited
  independent implementation, is fuzzed by its algebra.

**Misuse resistance, at least as strong as `ring`.**
- X25519 and X448 ephemeral keys are consumed by agreement and wiped;
  low-order peer keys (all-zero shared secret) are rejected.
- ECDH peer keys are fully validated (SP 800-56A §5.6.2.3.3): uncompressed
  SEC 1 encoding only, coordinates below p, on the curve. Every curve has
  cofactor 1, so that excludes small-subgroup and invalid-curve attacks.
- `rand::Drbg` (SP 800-90A `HMAC_DRBG`, SHA-512, 256-bit strength) credits
  entropy to the operating system's CSPRNG only: 512 bits and a 256-bit
  nonce at instantiation, twice the minimum, and a 512-bit reseed before
  every request (prediction resistance), so a copied state (`fork`) does
  not repeat output. CPU-jitter samples, the cycle counter, ASLR addresses,
  the x86 CPUID identity and the caller's bytes form the personalization
  string, credited with no entropy; the jitter's min-entropy is unmeasured
  (`scripts/jitter.sh` gathers the SP 800-90B data). It is checked against
  NIST's ACVP `hmacDRBG` vectors, with and without prediction resistance.
- ECDSA signing hedges RFC 6979's nonce with fresh randomness
  (draft-irtf-cfrg-det-sigs-with-noise-05 §4); Ed448 signing hedges like
  Ed25519 (§3). ASN.1 signatures must be strict DER; `r` and `s` must be in
  `[1, n - 1]`.
- EC PKCS#8 parsing accepts `ring`'s structure only (v1, named curve, public
  key present, parameters absent or matching) and checks the public key
  against the private key.
- RSA private keys get `ring`'s checks (two primes of a multiple of 512
  bits, `p * q = n`, `qInv * q = 1 mod p`, the ranges of `d`, `dP` and
  `dQ`, `e >= 65537`), and every private-key result (signature or
  decryption) is checked against `e` before it is used, so a fault in one
  CRT half cannot reveal a prime (the Bellcore attack). Primality of
  imported keys is not tested.
- RSA signature verification re-encodes the expected PKCS#1 v1.5 block and
  compares it whole, so no lax `DigestInfo` parsing (Bleichenbacher's
  `e = 3` forgery, BERserk); signatures must be exactly the modulus's
  length and in `[1, n - 1]`.
- RSA decryption rejects ciphertexts outside `1 < c < n - 1`
  (SP 800-56B rev. 2 §7.1.2.1). OAEP failures are one undifferentiated
  error. PKCS#1 v1.5 decryption rejects invalid padding implicitly, as
  OpenSSL 3.2 and later do by default (draft-irtf-cfrg-rsa-guidance-08
  §7.2, checked against its Appendix B): the result is a synthetic message
  of synthetic length, `IRPRF` output under
  `KDK = HMAC-SHA256(SHA256(d), C)`, so whether the padding was valid is
  never returned, closing Bleichenbacher's (1998) oracle. `d` is used as
  stored, as the draft asks.
- RSA key generation follows FIPS 186-5 §A.1.3: random primes above
  `√2 · 2^(bits - 1)`, `|p - q| >= 2^(bits - 99)`, trial division by 1024
  primes and `aws-lc`'s Miller-Rabin round counts; `d > 2^(nlen / 2)`, and
  a pairwise signature test before the key is returned.
- Ed25519 verification is `ring`'s cofactorless check, except that public keys
  must be canonical (RFC 8032 §5.1.3). `ring` also accepts e.g. `p + 1` for the
  identity, under which any `([S]B, S)` verifies.
- `EdDSA` PKCS#8 parsing matches `ring`'s two byte layouts exactly; `from_pkcs8`
  requires v2 and checks the public key against the seed.
- Ed25519 signing hedges its nonce with 32 fresh random bytes
  (draft-irtf-cfrg-det-sigs-with-noise-05 §3), so a fault during signing no
  longer yields two signatures sharing `r`, from which the secret scalar
  follows. If the system RNG fails, RFC 8032's deterministic nonce is used.
- AEADs enforce each standard's limits on plaintext and associated-data
  length (e.g. OCB's offsets are defined below `2^32` blocks of either).
- Every AEAD key counts what it seals and the forgeries it rejects, each
  charged by length, and fails closed once an attacker's advantage could
  pass `2^-57` (draft-irtf-cfrg-aead-limits-13 for GCM, ChaCha20-Poly1305
  and CCM; RFC 8452 §9 for GCM-SIV; the OCB3 and SIV birthday bounds). A
  4-byte CCM tag cannot meet that bound, so it gets `2^-20` (2048 failed
  opens). `RandomizedNonceKey` draws its own nonces and allows `2^32` per
  key below 128 bits (SP 800-38D §8.3). The counters live in the key: a
  second key from the same bytes starts afresh.
- KMAC refuses tags under 32 bits (SP 800-185 §8.4.2); GMAC takes 96-bit
  nonces only.
- AEADs never release unauthenticated plaintext. GCM-SIV and SIV tolerate
  nonce reuse (revealing only message equality); for GCM, CCM and OCB it is
  catastrophic, and short tags (CCM's 4 and 8 bytes) weaken forgery
  resistance, as their standards say.
- XTS keys whose halves are equal are rejected (FIPS 140-3 IG C.I).
- The unauthenticated `cipher` modes provide no integrity. CBC-PKCS#7
  decryption checks the padding in constant time and zeroes the buffer if
  it fails, but whether it failed is returned: protocols must authenticate
  first or risk a padding oracle. ECB
  reveals equal blocks.

**Supply chain.** The only runtime dependency is `getrandom` (with the opt-in
`wasm-js` feature, its wasm-bindgen backend on `wasm32-unknown-unknown`). The fiat-crypto
and s2n-bignum code is vendored from pinned commits, hash-checked on every
gate run and reproducible with `tools/vendor.sh --check`. fiat's one
transformation deletes attribute lines; s2n-bignum's sources are
C-preprocessed for ELF, their global symbols gain a `tachyon_` prefix, and the
`.intel_syntax noprefix` directive (`global_asm!`'s default) goes. No
instruction changes. Oracle crates are dev- and fuzz-only and never ship.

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

- **Stack for the post-quantum algorithms.** Their keys, matrices and
  signatures live on the stack, with no allocator. Measured peaks
  (x86-64, release): ML-DSA-87 signing about 320 KiB and key generation
  about 240 KiB, ML-KEM-1024 about 120 KiB, SLH-DSA about 40 KiB. Rust's
  spawned threads get 2 MiB by default; size embedded and green-thread
  stacks accordingly.

### Best effort

- **Zeroization.** Keys, shared secrets, hash and sponge states (which hold
  keyed state once HMAC and KDFs use them), and unexposed `rand::Random`
  values are wiped on drop (byte buffers by a `memset` followed by an empty
  `asm!` that may read them, so they are not dead stores; fixed-size values
  by one volatile store), as are the expanded-key
  copies the AES kernels load into vector registers and spill. Other
  copies in registers or spilled stack slots are not.
- **Hardware timing modes.** Intel Ice Lake and newer only guarantee
  data-independent timing with DOITM enabled by the kernel, which a user
  space library cannot do. On Apple M1 and M2, `PSTATE.DIT` does not turn
  off the data memory-dependent prefetcher (GoFetch); on M3 and later it
  does.
- **Targets without stable inline asm** (WebAssembly, PowerPC, MIPS, SPARC
  and the rest). Everything builds, but the optimiser barriers fall back to
  volatile accesses: a volatile read in place of the empty `asm!` (LLVM may
  not assume its value, yet nothing checks the machine code), and a volatile
  write per byte for wiping. On WebAssembly the engine recompiles the module
  with its own optimiser, which no barrier in the Rust source reaches:
  treat constant time there as absent. Big-endian correctness is tested on
  s390x and PowerPC under QEMU.
- **Other architectures.** The code is portable (32-bit x86 shares the
  SIMD code), but constant time is checked only on x86-64; AArch64's
  hardware tiers are tested under QEMU and Miri, not on silicon by the
  gate. On AArch64,
  every public operation on secrets sets `PSTATE.DIT` (Data Independent
  Timing) for its duration where the CPU has `FEAT_DIT` (Linux and Android:
  `HWCAP_DIT`; Apple platforms: `hw.optional.arm.FEAT_DIT`, and every
  Apple silicon Mac), and restores the caller's value; s2n-bignum's
  AArch64 constant time relies on it. Elsewhere (Windows, the BSDs) DIT is
  not set. The gate assembles s2n-bignum's AArch64 code but does not run
  it.

### Out of scope

Physical side channels, fault injection beyond the nonce hedging
above, speculative execution, frequency side channels (Hertzbleed), a
compromised OS or kernel CSPRNG, and quantum adversaries against the
classical algorithms (ML-KEM, ML-DSA and SLH-DSA are designed against them).
