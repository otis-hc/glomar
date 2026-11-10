# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Pre-1.0, a minor bump (`0.x`) is where breaking changes land; patch releases stay
compatible.

## [Unreleased]

### Added

- `glomar-ssh`: an SSH client and server with russh 0.65's API (`client`,
  `server`, `Channel`, `ChannelMsg`, `keys`, ...), on tokio, backed by
  glomar. Key exchange `mlkem768x25519-sha256`, `sntrup761x25519-sha512`
  (also under its `@openssh.com` name; not in russh), RFC 10042's
  `mlkem768nistp256-sha256` and `mlkem1024nistp384-sha384` and RFC 8731's
  `curve448-sha512` (not in russh), `curve25519-sha256` and
  `ecdh-sha2-nistp256/384/521`. A `Preferred` list left with no algorithm
  glomar-ssh implements fails early with `Error::InvalidConfig`; Ed25519, ECDSA and RSA-SHA2 keys;
  ChaCha20-Poly1305, AES-GCM and AES-CTR with HMAC-SHA2 (encrypt-then-MAC
  first) or HMAC-SHA1. Strict key exchange against Terrapin, RFC 8308's
  `server-sig-algs`, rekeying, and OpenSSH's private key and
  `authorized_keys` formats. Encrypted OpenSSH keys are read as
  `ssh-keygen` writes them (`bcrypt_pbkdf`, in-house, with AES-CTR, -CBC or
  -GCM) and written with `PrivateKey::to_openssh_encrypted`; PKCS#8 keys,
  plain or PBES2-encrypted (`keys::pkcs8`, `encode_pkcs8_pem*`), PKCS#1
  and RFC 5915 keys are read too. `PrivateKey::random` generates RSA keys
  (4096 bits) with `rsa::KeyPair::generate`. Tested against OpenSSH 10.0's `ssh` and
  `sshd` both ways. With the `zlib` feature, compression: RFC 4253's
  `zlib` and OpenSSH's `zlib@openssh.com`, which waits for authentication;
  only `Preferred::COMPRESSED` offers it, as compressing before encrypting
  leaks through packet lengths. OpenSSH certificates (user and host),
  `known_hosts`, an agent client and server (`keys::agent`), signing
  through any `Signer`, keyboard-interactive on both sides, client GSS-API,
  host key rotation (`hostkeys-00`/`hostkeys-prove-00@openssh.com`),
  forwarding and every channel type from a `Handle` or a handler's
  `Session`, global requests, and `RunningServer`'s graceful shutdown;
  the agent, certificates and key rotation are tested against OpenSSH's
  `ssh-agent`, `ssh-keygen` and `sshd`, and PKCS#8 against `openssl`.
  SHA-1 signatures, DSA, CBC packet ciphers and 3DES are left out on
  purpose; finite-field DH and OpenSSL's legacy PKCS#5 encryption aren't
  there yet. Their algorithm names, `client::Config::anonymous` and
  `AgentClient::query_extension`'s contents are left out too, and
  `PrivateKey::random` takes only `OsRng`, so code relying on what would be
  ignored fails to compile instead.
  `scripts/api-compat.sh` checks the API against russh's, with each
  difference in `tools/api-compat-ssh.allow`.
- `kem`: NTRU Prime, every parameter set of its round-3 submission:
  Streamlined NTRU Prime (`SNTRUP_653` to `SNTRUP_1277`; `SNTRUP_761` is
  OpenSSH's) and NTRU LPRime (`NTRULPR_653` to `NTRULPR_1277`). Neither
  ever fails to decrypt. A port of the submission's reference `kem.c`, one
  core for all twelve, matching all 100 of each set's known answers.
  Keys are the submission's; `from_seed`'s 32-byte seed is glomar's own,
  expanded with SHAKE256 in place of `randombytes`. Public keys must be
  canonically encoded, and a secret key's must match its cached hash.
  AVX2 kernels (`cpu::ntru_prime`) for the products, both inversions, the
  sort and `Decode`, with the portable code as the fallback; sntrup761 key
  generation, encapsulation and decapsulation take 0.50 ms, 41 µs and 55 µs
  on an i7-8750H (portable: 18 ms, 0.39 ms and 0.97 ms). Benched
  (`benches/ntruprime.rs`) against `RustCrypto`'s `sntrup-kem`
  0.1.0-rc.0, which is 3.5x, 2.2x and 2x slower with its AVX2 enabled.
  Tested against it too, both ways, for sntrup653 to sntrup1013: about one
  in six of its sntrup1277 ciphertexts differs from the reference's (it
  rounds an unreduced coefficient `q12 + 1`), so the two fail to agree on
  the key there. Fuzzed (`fuzz_targets/ntruprime.rs`, against the scheme's
  own invariants); `fuzzing::ml_kem_encapsulate` is now `kem_encapsulate`.
- `rsa::KeyPair::from_primes`: a key with `e = 65537` from `p` and `q`,
  deriving the other components as `generate` does, for formats that omit
  `dP` and `dQ`, such as OpenSSH's.

### Fixed

- Constant time on AVX-512 builds (`-C target-cpu=x86-64-v4`,
  `sapphirerapids`, `znver5`, or `native` on such a CPU), where LLVM emitted
  instructions outside Intel's DOIT list. No leak is known; each is now
  prevented:
  - ML-KEM's Barrett reduction became VNNI's `VPDPWSSD` on secret
    coefficients (key generation's `s`, decapsulation's message). It is now
    computed as the AVX2 code computes it. On Zen 5 the AVX2 base case
    products fused into `VPDPWSSD` too, and no longer do.
  - The bignum column sums of RSA's private operation counted carries with
    `POPCNT` on Zen 5.
  - Gathers, on public data only: ML-KEM's noise lengths and X448's
    decoding of the peer's u-coordinate.
- `scripts/ct.sh` failed its first check since 0.3.0: the verdicts of
  `siphash::verify` and Elligator 2's `inverse` were missing from
  `tools/declassify.allow`.
- At `opt-level = "z"`, 0.3.0's P-384 and P-521 inversions and RSA's
  modular inverse left a `DIV` in the machine code, on public operands
  only (an array length, the modulus length). No leak; it no longer does.
- `scripts/check.sh` failed panic-coverage: `with_pss_salt_length` was
  only called in `const` blocks, and `cpu::poly1305` not at all.
- Every non-x86 build (aarch64, armv7, riscv64, and glomar as a path
  dependency there) failed to compile in 0.3.0: Poly1305's
  `WIDE_MIN_BLOCKS`, used only on x86, was an unused-item error under the
  workspace lints.
- Failed opens could stop a CCM, OCB, GCM-SIV or SIV key from sealing: they
  charged the data budget that seals draw on, so about 128 GiB of injected
  forgeries (OCB; 256 GiB for CCM, 512 GiB for GCM-SIV and SIV) disabled
  sealing for good. Seals now count against the confidentiality bound alone,
  which has no forgery term; failed opens can only stop opens.
- `PaddedBlockEncryptingKey` appended the padding before encrypting, so a
  `Vec` that grew to take it freed a copy of the plaintext without wiping
  it. It now encrypts the whole blocks in place and appends only ciphertext.
- Streaming CBC and ECB decryption branched on the unpadded length, which
  `ct-audit` flags once it covers the streaming API. No leak: only after the
  padding is found valid, when the caller gets that length anyway. It is now
  declassified there, as `tools/declassify.allow` records.
- XTS accepted `2^20` whole blocks and a partial one; SP 800-38E §4 caps a
  data unit at `2^20` blocks, the partial one included, now enforced.
- The `aead` docs said an open refused before decrypting leaves its buffer
  as it was. An `open_within` from a nonzero offset, refused for its tag's
  length or a usage limit, has already moved the ciphertext to the front;
  the docs now say so.
- Stack wipes were sized on CPUs without AVX-512. On Sapphire Rapids the
  VAES and VPCLMULQDQ 512-bit kernels reach deeper, and AES-GCM (4.2 KiB),
  AES-GCM-SIV (5.9 KiB) and GMAC (3.9 KiB) left less than the stated margin
  under their wipes. GMAC was 128 bytes from leaving frames unwiped. AES
  modes and GMAC now wipe 7 KiB, and AES-GCM-SIV 9 KiB.
- SECURITY.md listed 28 KiB for classical private-key wipes; they are 32 KiB.

### Changed

- `scripts/ct.sh` audits `x86-64-v4`, `sapphirerapids` and `znver5` machine
  code with asm-audit, and skips Valgrind (which has no AVX-512) for any
  build that enables AVX-512. Before, its `native` configuration died with
  `SIGILL` on an AVX-512 host.
- `tools/asm-audit.py` accepts the AVX-512 instructions in Intel's DOIT
  table that LLVM emits (mask instructions, EVEX compares and mask tests,
  two-table permutes, down-converts, masked blends, IFMA, GFNI, VBMI2
  shifts) and, as reviewed exceptions, VBMI byte permutes, `VPCMPD`, `VMOVW`, `BEXTR`
  and SSE4a's `EXTRQ` and `INSERTQ`.
- `tools/asm-audit.py` follows pointers spilled to the red zone (below
  `rsp`, in leaf functions), as LLVM does with CFB1's jump table on AES's
  tier at `target-cpu=native`.
- Tests: the fused-kernel test covers AES-192, and `ct-audit` OFB, CFB8,
  CFB1 and the streaming API (all but ECB, which shares CBC's code). The
  `aes` fuzz target tries every nonce length RustCrypto takes for OCB (6 to
  15 bytes) and SIV (1 to 16), and a new `aes_modes` target checks XTS
  against a reference, streaming against one-shot encryption, and KW and
  KWP against aws-lc-rs.
- SECURITY.md: DOITM is a precondition of Intel's DOIT guarantees on Ice
  Lake and later, which no library can set; ML-DSA and SLH-DSA, like
  Ed25519, sign deterministically if the RNG fails.
- Short SHA-1 and SHA-2 hashes, and so HMAC, HKDF and PBKDF2, are faster.
  The AVX2 kernels no longer fill and wipe the second block's schedule when
  given a lone block, the final padding is compressed in one call (two
  blocks as a pair), and HMAC copies only the hash state it finishes, not
  the whole `digest::Context`. On a Coffee Lake (AVX2, no SHA-NI), cycles
  per PBKDF2 iteration drop 9% with HMAC-SHA256 and 13% with HMAC-SHA512,
  and a 64-byte SHA-512 6%.

## [0.3.0] - 2026-11-05

### Added

- `siphash`: SipHash-2-4, with `Key`, `sign` and `verify`, as I2P's NTCP2 and
  obfs4 use it to mask frame lengths.
- `elligator2`: `map` and `inverse` between X25519 public keys and
  random-looking 32-byte representatives, as RFC 9380 §6.7.1 maps and the
  Elligator paper inverts. Matches Monocypher's vectors and I2P's
  ECIES-X25519 encoding. `KeyPair::generate` adds a random component of
  order 8 to the public key, so representatives look random even over many
  handshakes, which keys from `agreement` (prime-order subgroup only) do
  not. Peers agree on the same secret; Java I2P and i2pd accept such keys.
- `signature::Red25519KeyPair`: I2P's `RedDSA_SHA512_Ed25519` (signature
  type 11), as its encrypted `LeaseSet2` specification and its routers
  define it. Keys from a random scalar, a raw scalar or an Ed25519 seed;
  `blind` and `blind_public_key` for `BLIND_PRIVKEY` and `BLIND_PUBKEY`.
  The nonce hashes 80 random bytes and the private scalar, so it stays
  secret if the RNG fails. Signatures verify with `signature::ED25519`. The
  separate "Red25519" specification page, which hashes with a domain prefix
  and the message length, is not implemented: no router does.
- `signature::RSA_PKCS1_2048_8192_SHA256_RAW_DIGEST`, `_SHA384_RAW_DIGEST`
  and `_SHA512_RAW_DIGEST`: PKCS#1 v1.5 verification over the bare digest,
  without `DigestInfo`, for I2P's su3 signature types `RSA_SHA256_2048`,
  `RSA_SHA384_3072` and `RSA_SHA512_4096` (Java's `NONEwithRSA`), which the
  standard `RSA_PKCS1_*` parameters reject.
- Monocypher's Elligator 2 vectors, pinned in `tools/vendor.sh`.

### Changed

- **Breaking:** `cpu::backends()` returns an iterator, not a fixed-size
  array, so new backends no longer change its type.
- Poly1305 absorbs four blocks at once in AVX2 registers, in 26-bit limbs,
  for runs of 16 blocks or more; the powers of `r` still come from
  fiat-crypto. `cpu::poly1305()` reports it, and `cpu::backends()` lists
  it.
- Poly1305 loads each block as two words, not byte by byte, and wipes no
  copy of it per block.
- ChaCha20 XORs each keystream group from the vector registers straight
  into the data, and splats the state into lanes once per call, not once
  per group. Only a short last group goes through a buffer, which is
  wiped. Under AVX2 and AVX-512 the four-block tail uses VEX encodings.
- ChaCha20-Poly1305 and XChaCha20-Poly1305 take the Poly1305 key from the
  same four-block batch as the first three message blocks, not from a
  block computed on its own.
- `glomar` and `glomar-rustls` take their version from the workspace, so
  both release under one number.

### Fixed

- The README's drop-in snippet asks for `glomar` 0.2, not 0.1.
- `field::pow` (Ed448, X448 and the Weierstrass curves) shifts with
  `wrapping_shr`. With overflow checks on, a panic path survived for the
  4-bit windows that 0.2.0 introduced, and `panic-audit` failed to link.

### Security

- A dropped HMAC-SHA1 `hmac::Key` or `hmac::Context` no longer leaves
  key-derived bytes behind. Hash states smaller than SHA3-224's left the rest
  of `digest::Context` uninitialised, so each move filled it with stale stack,
  such as SHA-1 schedule words of `K ⊕ ipad`, and `Drop` never wiped it. Every
  digest and KMAC state now fills its whole size with initialised bytes, with
  no padding, and a Miri test checks it. SHA-512 now counts message bytes in
  a `u64`, so it no longer aligns the state to 16 bytes.

## [0.2.0] - 2026-11-04

### Added

- `digest::KECCAK224`, `KECCAK384` and `KECCAK512` with their `_OUTPUT_LEN`
  constants, next to `KECCAK256`.
- HPKE `Kem::DhKemSecp256k1`, `DHKEM(secp256k1, HKDF-SHA256)` (0x0016,
  draft-wahby-cfrg-hpke-kem-secp256k1-01). glomar-rustls offers it through
  `ALL_SUPPORTED_SUITES`.
- The RSA bench also measures RustCrypto's `rsa`.
- `glomar::with_scrubbed_stack` loads a long-lived key so that no copy of it is
  left on the stack.
- A residue test (`src/platform/stack/tests.rs`) runs every public call that
  handles a secret, on x86-64 and AArch64. It fails if a call reaches deeper
  than its stack wipe allows with a margin, whatever its bytes hold, if any
  call site in `src/` goes without a case, or if a key, AES round keys, a
  derived key, HMAC's padded-key states or plaintext is left in dead stack or
  the vector registers. It replaces `tests/stack_residue.rs`, which matched
  known secrets only and so missed overflows.

### Changed

- P-256, P-384, P-521 and secp256k1 are faster. `[k]G` (key
  generation, signing, the ECDH public key) uses a four-tooth comb, so it
  needs a quarter of the doublings. Its 16 entries are built and blinded on
  each call, like the variable-base table, so there is no static table for a
  TEE.fail observer to tabulate. Verification interleaves width-5 NAFs and
  accepts `x = r` without an inversion. Fermat inversion and square roots, in
  Ed448 and X448 too, use 4-bit windows of the public exponent, which cuts
  P-521's field inversion from about 520 multiplications to about 145.
- The X25519 and X448 ladder swap is unrolled word by word. At opt-level
  `s`, LLVM kept the loop's counter branch inside the kernel, which failed
  asm-audit's straight-line rule.
- RSA is faster: verification about 1.9x and signing about 1.4x at 2048
  bits. Montgomery products scan by column, with a dedicated
  squaring; `R^2 mod n` comes from one constant-time long division instead of
  squarings; an odd public exponent's last product leaves Montgomery form
  directly; and the blinding inverse uses Pornin's optimized binary GCD (31
  steps per pass over the full numbers instead of one). All of it stays
  constant time. The RSA key-call stack wipe grew to 136 KiB.
- `tools/panic-audit` imports `RsaPssSaltLength`, which it uses.
- The classical private-key stack wipe grew to 32 KiB: P-521 signing reached
  past its margin.
- The X25519/X448 ladder counts rounds over a bounded range, so overflow
  checks leave no panic path in it.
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
- Every symmetric operation (seal, open, encrypt, decrypt, MAC, KDF output) now
  wipes its stack and registers when it returns: 4 KiB for a context step,
  Poly1305, GMAC and key wrapping, 5 KiB for AES modes, 8 KiB for HMAC, KMAC,
  ChaCha20, GCM-SIV and XTS, 9 KiB for ChaCha20-Poly1305 and HKDF output, and
  24 KiB for key setup and random bytes. Short messages pay most for this.
- `Nonce::from(&[u8; 16])` keeps all 16 bytes. `aws-lc-rs` drops the last 4,
  so a counter there repeated GCM nonces; GCM now refuses the 16-byte nonce.
- GMAC keys enforce AES-GCM's usage limit: `gmac::sign` fails once a key has
  authenticated `2^36` blocks. `aws-lc-rs` has no limit.
- An open refused before decrypting (a length, nonce, tag length or usage
  limit) leaves the buffer untouched, as a refused seal does, instead of
  zeroing it.
- `tools/asm-audit.py` accepts `VZEROALL` and `KXORW` only in the register
  wipe.
- `scripts/check.sh` checks panic-audit's coverage with
  `tools/panic-coverage.py`, by definition path and trait arguments, instead
  of grepping for names (35 `new` functions counted as one). It needs a
  nightly toolchain for rustdoc's JSON. Every panic-audit configuration also
  runs with overflow checks on.
- `scripts/ct.sh` fails when a `declassify` call site is added or removed until
  `tools/declassify.allow` is updated. It also runs Valgrind on a debug build
  (opt-level 0, overflow checks and debug assertions on), and runs on AArch64,
  where it skips asm-audit.
- `tools/ct-audit` runs AEADs, ciphers, ChaCha20, Poly1305, CMAC and GMAC on
  lengths around block boundaries, and opens a forged tag for every AEAD.

### Security

- Hardening against bus interposers on deterministic memory encryption
  (TEE.fail on SEV-SNP and TDX). Such an interposer sees, for each memory
  access, whether a 16-byte block repeats what that address held before.
  Constant-time code that rewrites a value unchanged, or spills a
  low-entropy intermediate, leaks secrets this way. The fixes below were
  checked against a single-step trace of every load and store, comparing
  runs with different secrets.
  - X25519 and X448: the ladder's conditional swap rewrote both points in
    place, unchanged when the swap bit was 0. The previous scalar bit was
    also kept across `ladder_step` and spilled every round. The swap now
    stores `(-X : -Z)`, which is the same point and gives the same ladder
    step. It is computed so that no intermediate is zero for one bit only
    (mask swaps spill `d & mask`). Each round's bit is recomputed from the
    scalar and blinded with a value that never repeats. The ladder also
    starts from coordinates scaled by the clamped scalar (Coron), so an
    observer cannot predict intermediates from the public u-coordinate.
  - ECDSA, ECDH and Ed448 scale their per-call `[0..15]P` table by the
    secret scalar. Before, signing with the same `[i]G` bytes every time let
    collisions between signatures be solved for the nonces.
  - RSA's fixed-window `select` rewrote its in-memory accumulator once per
    table entry, unchanged until the matching one. That leaked every digit
    of `dp` and `dq` in one private operation. Each word is now gathered in a
    register and stored once.
- Overflow checks no longer put branches on secrets. The vendored fiat-crypto
  arithmetic is rewritten to `wrapping_*` operations by `tools/fiat-wrap.py`
  (equal on every input, as fiat proves none overflows; byte-identical machine
  code at opt-level 3). With `overflow-checks = true`, the original code had
  95 conditional branches in the straight-line kernels and over 1000
  secret-dependent jumps under Valgrind; `scripts/ct.sh` now audits that
  build.
- Panic freedom is now proven with overflow checks on too, so the requirement
  to keep them off is gone. About 30 loops counted public lengths with
  `enumerate`, `step_by` or open ranges, and a few RSA shifts had a variable
  amount; each kept an overflow branch the optimiser couldn't remove. They are
  bounded ranges and masked shifts now. None could overflow.
- KWP unwrap no longer branches on the unwrapped length in debug builds: the
  padding mask's shift had an overflow check. Found by the new debug-build
  Valgrind run.
- `tools/panic-audit` now calls every public function and trait-impl method.
  About 250 were never called, among them `Drop` and `TryFrom` impls, every
  `Debug` impl, `cmac::sign`, `poly1305::verify`, `Ed25519KeyPair::generate`
  and `cpu::aes()`. None turned out to panic.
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
- AES-GCM seal and open of 128 bytes or more left the AES key's round keys in
  dead stack on AES-NI and VAES, spilled by the stitched kernel itself; a dump
  of dead stack gave back the whole AES-128 key. Every symmetric operation now
  wipes its stack: CCM, OCB, SIV, GCM-SIV and the `cipher` modes left round
  keys or per-nonce keys too, CMAC and key wrap whole key schedules, OpenSSH
  ChaCha20-Poly1305 its key, HKDF its output, and `rand::fill` its output.
- Vector registers are zeroed after every call that wipes its stack. They
  kept round keys, ML-KEM seeds, ECDSA scalars, shared secrets and plaintext
  after almost every call.
- `hmac::Key::new` and `generate`, HKDF's `Salt` and `Prk` constructors,
  QUIC header-protection keys, `UnboundCipherKey::from(Okm)`, TLS record,
  randomized-nonce and bound AEAD keys, OpenSSH and Poly1305 keys and
  `Drbg::with_personalization` wipe their stack too. HMAC's padded-key state
  is as good as the key.
- KMACXOF's output reader wipes after each squeeze: Keccak-f is invertible, so
  its state and the message give back the keyed state.
- Wipes now cover each call's whole stack. X25519 and P-521 ECDH, P-521 ECDSA
  key loading and signing, Ed448 signing, RSA key loading, generation and
  private-key operations, ML-KEM, hybrid KEM, ML-DSA and SLH-DSA, HPKE setup,
  `Drbg::with_personalization`, PBKDF2, KBKDF and SSKDF reached up to 58 KiB
  past their wipe, leaving whatever they spilled there.
- The wipe starts at the calling frame. It ran from a function of its own,
  whose frame sat over the top of the call's, so bytes there that frame left
  unwritten were not wiped.
- AVX-512's mask registers and the caller-saved general-purpose registers are
  zeroed with the vector registers.
- Ed25519 and Ed448 signing reads the public key from a fixed-size copy, so it
  can never fall back to an all-zero key. Signing one message under two public
  keys leaks the secret scalar. This was unreachable before, but only because
  the key's length was checked at construction.
- Field encoding fails on a short output buffer instead of writing nothing
  (P-256/P-384 and the other fiat fields) or a partial prefix (P-521, Curve448).
  ECDH, ECDSA signing and SEC 1 point encoding return an error in that case
  instead of an all-zero or truncated value. No caller passed a short buffer.

### Fixed

- Opening an input too long for the algorithm no longer writes over the whole
  buffer before refusing it.
- One-shot AES-CFB128 decryption returned wrong bytes for the last partial
  segment of any message not a whole number of blocks.
- `poly1305::Context::with_key` sets `PSTATE.DIT` while it loads the key.
- The `aead` docs no longer say that GCM refuses opens past its data limit.
- secp256k1 ECDSA is no longer listed as missing from `aws-lc-rs`.

## [0.1.0] - 2026-11-02

Initial release of `glomar` and `glomar-rustls`.
