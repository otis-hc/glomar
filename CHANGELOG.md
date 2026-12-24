# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Pre-1.0, a minor bump (`0.x`) is where breaking changes land; patch releases stay
compatible.

## [Unreleased]

### Added

- `glomar-pgp` checks a certificate against a trusted fingerprint and
  time with `SignedPublicKey::validate_at`. Select a primary key or subkey
  by `KeyUsage`. Decryption and key unlocks accept per-call Argon2 limits.
  `Message::as_data_vec_with_limit` bounds plaintext output.
- `glomar-pgp` writes what LibrePGP and GnuPG read, not only the reverse:
  - v5 keys (`KeyVersion::V5`) and their signatures, with `Ed448Legacy`.
  - Kyber subkeys, ML-KEM-768 or -1024 with ECDH over eight curves
    (`KeyType::Kyber768`, `Kyber1024`), under v4 or v5 primaries. Opens
    GnuPG's five sample messages.
  - The OCB Encrypted Data packet with v5 SKESKs (`MessageBuilder::gnupg_ocb`).
    `feature_librepgp` announces it in generated keys, off by default.
- `glomar-pgp` edits certificates: `SignedSecretKey::add_subkey`,
  `add_user_id`, `set_expiration`, `set_subkey_expiration`, `revoke`,
  `revoke_subkey`, `revoke_user_id` and, for a revocation certificate to
  store, `revocation`. The key builders take an `expiration`.
- `glomar-pgp` pads SEIPDv2 messages with `MessageBuilder::padding` (RFC 9580
  §5.14), and makes and verifies standalone, timestamp and third-party
  confirmation signatures (`sign_standalone`, `sign_confirmation`).
- `agreement::agree_point` gives the whole ECDH point, for protocols that
  hash more than its x-coordinate.
- `signature`: UOV, the specification v3.0 (NIST additional signatures,
  round 3), ahead of any standard: uov-Ip, uov-Is, uov-III and uov-V
  (`UOV_IP` to `UOV_V`, `UovKeyPair`), in the `pkc+skc` variant. Matches
  liboqs's published hashes of all 100 KAT entries per set. The private
  key is the 32-byte seed. Public keys take 46 to 447 KB, so key
  generation writes them to the caller's buffer and the key pair keeps
  only the seed. Field arithmetic has SSSE3, AVX2 and Advanced SIMD
  tiers.
- The GOST standards Russia uses now, through the existing modules. Each
  algorithm has SSSE3, AVX2 and Advanced SIMD code besides the portable;
  Streebog and Kuznyechik also GFNI with AVX-512 VBMI, and Magma AVX-512
  VBMI. Short calls, as CMAC and MGM make, take a path of their own.
  - `digest`: Streebog, GOST R 34.11-2012 (`STREEBOG_256`, `STREEBOG_512`),
    also in `hmac`, `hkdf`, `pbkdf2` and, as `P_STREEBOG_*`, `tls_prf`.
  - `aead`: Kuznyechik and Magma in MGM, RFC 9058 (`KUZNYECHIK_MGM`,
    `KUZNYECHIK_MGM_TAGLEN96`, `MAGMA_MGM`). Nonces are the block's length
    with the top bit clear. A Magma key stops after 8 MiB.
  - `cipher` and `cmac`: `KUZNYECHIK` and `MAGMA` (GOST R 34.12-2015) in
    GOST R 34.13-2015's modes.
  - `signature`: GOST R 34.10-2012 on the seven curves RFC 9215 and
    RFC 9367 name (`GostKeyPair`), with hedged nonces.
  - `agreement`: ECDH on those curves (`ECDH_GC256A` to `ECDH_GC512C`),
    with PKCS#8 (RFC 9548) and SPKI keys.
  - `gost`, a new module: VKO, KEG, `KDF_GOSTR3411_2012_256` and
    `KDF_TREE`, TLS's per-record key tree, `KExp15` key wrap and CTR-ACPKM.
    `KDF_TREE` encodes the output bit length in up to 64 bits even on
    32-bit targets.
  - Left out: GOST 28147-89, GOST R 34.11-94 and GOST R 34.10-2001,
    withdrawn.
- `glomar-rustls`: RFC 9367's TLS 1.3 suites
  (`TLS13_GOSTR341112_256_WITH_KUZNYECHIK_MGM_L`, `_S`, `_MAGMA_MGM_L`,
  `_S`), key exchange groups `GC256A` to `GC512C`, and GOST certificates
  and signing keys. None is on by default. TLS 1.2's (RFC 9189) do not fit
  rustls.
- The 128-bit block ciphers in more modes, where a standard or wide use
  pairs them:
  - `aead`: Camellia-128, -192 and -256 in OCB, EAX and GCM, and Twofish
    with a 256-bit key in all three (`CAMELLIA_*_OCB`, `CAMELLIA_*_EAX`,
    `CAMELLIA_192_GCM`, `TWOFISH_256_GCM`, `_OCB`, `_EAX`), as OpenPGP
    (RFC 9580 §5.13) allows. Camellia in CCM (RFC 5528, RFC 5529) with
    16-, 12- and 8-byte tags (`CAMELLIA_*_CCM`, `_CCM_12`, `_CCM_8`),
    taking nonces of 7 to 13 bytes: ESP's are 11.
  - `cipher`: XTS with SM4, Camellia and Twofish (`SM4_XTS`,
    `CAMELLIA_128_XTS`, `CAMELLIA_256_XTS`, `TWOFISH_128_XTS`,
    `TWOFISH_256_XTS`), as IEEE 1619 defines it. XTS-SM4 is the IEEE
    variant Linux uses, not GB/T 17964-2021's.
  - `cmac`: CMAC with SM4, ARIA, SEED, Camellia and Twofish.
  - `key_wrap`: Camellia key wrap (RFC 3657) through `CamelliaKek`; KW
    only, as no standard defines KWP with Camellia.
- `glomar-pgp` encrypts and decrypts SEIPDv2, GnuPG's OCB packets and AEAD
  secret keys with Camellia and Twofish in OCB, EAX and GCM. rPGP takes
  only AES; before, glomar-pgp also took Camellia-128 and -256 in GCM.
- `scripts/wasm.sh` lints every WebAssembly target (`wasm32-wasip1`,
  `wasm32-wasip2`, `wasm32-unknown-unknown` with `wasm-js`,
  `wasm32v1-none`) and runs the core tests on `wasm32-wasip1` under Node's
  WASI: every test on the default 1 MiB shadow stack, and the
  stack-residue test against the shadow stack in a release build.
- `wasm-simd` feature: `ChaCha20`, `XChaCha20`, `XSalsa20` and Poly1305 in
  WebAssembly SIMD128, four `ChaCha20` blocks or two Poly1305 blocks at a
  time. Built in by the feature or by `-C target-feature=+simd128`; an
  engine without SIMD128 rejects the module. In Node 26, `ChaCha20` runs
  3.4 times and Poly1305 2 times as fast on 64 KiB.
- SHA-256 and SHA-512 have an SSSE3 tier, and SHA-1 one on x86-64: for
  x86 without SHA-NI or AVX2, the message schedule four or two words per
  128-bit register. On 32-bit x86, SHA-512's rounds run in vector registers
  too. In cycles per byte on 16 KiB (i7-8750H): on x86-64, SHA-1 takes 23%
  fewer, SHA-256 28% and SHA-512 15%; on 32-bit x86, SHA-256 18% and
  SHA-512 32%. SLH-DSA's batched hashing keeps SSE2's four lanes, which beat
  these tiers.
- ML-DSA has SSE4.1 (x86 without AVX2) and Advanced SIMD (`AArch64`)
  tiers: the NTT, its inverse, the inner product and `Decompose` on rows of
  four coefficients, one layout for both. With SSE4.1, ML-DSA-65 signs in
  28% fewer cycles on x86-64 and 32% fewer on 32-bit x86 (i7-8750H).

### Changed

- **Breaking:** `glomar-pgp` now requires the `legacy` feature for DSA,
  ElGamal encryption, RSA verification below 2048 bits or with legacy
  hashes, and encryption with IDEA, Triple DES, CAST5 or unauthenticated
  SED. V4 key generation requires a primary User ID even when the version
  is implicit. Subkeys must match the primary version, except LibrePGP v5
  subkeys of a v4 key.
- **Breaking:** `glomar-pgp` single-object armor readers now require a
  matching footer and honor `DearmorOptions::enable_crc24_check` even
  when the first object ends before the checksum. Supply a complete
  armor block. Cleartext signatures reject `none` and `private10` in
  `Hash` headers (RFC 9580 §6.2.2.3).
- **Breaking:** `glomar-pgp`'s `KeyType`, `PublicParams`, `PlainSecretParams`
  and `PkeskBytes` have Kyber variants. Add an arm to exhaustive matches.
- `glomar-pgp` generates keys that prefer SHA-512, SHA-384 and SHA-256. The
  list was empty, for which GnuPG signs messages to the key with SHA-1;
  `glomar-pgp` then refuses the signature.
- `glomar-pgp` generates keys advertising SEIPDv2 and AES-256 with OCB
  by default. Armor omits CRC-24 by default.
- The workspace uses `cpu-dispatch` 0.2.1 to share one version with
  `glomar-pgp`'s encoding and compression dependencies.
- `glomar-pgp` uses `base64-turbo` for ASCII armor and CRC-24 encoding.
  It streams fixed-length packet bodies directly and reuses
  buffers for partial packets and ASCII armor. Large chunk settings no
  longer require allocating a full chunk for a short stream.

- `glomar-pgp` encrypts and decrypts messages in one reused buffer per
  stream instead of several per chunk. On 8 MiB, SEIPDv2 with AES-256-GCM
  takes 7-39% less time and SEIPDv1 5-10%; a 300-byte SEIPDv1 message
  takes 56% less, and allocates 38 KB instead of 199 KB.
- `glomar-pgp` normalizes line endings by line and computes the armor
  CRC-24 four octets at a time, still without table lookups. Armoring and
  cleartext signing take about 60% less time, text signatures about 35%.
- `glomar-pgp` reuses a bounded buffer for text signatures and writes
  partial packet headers without a heap allocation per chunk.
- `glomar-ssh` channel writers allocate a future only when they have to
  wait for window or queue room.

- WebAssembly SIMD128 uses the same full-block loads for Poly1305,
  ChaCha20 and Salsa20. Both stream ciphers skip scalar setup when
  the vector loop consumes the entire input.

- `glomar-ssh` scans fragmented version banners once and tracks queued
  message bytes incrementally for slow channel readers.
- On WebAssembly, Argon2, software POLYVAL and GHASH, and DES use 64-bit
  multiplies and rotations, which engines run natively, in place of the
  32-bit targets' constant-time substitutes, which promise nothing there.
  In Node 26, Argon2 runs 2.1 times as fast and software AES-256-GCM 23%
  faster.
- `glomar-pgp` derives keys from iterated S2Ks faster: 26–32% less time for
  SHA-256 and SHA-1 with an 8-octet passphrase and the count 65,536 to
  16,777,216, 37–43% for SHA-512, and 13–23% with 64 octets (i7-8750H).
- `glomar-pgp` generates RSA keys of 3072, 4096 or 8192 bits (RFC 9580
  §12.4). Existing 2048-bit keys still work. Standard MPIs with incorrect
  bit counts now fail to parse, including in legacy packets.
- `cpu-dispatch` moves to 0.2 (was pinned to exactly 0.1.5). It is now an
  ordinary dependency on every target with SSE2 or Advanced SIMD, since 0.2
  compiles its SSE and NEON parts out of soft-float targets itself; elsewhere,
  WebAssembly included, glomar has no tier to detect and drops it. The `std` feature turns on
  `cpu-dispatch/std`, so AArch64 on Windows, Apple systems, FreeBSD and
  OpenBSD detects AES, PMULL, SHA and the other extensions at runtime
  instead of getting only the target's own features. On AArch64 UEFI,
  detection now gets only the target's own features until the program
  calls `cpu_dispatch::detect_bare_metal`.
- The READMEs use the standard license wording. The license itself is unchanged.

### Fixed

- `glomar-pgp` cleartext signatures verify in GnuPG: the `Hash` header names
  the digest in upper case (RFC 9580 §9.5). GnuPG refused `sha256`.
- `glomar-pgp` generates legacy Curve25519 ECDH secrets clamped, as RFC 9580
  §5.5.5.6.1.1 requires.
- `glomar-pgp` skips session key packets with an unsupported algorithm or
  mode, and marker, padding and private packets between them, instead of
  refusing the message.
- `glomar-pgp` refuses a v6 PKESK to either ElGamal key type, a signature
  config of another type than the binding it signs, and, before any output
  instead of at the end, a digest too short for Ed25519, Ed448 or a
  post-quantum key.
- `glomar-pgp` hashes no data for standalone and timestamp signatures
  (RFC 9580 §5.2.1.3) in `hash_data_to_sign`, not one octet.
- `glomar-pgp` retries interrupted reads at packet boundaries and while
  collecting messages. Signed messages could repeat a buffer of data
  after an interruption.
- `glomar-pgp` preserves a final lone carriage return in cleartext
  signatures and dash-escapes lines starting with `From ` (RFC 9580 §7).
- `glomar-pgp` uses partial lengths when the literal packet header
  pushes a file's body past the four-octet length limit.
- `glomar-pgp` refuses to switch to decompression after reading raw
  compressed data. A failed end-of-stream check discards the last batch
  of decompressed bytes.
- `glomar-pgp` replaces an output file only after writing the complete
  message, including when the source and destination are the same file.
  On Unix the replacement is private to the owner.
- `glomar-pgp` uses current self-signatures when copying identities,
  preferences and key lifetimes. Password changes update packet lengths.
  Key builders honor the selected packet header format.
- `glomar-pgp` writes literal data for `Uncompressed` and omits prohibited
  armor checksums and v6 cleartext hash headers.
- `cmac::Context::sign` and `verify` wipe the context they consume. Its
  expanded key stayed in the caller's stack frame.
- `glomar-pgp` keeps failing once SEIPDv1 decryption has failed. Reading
  on after an error could return unauthenticated plaintext, or a clean
  end of data.
- `glomar-pgp` no longer loses plaintext when a source being encrypted to
  SEIPDv2 returns `ErrorKind::Interrupted`.
- `PacketParser` stops after refusing a packet's length. It went on to
  parse that packet's body as packets.
- `glomar-pgp` bounds cleartext lines while reading, requires at least
  one text signature and checks the signature delimiter. Armor writers
  reject multiline headers and omit the total for open-ended multipart
  messages. Base64 decoding rejects incomplete padding and nonzero pad
  bits. Owned packet parsing recognizes clean EOF, and zero-width line
  writers return an error.

- The randomized Salsa20 test no longer overflows its starting counter
  calculation on empty messages.

- `glomar-ssh` caps pending channel writes and held messages at 64 MiB
  per connection and limits unanswered global requests to 1024. One-byte
  receive windows refill again, and draining a reader no longer schedules
  duplicate window adjustments or discards send errors. Appending to a
  blocked channel skips redundant window checks.
- `glomar-ssh` preserves unread data across short reads when a channel
  reader is dropped and recreated. Only consumed bytes release window
  credit, and zero-length reads leave queued messages untouched.
- `glomar-pgp` checks v6 one-pass signature salts and signer fingerprints,
  and rejects unknown critical experimental signature subpackets.
- `glomar-pgp` rejects weak or unsalted S2Ks for new secret key protection,
  Argon2 with CFB, legacy protection on v6 keys, and trailing bytes in v6
  S2K fields or decrypted key material. Temporary secret key buffers are
  wiped on encryption errors.
- `glomar-pgp` secp256k1 ECDSA signatures use the low `s` (BIP 62):
  rPGP, through the `k256` crate, rejected about half of them.
- `glomar-pgp` generates X25519 and X448 secrets already clamped
  (RFC 7748 §5); the keys are unchanged. rPGP rejected most new v4 X448
  keys with a checksum error, since it clamps before checking.
- Big-endian AArch64 (`aarch64_be-*`) no longer runs the NEON tiers, which
  assume little-endian lanes: SHA-256 with Arm SHA-2 returned a wrong
  digest under `qemu-aarch64_be`. It runs the portable code instead, as
  s2n-bignum's assembly already required little-endian.
- Soft-float AArch64 (`aarch64-unknown-none-softfloat`) builds: the NEON
  code compiles only where `target_feature = "neon"` is enabled, and the
  vector-register wipe does nothing on targets without FP or SIMD
  registers. `scripts/cross.sh` checks the target.
- The stack wipe on targets without `asm!` (WebAssembly, PowerPC, MIPS,
  SPARC) no longer zeroes its region twice: a `memset` ran before the
  volatile stores.
- On Apple platforms a barrier (`DSB NSH; ISB`) follows setting
  `PSTATE.DIT`. Without one the CPU may start an operation on secrets
  before data-independent timing is on.
- `cpu`: the docs name every platform with runtime detection. With `std`,
  AArch64 Windows, Apple platforms, FreeBSD and OpenBSD have had it since
  the move to cpu-dispatch 0.2.
- Gates: `panic-scan` follows function pointers in public statics
  (`Algorithm` tables) and calls into another codegen unit's copy of a
  generic function; a panic behind either passed. `asm-audit` rejects a
  jump table with a proven entry outside its function.

## [0.6.0] - 2026-12-15

### Added

- ARIA (RFC 5794) and SEED (RFC 4269): `cipher::ARIA_128`, `ARIA_192`,
  `ARIA_256` and `SEED` in every mode but XTS; `aead::ARIA_128_GCM`,
  `ARIA_256_GCM` (RFC 6209, 8269), `SEED_GCM` and `SEED_CCM` (RFC 5669);
  `tls_cbc::ARIA_128_CBC_SHA256`, `ARIA_256_CBC_SHA384` and `SEED_CBC_SHA`
  (RFC 6209, 4162). Their S-boxes are AES's between affine maps, so no
  tables: ARIA byte-sliced in 64, 32 or 16 blocks, SEED in 16, 8 or 4, on
  GFNI (AVX-512, AVX2), VAES, AES-NI + AVX2, AES-NI and Armv8 AES + NEON
  tiers, otherwise bitsliced through the AES circuit. Both ciphers' rounds
  update their state in place, and SEED's 512-bit kernel runs beside its
  256-bit rest, not under it: at opt-levels 1, `s` and `z`, which keep the
  rounds as calls, ARIA-GCM reached 7.7 KiB and SEED-GCM 8 KiB under a
  7 KiB stack wipe. `cpu::aria` and
  `cpu::seed` report the tier.
- `glomar-rustls`: the TLS 1.2 ARIA suites (`ECDHE_ECDSA`, `ECDHE_RSA` and
  `DHE_RSA` with `ARIA_128_GCM_SHA256`, `ARIA_256_GCM_SHA384`,
  `ARIA_128_CBC_SHA256` and `ARIA_256_CBC_SHA384`, RFC 6209) and
  `TLS_DHE_RSA_WITH_SEED_CBC_SHA` (RFC 4162), in `ALL_CIPHER_SUITES` after
  their Camellia counterparts. ARIA-GCM is tested against OpenSSL.
- `signature::PqdsaKeyPair::sign_with_context` and
  `PqdsaVerificationAlgorithm::verify_with_context`: ML-DSA and SLH-DSA
  under a context string of up to 255 bytes (FIPS 204 Algorithms 2 and 3,
  FIPS 205 Algorithms 22 and 24). Wycheproof's ML-DSA cases, contexts
  included, now run through them.
- `glomar-ssh`: the post-quantum composite keys `ssh-mldsa44-ed25519` and
  `ssh-mldsa87-p384` (draft-ietf-sshm-composite-sigs-01 over RFC 10073):
  ML-DSA and Ed25519 or ECDSA P-384 over one message representative, valid
  only if both are. Host and user keys, OpenSSH key files and the agent
  format, and `-cert` certificates (`ssh-mldsa44-ed25519-cert`). Both are in
  `Preferred::DEFAULT`, last, as OpenSSH 10.6 lists the first: a server
  adding a composite host key doesn't displace the one clients already
  know. PKCS#8 and `.ppk` don't define them, so they're refused there.
  Tested against RFC 10073's signatures, the draft's example keys, and
  OpenSSH 10.6p2 (`ssh-keygen` files and certificates, `ssh` and `sshd`).
  `ssh-mldsa87-p384` has no other implementation yet: only the vectors and
  our own handshakes check it.
- `vectors/composite-sigs`, from `tools/vendor.sh` through
  `tools/composite-vectors.py`.

### Changed

- `glomar-ssh`: key exchange is post-quantum only by default.
  `curve25519-sha256`, `curve448-sha512` and `ecdh-sha2-nistp256/384/521`
  move out of `Preferred::DEFAULT`; every OpenSSH since 9.0 offers
  `sntrup761x25519-sha512`. Add them to `Preferred::kex` for older peers.
- `glomar-rustls`: `DEFAULT_KX_GROUPS` drops plain `X25519`, `SECP256R1`
  and `X448`, following the NSA's December 2026 CNSA advisory, and now
  ends with P-521 then P-384. `ALL_KX_GROUPS` keeps all three; a server
  without a hybrid costs one `HelloRetryRequest`.
- `glomar-rustls`: rustls 0.23.48 → 0.23.49. A server picks the most
  secure group both sides support, post-quantum first, and accepts a
  second `ClientHello` that drops `pre_shared_key`. A client sends one
  post-quantum and one classical key share, but 0.23.49 counts
  `SECP384R1MLKEM1024` as classical, so the defaults send it beside
  `X25519MLKEM768`: a 3.1 KB `ClientHello` and an extra key generation
  per handshake until a rustls release carries the fix (rustls #3533).
  Groups rustls has no name for rank below P-384 on a server, so the
  draft-only hybrids in `ALL_KX_GROUPS` lose to plain P-384, P-521 and
  X448. `SECP384R1MLKEM1024` now uses rustls's named variant.
- READMEs and crate docs of all four crates rewritten for docs.rs and
  crates.io: short READMEs that link into the docs, and reference docs
  with one fact per bullet or table row. `glomar-rustls` lists TLS 1.2
  suites as a key exchange × cipher matrix; `glomar` documents platforms;
  `glomar-ssh` and `glomar-pgp` document their feature flags.
  `glomar-pgp`'s docs now list BZip2, which was already supported.
- ECDSA is faster on every Weierstrass curve, most on P-256, P-384 and P-521:
  - Verification on s2n-bignum runs `[u1]G + [u2]Q` as one variable-time
    Straus loop on its proven Jacobian addition and doubling, `G` from the
    comb's static entries, instead of a constant-time `[u2]Q` and a
    separate fiat `[u1]G`. Equal addends, where s2n-bignum's addition is
    not proven, are caught by their zero `Z` and doubled instead.
  - Every inversion `montgomery!` fields and scalars had by Fermat now runs
    the constant-time binary GCD DSA and RSA already use
    (`bignum::Modulus::invert`): ECDSA's `k^-1` and `s^-1` on every curve,
    and the field inversions of secp256k1, Brainpool and SM2.

  Cycles on an i7-8750H (sign / verify): P-256 93k → 78k / 174k → 112k,
  P-384 234k → 177k / 558k → 368k, P-521 529k → 310k / 903k → 613k.
  secp256k1 and brainpoolP384r1 sign 20% and 28% faster, key generation
  11% and 18%, verification and ECDH 5–7%.
- `bignum`: `equal` and the binary GCD's shift go through an optimiser
  barrier; LLVM vectorised them with masked loads and blends (not on
  Intel's DOIT list) once the curves' inversions shared them.
- Keccak on one state (SHA-3, SHAKE, cSHAKE, KMAC, `TurboSHAKE`, and the
  single hashes inside ML-KEM, ML-DSA and SLH-DSA) is faster. Each pair of
  rounds goes from one copy of the state to the other and back, a row at a
  time, and takes the next round's θ parities from χ's output, which LLVM
  keeps in registers rather than spilling. The x86 tier now needs BMI2 as
  well as BMI1, for RORX: `cpu` reports SHA-3 as "BMI1 + BMI2", and a CPU
  with BMI1 alone runs the portable code. Keccak-f\[1600\] on an
  i7-8750H: 1455 → 1195 cycles (BMI1 + BMI2), 1760 → 1605 (portable).
  SHA3-256 of 16 KiB is 17% faster, of 64 bytes 12%.
- ML-KEM: `SampleNTT` runs on AVX2, sixteen candidates per 24 bytes, the
  accepted ones packed by a shuffle looked up from their mask (public:
  `ρ`). Key generation is 7–10% faster, and parsing an encapsulation key
  then encapsulating 4–9%.
- ML-DSA: the AVX2 NTT and its inverse read and write the polynomial in
  place, instead of through a 1 KiB copy that LLVM moved and wiped with
  `memcpy`. Signing samples `ExpandMask`'s polynomials four nonces at a
  time across attempts, so ML-DSA-65's fifth no longer takes a 4-way Keccak
  group of its own. Verification is 3–9% faster, signing 2–5% (ML-DSA-65
  10%).
- RSA, DSA and finite-field DH: Montgomery multiplication modulo numbers of
  `16k` or `16k + 8` limbs (every RSA, DSA and FFDHE size from 1024 bits)
  runs a new kernel, `bignum::band`, on 64-bit targets. It does operand
  scanning over bands of 16 limbs and product scanning within a band. The
  triangles at each band's ends are unrolled, and squaring takes the cross
  products once where both factors come from the same limbs. x86-64 adds
  a BMI2 tier for MULX: `cpu` lists it as "RSA, DSA, DH". Sixteen-entry
  window lookups build their masks once per lookup rather than once per
  limb, and read each word through a compiler barrier: LLVM gathers the
  strided loads otherwise (VPGATHERDQ, or VPMASKMOVQ on AVX2). Cycles on 
  an i7-8750H (sign / verify): RSA-2048 3525k → 2401k /
  75k → 62k, RSA-3072 10.0M → 7.6M / 163k → 133k, RSA-4096 21.8M → 16.4M /
  272k → 232k. x86-64 code grows by about 53 KiB. 32-bit targets keep the
  column kernel, where the unrolled kernel would add 255 KiB.
- Key calls that take a hash or a block or two wipe 8 KiB of stack, not
  the 33 KiB other key calls now need: HMAC, KMAC, BLAKE2, SipHash, CMAC,
  AES key-wrap and QUIC header-protection keys, HKDF extract, the TLS PRF,
  Ed25519 expanded and Red25519 keys, key export (but KEM decapsulation
  keys, up to 3.2 KB moved by value, which keep 33 KiB), and calls that only move
  a key a deeper wiped call built (TLS record, randomized-nonce and OpenSSH
  keys, `BoundKey`, key generation wrappers). None of them peaks above
  5 KiB in any build the residue test runs. With a 2 KiB signal frame,
  `rep stosb` on an i7-8750H zeroes their 10 KiB in about 220 TSC cycles,
  where the 28 KiB they wiped before took 560 and the 35 KiB of other key
  calls takes 840 (past the 32 KiB L1).
- The residue test's peaks file (`GLOMAR_STACK_PEAKS`) names the wiped call
  each wipe ran inside, so wipes nested in another show.
- `cpu-dispatch` is pinned to exactly 0.1.5 (was `0.1`, locked at 0.1.3),
  so dependents resolve to the version the gates checked, and soft-float
  targets (`x86_64-unknown-none`, `*-uefi`) no longer get tokens for SSE
  kernels that could trap. A build whose other crates need a later 0.1
  release fails to resolve until glomar raises the pin.
- SLH-DSA's SHA-2 parameter sets hash eight tree nodes at once: F, H and
  PRF are one compression each from the shared prefix state, so they run
  as eight-lane SHA-256 and SHA-512 on AVX2 or SSE2 (SHA-NI or Arm SHA
  hosts compress lane by lane). The compressed address is built by one
  constant function. `cpu::sha2_lanes` reports the tier. Cycles on an
  i7-8750H: SHA2-128f keygen 2.63M → 0.66M, sign 60.4M → 15.8M, verify
  4.3M → 1.3M; SHA2-256f sign 207M → 59M. Each output word passes a
  compiler barrier: tuned for Skylake, LLVM read the lanes' digests as
  columns with VPGATHERDD, which is not in Intel's DOIT list.
- NTRU Prime's portable key generation runs the inversions' divsteps as
  the AVX2 tier does: Montgomery products mod q and masked arithmetic
  mod 3, with no division, which LLVM vectorises. sntrup761 keygen with
  CPU detection compiled out: 46.9M → 8.5M cycles.

### Fixed

- AES-GCM's fused kernels keep their counter blocks in place rather than
  return them by value. Built at opt-level `z` for VAES with AVX-512, an
  HPKE seal reached 32 bytes past its 7 KiB stack wipe; it now peaks at
  5.8 KiB.
- Twofish key setup on AVX-512 builds (`x86-64-v4`, Sapphire Rapids, Zen 5):
  LLVM ran the four `RS` products as vector lanes and reversed the `S`
  words with VINSERTF32X4 and VPERMPS, which are not in Intel's DOIT list.
  Both now pass a compiler barrier per word.
- ML-DSA signing's portable bound check centres coefficients through a
  compiler barrier. At opt-level `z` LLVM branched on each coefficient's
  sign, and on AVX-512 it compared them with VPCMPNLTD, which is not in
  Intel's DOIT list.
- ML-KEM's portable inner product, on builds for VNNI CPUs (Sapphire
  Rapids, Zen 5): LLVM fused its products into VPDPWSSD, which is not in
  Intel's DOIT list. They now pass a compiler barrier there; such CPUs run
  the AVX2 tier anyway.
- `ChaCha20` on AVX-512 runs inputs of at most eight blocks on the AVX2
  kernel directly. The 16-block kernel's 2 KiB frame no longer sits under
  them, so a short `ChaCha20-Poly1305` seal stays inside its stack wipe's
  margin.
- Streaming ciphers track output alignment within a block. On 32-bit
  targets, reaching 4 GiB of output could return an error after advancing
  the stream and writing the output.
- The AArch64 DIT test skips CPUs without DIT and checks that the caller's
  original setting is restored.
- `argon2::Params::block_count` returns `usize::MAX` when the memory's
  bytes, not only its block count, exceed what a slice can hold: on 32-bit
  targets `FIRST_RECOMMENDED`'s 2 GiB returned a count no slice can have.
- `kem::DecapsulationKey` docs: NTRU Prime keys serialize as the secret key,
  like ML-KEM's `dk`, so `seed_bytes` fails for them after `new` too.
- `digest::XofContext::algorithm` and `XofReader::algorithm` document that
  they report the SHAKE strength, the same for cSHAKE, `TurboSHAKE` and
  KMACXOF.
- Documented runtime DIT detection under `glomar_static_dispatch` and the
  atomic compare-and-exchange requirement for AEAD usage counters. Targets
  without 32-bit or 64-bit compare-and-exchange get a build diagnostic.
- `platform::ct::declassify` is a compiler barrier in every build, as it
  was only in audit builds: elsewhere it compiled to nothing, so LLVM could
  turn the masks behind a declassified value (a padding verdict, an
  unpadded length) back into branches in code the gates never saw.
- `PSTATE.DIT` is set by the stack scrub every operation on secrets runs
  in, rather than by hand at each call: SipHash, Threefish blocks and other
  scrubbed calls ran without it on AArch64. 67 hand-placed guards go.
- Gates:
  - `scripts/ct.sh`'s Valgrind runs check every tier, not only the best
    each family detects: ct-audit's optimised builds run every operation
    once per tier level (`audit::use_tier`). The SSSE3 tiers of ChaCha20,
    BLAKE2 and Twofish, SM4 on AES-NI, AES-NI without AVX, and the
    portable Poly1305 and BLAKE2 had never run under Valgrind.
  - The `unsafe`, `declassify` and `ct-coverage` allowlists name their
    sites (by item, by what is declassified, by function) instead of
    counting them per file, so swapping a reviewed site for a new one no
    longer passes. `tools/gate unsafe` replaces `check.sh`'s counts and
    counts `global_asm!`, which needs no `unsafe`, as a site; it found the
    old count of `asm/x86.rs` one too high, and three `declassify` lines
    holding two calls each. The AArch64 `ct-coverage` counts of four files
    were stale since 2026-12-10.
  - asm-audit accepts string instructions only at the widths Intel's DOIT
    table lists (no `rep stosq` or bare `stos`), with two reviewed
    exceptions: `rep movsq`, the listed `rep movsd` by qwords, which LLVM
    emits at opt-level `s` to copy 65 to 128 aligned bytes (that build
    failed the audit everywhere without it); and SSE2's scalar `movsd`, as
    the table's MOVSD is the string move. Listed forms are checked before
    reviewed ones, so `rep movsb` and its kin still count as listed. Its
    self-test runs whole disassembly lines, prefixes included.
  - panic-audit's opaque inputs no longer bound their length to 300 bytes,
    which let LLVM drop panics only longer inputs reach in generic and
    inlined code.
  - The residue test runs on 32-bit x86 too.
  - panic-audit calls every public function again: its coverage check
    failed on 24 it never called (`zeroize`, `hazmat::salsa::salsa20`, the
    PQ context API, four `cpu` reports, `aead::Algorithm::max_aad_len`).
- Two panic paths LLVM kept in some builds: `FrodoKEM` encapsulation's seed
  split (16 codegen units) and SHA-1 AVX2's schedule counter under
  `overflow-checks`.
- Two instructions outside Intel's DOIT list on AVX2 targets: POPCNT in
  ML-KEM's AVX2 `SampleNTT` (on public `ρ`; now a 256-entry table), and
  masked loads and stores (VPMASKMOVD) in NTRU Prime's portable sort,
  which the per-tier Valgrind runs now link (now kept scalar).
- AEGIS-128L and AEGIS-256 wipe 6 KiB on every tier, not 4: at opt-level
  `z`, AEGIS-256 on hardware AES left too little margin below 4 KiB.
- At opt-level 1, some calls used up to 98% of their stack wipe, short of
  the margin SECURITY.md promises (a quarter of the peak plus 1 KiB). Those
  depths grow: AES-NI AEADs and AEGIS-X2 5 → 6 KiB, other symmetric
  operations 8 → 9, XAES-256-GCM and AES-CBC-HMAC 12 → 14, key calls
  26 → 33, other `cipher` keys 36 → 43, NTRU Prime, HPKE setup and SLH-DSA
  signing 64 → 70, RSA, DSA, ElGamal and DHE keys 140 → 163, and RSA
  private-key operations 52 → 53.

## [0.5.0] - 2026-12-08

### Added

- `zeroize`: `Zeroize`, `Zeroable` and `Zeroizing`, a replacement for the
  `zeroize` crate's types. A slice is wiped by one `memset` and an `asm!`
  barrier. `Zeroizing` has no variable-time `PartialEq` and its `Debug`
  prints nothing. An `Option` is zeroed whole and left `None`. `Vec` and
  `String` are zeroed across their whole capacity.
- `zeroize::scrub_stack`: runs a closure, then wipes the stack below it to a
  depth you choose and the registers it may have left secrets in, as each
  glomar call does for its own frames.
- `tests/zeroize.rs`: checks through a global allocator that every block a
  wiped value frees is zero.
- An `alloc` feature (`std` implies it): `Zeroize` for `Vec`, `String` and
  `Box<[T]>` in `no_std` builds with an allocator.
- docs.rs builds with every feature and marks feature-gated items.
- `hazmat::salsa`: the `Salsa20` and `XSalsa20` stream ciphers and
  `HSalsa20`, for `NaCl`'s `crypto_secretbox`/`crypto_box` and protocols
  built on them, such as `DNSCrypt`. It runs on `ChaCha20`'s tiers: AVX-512 (16 blocks), AVX2 (8),
  SSSE3 (4) and Advanced SIMD (4), with a last single block in software.
  AVX2 is 4.9× and SSSE3 2.3× the software speed on 8 KiB.
- `hazmat::chacha::hchacha20`, public for the same `crypto_box`-style key
  derivation over `XChaCha20`.
- Poly1305: an Advanced SIMD tier on `AArch64`. From 28 blocks (448 bytes)
  up, two blocks run at once in 26-bit limbs, as on SSE2, under
  ChaCha20-Poly1305 too.
- `aead::XSALSA20_POLY1305`: `NaCl`'s `crypto_secretbox`, as in libsodium
  and `DNSCrypt`, and `aead::SALSA20_POLY1305`, the same construction over
  `Salsa20`. Neither takes associated data: a non-empty `Aad` fails.
  `NaCl` puts the tag before the ciphertext, so seal with
  `seal_in_place_separate_tag`. Checked against libsodium's `secretbox`
  vector and RustCrypto's `salsa20` with `poly1305`.
- `aead::Algorithm::max_aad_len`: the longest associated data an algorithm
  takes, 0 for the two above.
- `crypto_box`: `NaCl`'s `crypto_box` and libsodium's sealed boxes, over
  X25519, `HSalsa20` and `XSALSA20_POLY1305`. `precompute` is
  `crypto_box_beforenm` and returns a `LessSafeKey`; `seal_in_place` and
  `open_in_place` are `crypto_box_seal` and `crypto_box_seal_open`, in
  libsodium's layout. Checked against libsodium 1.0.18 and RustCrypto.
- `aead::secretstream`: libsodium's
  `crypto_secretstream_xchacha20poly1305`, byte-exact with libsodium 1.0.18
  (its tags, rekeying and counter wrap). A failed open leaves the chunk and
  the stream as they were; unknown tags are refused, and nothing seals or
  opens after `Final`.
- `aead::XAES_256_GCM` (C2SP): AES-256-GCM under a key derived per 24-byte
  nonce, so nonces can be drawn at random. Usage is bounded by GCM's limits
  per key, which is stricter than C2SP requires.
- `aead::AEGIS_128X2`, `AEGIS_128X4`, `AEGIS_256X2` and `AEGIS_256X4`
  (draft-irtf-cfrg-aegis-aead-18 §5), on the same AES tiers as AEGIS-128L
  and AEGIS-256, one 128-bit lane per state. VAES kernels are not in yet.
- `aead::cbc_hmac`: AES-CBC-HMAC-SHA2 as an AEAD (RFC 7518 §5.2), JOSE's
  `A128CBC-HS256`, `A192CBC-HS384` and `A256CBC-HS512`. The key draws each
  IV and returns it; opening checks the tag before it decrypts.

### Fixed

- `aead::RandomizedNonceKey::new` refuses algorithms with nonces under 96
  bits (SP 800-38D §8.2.2), as `SALSA20_POLY1305`'s 8-byte nonces would
  likely repeat within the `2^32` seals a key allows.
- glomar-rustls: `TicketerBuilder::build` refuses an AEAD that takes no
  associated data, which every ticket would have failed to seal under.
- Soft-float x86 targets (`x86_64-unknown-uefi`, `x86_64-unknown-none`,
  `i686-unknown-uefi`) and i586 failed to build: the vector tiers enable
  `sse`, which those targets forbid. x86 without SSE2 now builds the
  software paths alone and never touches vector registers, as kernels and
  firmware need.
- Targets without stable inline asm (WebAssembly, PowerPC, MIPS, SPARC) wiped
  with a `memset` behind `black_box`, weaker than the `zeroize` crate's
  volatile writes, which SECURITY.md wrongly called equal. They now wipe with
  volatile writes.
- `with_scrubbed_stack`'s docs gave its depth as 256 KiB. It is 384 KiB.
- Some stack wipes fell short of SECURITY.md's margin (a quarter of the
  peak plus 1 KiB). At opt-level `s`, key calls now wipe 26 KiB, not
  24 KiB (Ed448 and X448 peak at 20 KiB); FrodoKEM 152 KiB, not 128 KiB
  (118 KiB); Poly1305 8 KiB, not 4 KiB (3.4 KiB). AEGIS-128L and AEGIS-256
  on the bitsliced tier (no hardware AES) peak at 2.8 KiB, and now wipe
  5 KiB there, not 4 KiB.
- DES on AVX2 builds (`-C target-cpu`) turned its S-box rotations into
  vector shifts by a secret count. Intel lists those as data-independent,
  but Valgrind's checks can't tell, so the rotations stay scalar.
- Montgomery multiplication (RSA, finite-field DH, DSA) built for
  `-C target-cpu=znver5` counted secret carries with POPCNT, which is not
  in Intel's data-independent timing list. It now adds them one by one;
  AVX2 builds sign RSA-2048 about 6% faster for the same change.
- `glomar-rustls`: the integrity-only TLS 1.3 suites MAC'd records under an
  all-zero key if HKDF expansion failed. They now fail every record. The
  TLS 1.3 record key likewise fails closed on a key/IV split it can't hold,
  instead of panicking or using a zero IV. Not reachable with today's
  suites.
- `glomar-rustls`: the CBC and HPKE sealers left a copy of the plaintext
  (for ECH, the inner ClientHello) in freed heap memory. Both now wipe it,
  and the CBC sealer wipes its output if sealing fails.
- `glomar-ssh`: a peer could pad `CHANNEL_DATA` with up to 256 KiB after the
  data. Readers hold a slice of the packet, so each byte of window could pin
  256 KiB, far past the 1024 × window bound on unread memory. Trailing
  bytes now end the connection, as in OpenSSH.
- `glomar-pgp`: `==` on secret keys and session keys compared the secret
  octets in variable time, and RSA's and SLH-DSA's by hand. So did
  `glomar-ssh`'s `CryptoVec`. They now compare in constant time.
- `glomar-ssh`: a server that sent more than 16 authentication messages the
  client hadn't asked for yet, then `USERAUTH_SUCCESS`, had the success
  dropped. The session was authenticated but the client's `authenticate_*`
  call never returned. The client now disconnects instead.
- `glomar-ssh`: a channel write after `eof()`, or one queued just before it,
  went out as `CHANNEL_DATA` after our `CHANNEL_EOF` (RFC 4254 §5.3).
  Writes now fail once EOF is sent, and data queued behind it is dropped.
- `glomar-ssh`: `check_known_hosts_path` reported `KeyChanged` when a host
  had several keys of one type and an earlier line held another key. As
  `sshd(8)` says, any matching line now accepts. An `@revoked` line still
  wins.
- `glomar-ssh`: a server delayed partial success (a factor that passed)
  by `auth_rejection_time`, as if it had failed. OpenSSH doesn't, and the
  reply already says it passed.

### Removed

- The Kani proofs of the wipes, which restated `slice::fill` and
  `write_volatile`. `tests/zeroize.rs` checks the wipes instead. They were
  the last proofs in `src`, so `check.sh` no longer runs Kani and the
  `cfg(kani)` fallbacks are gone.

### Changed

- AES-GCM is faster on AES-NI. The bulk loop has one copy per direction
  with its first group peeled, so no hot branch crosses a 32-byte boundary
  (Intel's JCC erratum flushes such loops from the decoded-uop cache). The
  data XOR is folded into the last round's key. The nonce is borrowed, not
  copied, through every AEAD call, and the lengths block is built in a
  register. Opening makes the tag verdict public and zeroes a failure's
  output by a branch, instead of masking every byte of a success (see
  SECURITY.md). On an i7-8750H, AES-128-GCM takes 4–8% fewer cycles to
  seal from 0 bytes to 64 KiB, and 9–10% fewer to open 8–64 KiB;
  AES-256-GCM 3–8% fewer up to 1 KiB, and 5% fewer to open 64 KiB.
- AES-GCM, CCM, OCB, SIV and EAX wipe 5 KiB of stack per call, not 7 KiB,
  on AES-NI with PCLMULQDQ: the 128-bit kernels peak at 2.7 KiB in every
  build the depths cover. VAES and the other tiers keep 7 KiB. A 64-byte
  AES-GCM seal or open takes 9–10% fewer cycles, 1 KiB 4% fewer.
- AES-CTR, XTS, CBC and CFB decryption are faster on AES-NI, 64 KiB on an
  i7-8750H, in cycles per block (AES-128, AES-256):
  - CTR 11.33 → 10.29 and 15.47 → 14.30. The 128-bit counter carries
    through a 64-bit compare per register, not per block. The `AesNi` tier
    now needs SSE4.2 as well, which every AES-NI CPU has.
  - XTS 13.19 → 10.62 and 17.16 → 14.65. The tweak doubles in 5
    instructions, down from 13, and a register's tweak a group on is a
    byte shift and one carry-less multiply, off AESENC's port and with no
    chain between registers. On VAES-512 (Sapphire Rapids) XTS goes from
    10.49 to 3.02 and 11.53 to 4.10, near ECB's 2.83. The XTS kernels
    need PCLMULQDQ (VPCLMULQDQ for VAES), which every AES-NI (VAES) CPU
    has; without it XTS runs portable.
  - CBC decryption 14.01 → 10.23 and 17.99 → 14.23. A fused kernel
    decrypts from the last block back, with each block's predecessor still
    in place. 1 KiB costs 13% less.
  - CFB decryption 14.05 → 12.44 and 18.09 → 16.48. The chaining is no
    longer a store-to-load chain across the batch.

  ECB, CTR and CBC decryption now run at AESENC's one block per 10 (14)
  cycles.
- AES `cipher` keys wipe 26 KiB of stack, not the 36 KiB that Blowfish's
  S-boxes need: their setup peaks at 18 KiB at most (the portable tier),
  and small stacks such as a kernel's have little room to spare.
- `glomar-rustls`: rustls 0.23.46 → 0.23.48, which includes the 0.23.47
  fix for a TLS 1.3 server accepting a message after `EndOfEarlyData` at
  the wrong encryption level (GHSA-2mjx-qc3c-rqvc). rustls now refuses a
  QUIC config without `TLS13_AES_128_GCM_SHA256`, which RFC 9001 requires
  for Initial packets; glomar's provider has it.
- `glomar-rustls`: the TLS 1.2 suites, TLS 1.3 AEADs, HPKE suites and
  signature verifiers are now declared as tables, about 470 lines shorter.
  No API change.
- `glomar-ssh`: small output waits until nothing else is ready, up to
  64 KiB or 16 wakes, and then goes out in one write. Before, each
  application write took its own `sendto`. Random padding is drawn 512
  bytes at a time instead of one RNG call per packet. 128-byte writes over
  loopback cost 60–80% less CPU (AES-GCM: 14.5 → 2.7 µs per write, both
  ends). Bulk throughput is unchanged.
- `glomar-ssh`, `glomar-pgp`, `glomar-rustls`: secrets are wiped with
  `glomar::zeroize` instead of the `zeroize` crate. `glomar-ssh` no longer
  depends on it: `PrivateKey::to_openssh` and `to_openssh_encrypted` return
  `glomar::zeroize::Zeroizing<String>`, which breaks code that names the
  type. `glomar-pgp` keeps it only where rPGP's API has it: the `Zeroize`
  and `ZeroizeOnDrop` impls, `Password`, `Decryptor::decrypt`,
  `aes_kw::unwrap`, `derive_session_key`, `hkdf` and the ECDH and ECDSA
  scalar fields. `glomar-rustls` keeps it to wipe rustls' `PrivateKeyDer`.
- `glomar-ssh` and `glomar-pgp` wipe the stack and registers their own code
  leaves secrets in, through `with_scrubbed_stack`: SSH key exchange from
  the shared secret to the installed keys, and private-key encoding and
  decoding; OpenPGP string-to-key, key unlocking and locking, session-key
  decryption and SKESK decryption. These calls need 384 KiB of free stack.

## [0.4.4] - 2026-12-01

### Added

- `hazmat::modular`: `pow`, `mul` and `sub` modulo a public odd number of up
  to 4096 bits, constant time in the values, for protocols built on raw
  finite-field operations such as Telegram's `MTProto` Diffie-Hellman and SRP.
- ML-KEM test flipping a bit in every ciphertext byte, checking implicit
  rejection spans the whole ciphertext (the class of wolfSSL's CVE-2026-10097
  and CVE-2026-6330).
- `kem`: FrodoKEM and eFrodoKEM, 640, 976 and 1344, AES and SHAKE
  (`FRODOKEM_640_AES`..`EFRODOKEM_1344_SHAKE`; reference e1edeb3 KATs).
  The decapsulation key is a glomar-specific 32-byte seed, which SHAKE256
  expands into key generation's randomness, so a FrodoKEM-1344 key is 32
  bytes and not 43 KB. Decapsulation needs no public key: it samples `S`
  and `E` again and re-encrypts with `S'B = (B' - E')S + S'E`. `A`'s
  products have an AVX2 tier, 16 coefficients per register;
  `cpu::frodo` reports it. On an i7-8750H, with AES-NI and AVX2,
  FrodoKEM-640-AES decapsulates in 1.55M cycles and FrodoKEM-1344-SHAKE
  in 13.3M, 94% and 70% fewer than the portable build.
- HQC has an AVX2 + PCLMULQDQ tier (`cpu::hqc`): products' schoolbook
  leaves of up to 18 words by Karatsuba on 128-bit chunks, fixed-weight
  vectors four words per register, and the Reed-Muller decoder's Hadamard
  transform in 16-bit lanes. On every tier, the Reed-Solomon decoder
  multiplies by masking one factor's eight multiples, held in a word. On an
  i7-8750H, HQC-1 encapsulates in 321K cycles and decapsulates in 523K,
  71% and 69% fewer than 0.4.3; HQC-5 in 1.49M and 2.42M, 59% and 60%
  fewer.

### Changed

- `kem`'s inline ciphertext and encapsulation key grow to FrodoKEM-1344's
  21696 and 21520 bytes (from HQC-5's 14421 and 7245).
- DES and Triple DES read each S-box output bit from its 64-bit truth
  table by a rotation by the 6-bit input, the table pre-rotated so the bit
  lands where `P` sends it; on 32-bit targets, where a `u64` rotation by a
  register branches on the amount's top bit, a masked select of `u32`
  halves and a `u32` rotation. This replaces the tree of masked selects
  over every entry. `IP` and `IP^-1` are a byte swap and five delta swaps.
  On an i7-8750H, a DES block takes 33% fewer cycles, a Triple DES block
  33% fewer.
- Montgomery products (RSA, DSA, ElGamal, DHE, `hazmat::modular`) add each
  partial product into the accumulator's low two limbs as one `u128`. DSA
  verifies with one exponentiation, `g^u1 y^u2` with the squarings shared
  (Straus), and DHE's public key `2^x` squares and doubles under a mask
  instead of multiplying. On an i7-8750H, ffdhe2048 and ffdhe3072 key
  generation take 36% and 37% fewer cycles, agreement 11% and 14%; DSA
  (2048, 256) signing 13% fewer and verification 43%.

### Fixed

- Twofish's key setup on the SSSE3, AVX2 and NEON tiers kept a panic path
  (an overflow-checked loop counter) in builds with overflow checks on.

## [0.4.3] - 2026-11-30

### Added

- `signature::RSA_PKCS1_1024_8192_SHA1_RAW_DIGEST_FOR_LEGACY_USE_ONLY`:
  PKCS#1 v1.5 verification over the bare SHA-1 digest, for Tor's netdoc
  signatures (`dir-key-certification`, `dir-key-crosscert`). 1024-bit moduli
  are allowed because some directory authorities still have 1024-bit
  signing keys. Checked against the live authority key certificates.
- Poly1305 has an AVX-512 tier, eight blocks at once in 26-bit limbs, for
  2 KiB and up; shorter input runs the AVX2 tier. On a Sapphire Rapids
  Xeon, 8 KiB takes 25% fewer cycles than AVX2 and 16 KiB 30% fewer; a
  ChaCha20-Poly1305 seal of 16 KiB 12% fewer.
- BLAKE2b, BLAKE2s and Argon2 have SSSE3 and SSE2 tiers in 128-bit
  registers, a `BLAKE2b` (and Argon2 `P`) state row in two of them. On
  32-bit x86 (i686, on an i7-8750H) SSE2 hashes 16 KiB with BLAKE2b in
  64% fewer cycles than the portable code and with BLAKE2s in 26% fewer,
  and Argon2id fills a block in 73% fewer; SSSE3 in 69%, 37% and 74%
  fewer. On x86-64 without AVX2, SSSE3 takes 8%, 24% and 15% fewer; SSE2
  is level with the portable code for BLAKE2b and takes 15% and 11% fewer
  for BLAKE2s and Argon2id.
- Twofish has AVX2, SSSE3 and Advanced SIMD (`AArch64`) tiers, four or
  two blocks per register, the S-boxes `q0` and `q1` as 4-bit byte-shuffle
  lookups (PSHUFB, TBL) and still no key-dependent tables; the key
  schedule runs on the same tiers. On an i7-8750H, CFB decryption of
  8 KiB takes 94% fewer cycles with AVX2 and 88% fewer with SSSE3 than
  the portable code, CFB encryption (one block at a time) 74% fewer, and
  key setup 57% and 51% fewer.
- Threefish-1024 has a BMI2 tier: RORX rotates without overwriting its
  source, so the rounds lose the register copies before each rotation. On
  an i7-8750H, not counting the stack wipe, a block encrypts in 7% fewer
  cycles and decrypts in 5% fewer. Threefish-256 and -512 keep the
  portable rounds, where RORX measured flat or slower. `cpu::threefish_1024`
  reports the tier.

### Changed

- P-256, P-384 and P-521 invert field elements with s2n-bignum's proven
  `bignum_montinv_p256`, `bignum_montinv_p384` and `bignum_inv_p521`, and
  `[k]G`'s comb adds and doubles with its `p256_montjadd`/`montjdouble`,
  `p384_montjadd`/`montjdouble` and `p521_jadd`/`jdouble` (the `_alt`
  forms on `AArch64`, which has no proven P-521 addition, so P-521's comb
  stays on fiat-crypto there). Each comb entry is the blinded
  `(λ^2 x, λ^3 y)` as before, now with `Z = λ` on the curve itself; the
  last columns keep the complete formulas. A proven frame under 2 KiB is
  no longer stack-probed before each call: it lies within a page of the
  caller's own. On an i7-8750H, key generation takes 46%, 48% and 25%
  fewer cycles, signing 34%, 37% and 14% and ECDH 15%, 13% and 9%;
  verification is unchanged. `tools/s2n-asm.py` now also reads proofs
  that name a variable with a digit (`p1`) or put the code's definition
  on one line.
- Threefish runs eight rounds a pass, unrolled: each round's MIXes name
  their words, so `π` moves nothing and every rotation is by a constant.
  The key keeps its subkey cycle repeated, so a subkey is a slice, not a
  rotated array. On an i7-8750H, not counting the stack wipe each call
  ends with, Threefish-256, -512 and -1024 encrypt a block in 37%, 42%
  and 54% fewer cycles and decrypt in 57%, 62% and 67% fewer.
- Poly1305 has an SSE2 tier, two blocks at once in 26-bit limbs; the
  AVX2 tier sums two groups' products before each carry, and the scalar
  code absorbs blocks in pairs, by `r^2` and `r`, as two independent
  products. A one-shot MAC wipes the 4 KiB the stack-depth table lists,
  not 24 KiB. On an i7-8750H, 8 KiB takes 30% fewer cycles with AVX2 and
  59% fewer with SSE2 alone; 64 bytes about 45% fewer.
- ChaCha20 leaves each batch's state to the stack wipe that ends every
  call, instead of wiping it on the stack per batch, which kept it there;
  and a barrier stops LLVM splitting each byte rotation into two
  shuffles. 8 KiB takes 10% fewer cycles with AVX2 and 20% with SSSE3;
  a ChaCha20-Poly1305 seal or open of 8 KiB 13% and 35% fewer, of 1 KiB
  3% and 22%.
- Poly1305's AVX2 tier keeps one 32-bit multiply per product before and
  after its loop, where LLVM had emitted a 64-bit multiply emulation for
  45 of them, and builds its lanes without going through the stack: 512
  bytes to 1 KiB take 6–9% fewer cycles on Sapphire Rapids. The AVX2 and
  SSE2 kernels' frames are 480 and 112 bytes smaller.
- AES-GCM builds `J0` and its counters in registers, and GHASH,
  Poly1305 and AES-CTR read a partial last block with overlapping loads,
  instead of loading whole a block they had just stored a byte at a time,
  which stalled each load on a failed store forward. AES-CTR encrypts a
  tail of one block or less without its 512-byte batch buffer, and the
  AES-NI GCM kernel wipes its round keys a register at a time, not as
  one array store that compiled to a call to `memcpy`. ChaCha20-Poly1305
  absorbs its lengths block from registers. On an i7-8750H with 13 bytes
  of AAD, an AES-128-GCM seal of 0, 50 and 1030 bytes takes 11%, 17% and
  10% fewer cycles and an open 26%, 29% and 19% fewer (AES-256-GCM 11%,
  16%, 10% and 25%, 27%, 16%); a ChaCha20-Poly1305 seal 3%, 4% and 2%
  fewer and an open 16%, 16% and 7%. 8 KiB is unchanged.

### Security

- Built for AVX-512 targets (`x86-64-v4`, Sapphire Rapids, Zen 5), the
  elliptic-curve table lookups and Threefish's block loads compiled to
  VPGATHERDQ, which Gather Data Sampling exposes. The loaded words now
  pass through an optimisation barrier. Key generation on P-256, P-384
  and P-521 is 2–4% slower for it on an i7-8750H; ECDH is unchanged.
- At opt-level `z`, Threefish added each subkey through an indirect call,
  which the constant-time audit rejects; the addition is now inlined.

## [0.4.2] - 2026-11-27

### Added

- `signature::Ed25519ExpandedKeyPair`: Ed25519 keys held as Tor's 64-byte
  expanded secret (`hs_ed25519_secret_key`), with Tor's multiplicative key
  blinding (rend-spec-v3): `blind` (`h·a`, rehashed prefix) and
  `blind_public_key` (`[h]A`), checked against C tor's
  `ed25519_vectors.inc`. `encoding::Ed25519ExpandedSecretBin` holds the
  exported key. Signing hedges the nonce, as `Ed25519KeyPair` does.

### Changed

- ChaCha20 under AVX2 and AVX-512 runs the last one to four blocks in row
  form, two blocks to a register, instead of four lanes that spilled: a
  ChaCha20-Poly1305 seal of 64 bytes takes about 16% fewer cycles, 256
  bytes 11%, and a bare ChaCha20 call of up to four blocks about a third
  fewer.
- The stack wipe checks its own bounds: a start at or above the stack
  pointer wipes nothing, where it would have overwritten the live stack, and
  on AArch64 the start is rounded down to 16 bytes, so the last 16-byte store
  can't reach above the stack pointer. The library's depths never hit either
  case; the checks keep it that way if a depth or caller changes.
- SHA-1 on x86 without SHA-NI gets an AVX2 + BMI2 tier, which expands two
  blocks' messages at once and runs the rounds on general registers: about
  5.3 times faster than before on long messages (20.3 to 3.8 cycles per
  byte on a Coffee Lake i7-8750H), and the portable compression is 3 times
  faster (6.7). The collision-detecting `Sha1CheckedContext` unrolls its
  rounds and recompressions and expands messages with AVX2 where present:
  27 to 8.2 cycles per byte, ahead of the `sha1-checked` crate (10.3).

### Fixed

- On 32-bit x86 targets without SSE (i586), the register wipe now clears
  `XMM0`-`XMM7` when the CPU has SSE: tiers picked at run time use them
  there, and the wipe used to clear them only where the target enabled SSE.

## [0.4.1] - 2026-11-26

### Changed

- Every crate names its repository, https://tee-git.com/hacer-bark/glomar,
  and the README and crate docs link `SECURITY.md` there.
- s2n-bignum's code is reached only through one token, `S2n`, which
  `CurveTier` hands out where it picks s2n-bignum; X25519, Ed25519 and the
  NIST curves take fiat-crypto's code where it doesn't. The binding
  compiles on every target, uninhabited where nothing links, so the
  callers carry no `cfg`. Same machine code and symbols.
- ECDSA verification on P-256, P-384 and P-521 multiplies the public key
  with s2n-bignum where `cpu::curves` reports it.
- Brainpool ECDH and verification are faster: runs of doublings use
  modified Jacobian coordinates.
- A curve supplies assembly through one hook, `Curve::asm_mul`, which
  replaces the macro overriding its multiplications.
- glomar-ssh: before authentication only the packet count starts an
  automatic rekey. A partial success isn't a failed attempt, and
  `max_auth_attempts` and `keepalive_max` of 0 mean no limit; the 1025th
  authentication request disconnects regardless.
- glomar-ssh: dropping a running server ends its sessions, which get 10 s
  at shutdown before they're aborted.
- glomar-ssh: `best_supported_rsa_hash` waits up to 1 s for the server's
  `EXT_INFO`.
- glomar-ssh: key and certificate parsers take one line, `learn_known_hosts`
  writes host names in lowercase and refuses ones that aren't a single
  plain name, and RSA private keys with an overlong `d` or `iqmp` are
  refused.
- glomar-ssh: received packets are opened without a second copy to wipe:
  in 8–46% less time with the AEAD ciphers and 4–12% with AES-CTR and
  HMAC, more the larger the packet.
- glomar-ssh: received channel data is handed on as a slice of its
  packet, not a copy: a bulk transfer takes 3–4% less CPU with the AEAD
  ciphers.
- `bytes` 1.9 or later is required.
- glomar-ssh: at most 1024 channels per connection, down from 16 384, so
  unread channels hold at most 1024 windows: 2 GiB with the default one.
- glomar-ssh: a server's host keys are taken from its first announcement
  only, each key once, as OpenSSH does. `Handle::rekey_soon` does nothing
  before authentication, when servers such as ours refuse a key exchange.
- Gate tooling: the Python checkers are one package, `tools/gate` (asm-audit,
  api-compat, ct-coverage, declassify, panic-coverage, panic-scan), sharing
  their binutils and symbol-name helpers; the allowlists live in
  `tools/allow/`. The panic gate is its own script, `scripts/panic.sh`, which
  `check.sh` runs and `status.sh` tracks. `src/audit.rs` is split by area
  into `src/audit/`.
- `tools/allow/ct-coverage.allow` has one count column per architecture, so
  ct.sh's coverage check also holds on AArch64.
- `check.sh` fails unless Kani verifies every `#[kani::proof]` in `src`,
  instead of a fixed count.

### Security

- The weierstrass curves' secret table lookups stored the running result
  entry by entry, so under deterministic memory encryption (TEE.fail) the
  first store to change gave the index away. They now gather each word
  across all entries and store it once. Brainpool signing and key
  generation are 1–5% slower for it, as are P-256's and P-384's by up to
  3% and P-521's by 5–10% where s2n-bignum isn't used.
- SECURITY.md said s2n-bignum's input was blinded by a fresh `λ`. `λ` is
  the scalar, so a repeated scalar repeats those bytes.
- glomar-ssh: CBC with encrypt-and-MAC told a valid length from an invalid
  one by when it failed (CVE-2008-5161).
- glomar-ssh: after a partial success a client could change the user name
  and authenticate as that user.
- glomar-ssh: messages sent on a channel before its confirmation could
  reach another channel, and messages followed `CHANNEL_CLOSE`.
- glomar-ssh: `Session::disconnect` didn't end the session, and one more
  authentication attempt was taken than `max_auth_attempts` allows.
- glomar-ssh: more copies of packets and authentication secrets are wiped.
- glomar-ssh: a peer that doesn't read could grow the send queues without
  end, and authentication requests weren't all bounded. Both are capped.
- glomar-ssh: a host name given to `learn_known_hosts` could add lines,
  patterns or markers to the file, and one in uppercase didn't match its
  hashed entries, so a changed key looked like a new host.
- glomar-ssh: a comment with a line break written by `to_openssh` added a
  line, in `authorized_keys` another key.
- glomar-ssh: `ssh-dss` signatures verified where `Preferred::key` didn't
  list them, as in host key rotation's proofs.
- glomar-ssh: buffers of private keys, passphrases and PINs left copies
  behind as they grew.
- glomar-ssh: a channel's window refilled while its data sat unread in
  the reader's buffer, so each channel could hold `channel_buffer_size`
  packets past its window: about 5 MiB by default, 27 MiB with the largest
  packet size. Windows now refill only for data the reader took.
- glomar-ssh: the agent server took keys without limit, also through a
  forwarded agent. It stops where one identities answer couldn't list
  them all.
- glomar-ssh: data and EOF after the peer's EOF reached the handler and
  the channel's reader; they're dropped, as by OpenSSH.
- glomar-ssh: the agent server started a sleeping task for each key added
  with a lifetime, so re-adding one key with a long lifetime, also through
  a forwarded agent, grew memory without bound. Expired keys are now
  forgotten on the next request, as by OpenSSH's agent.
- glomar-ssh: failed agent unlocks were delayed 100 ms per connection, so
  guesses ran in parallel over many connections. As OpenSSH's agent, they
  now wait their turn, each failure delaying by 100 ms more, up to 10 s.

### Fixed

- Key generation and signing on P-256, P-384 and P-521 were slower with
  s2n-bignum than without, as `[k]G` skipped the fixed-base comb. They
  take the comb again.
- glomar-ssh: rekey timers fired late, a cancelled connect or channel open
  leaked, a write of zero bytes spun, and server shutdown left sessions
  running.
- glomar-ssh: channels could lose buffered data at close, window to a
  cancelled write or to a dropped reader, and interleaved streams to the
  overflow limit. Reading after EOF hung.
- glomar-ssh: output wasn't flushed on buffered streams and could be cut
  short at the end of a session.
- glomar-ssh: exceeding the channel limit on an open ended the session,
  client authentication could hang, and several negotiation, banner and
  language-tag details didn't follow RFC 4253 and RFC 4254.
- glomar-ssh: a certificate's far-future time could overflow `SystemTime`,
  one byte that isn't UTF-8 made `known_hosts` unreadable, and `.ppk` files
  with an empty comment or one ending in blanks didn't load.
- glomar-ssh: RSA private keys with an exponent other than 65537 were
  reported corrupt rather than unsupported.
- glomar-ssh: an `AgentClient` request cancelled mid-exchange left its
  answer to be read as the next request's; the requests after it fail
  instead. Private keys and agent keys with a comment that isn't UTF-8
  didn't load, and `learn_known_hosts` created `~/.ssh` with the umask's
  mode rather than 0700.

## [0.4.0] - 2026-11-18

### Added

#### New crates

- `glomar-ssh`: an SSH client and server with russh 0.65's API, on tokio.
  - Key exchange: `mlkem768x25519-sha256`, `sntrup761x25519-sha512` (also
    `@openssh.com`), `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384`
    (RFC 10042), `curve448-sha512` (RFC 8731), `curve25519-sha256` and
    `ecdh-sha2-nistp256/384/521`; ML-KEM alone (`mlkem512-sha256`,
    `mlkem768-sha256`, `mlkem1024-sha384`, draft-harrison-sshm-mlkem) only
    when listed. Strict key exchange (Terrapin), RFC 8308 `server-sig-algs`
    and rekeying. A peer without strict key exchange is refused when
    ChaCha20-Poly1305 or CBC with an `-etm` MAC is negotiated, unless
    `Preferred::allow_terrapin_vulnerable`.
  - Keys: Ed25519, Ed448 (`ssh-ed448`, RFC 8709), ECDSA and RSA-SHA2;
    OpenSSH private keys, plain or encrypted (`bcrypt_pbkdf` with AES-CTR,
    -CBC or -GCM), PKCS#8 (plain or PBES2), PKCS#1 and RFC 5915, also under
    OpenSSL's legacy `Proc-Type: 4,ENCRYPTED` (AES-CBC, 3DES-CBC), and
    PuTTY `.ppk` v2 and v3, read only; `authorized_keys`, `known_hosts`,
    certificates, an agent client and server, host key rotation. Peers'
    `ssh-rsa` (SHA-1) and `ssh-dss` signatures verify only when
    `Algorithm::Rsa { hash: None }` or `Algorithm::Dsa` is listed.
  - Ciphers and MACs: ChaCha20-Poly1305, AES-GCM, AES-CTR with HMAC-SHA2
    (encrypt-then-MAC first) or HMAC-SHA1. For old peers, only when listed
    in `Preferred`: RFC 5647 `AEAD_AES_*_GCM`; AES, Twofish, 3DES, Blowfish,
    CAST-128 and IDEA in CBC and CTR, DES-CBC; UMAC-64/128; `hmac-sha1-96`,
    `hmac-md5(-96)`, `hmac-ripemd160` and their `-etm` forms. A bad
    MAC-then-encrypt length fails after as many bytes as a bad MAC
    (CVE-2008-5161).
  - Hardened against hostile peers, with OpenSSH's limits: channel packets
    are capped at 255 KiB whatever either side asks for; each key rekeys
    after 2^31 packets and never sees a sequence number twice; what's kept
    for a channel reader that's behind is bounded. Connection messages and
    keepalives wait for authentication on both sides, the client takes
    `USERAUTH_SUCCESS` only in answer to a request, and unknown messages
    get `SSH_MSG_UNIMPLEMENTED`. At most 16 384 channels; application
    writes wait while 1 MiB is unsent or a key exchange runs, and the
    session ends past 64 MiB unsent or a rekey longer than 120 s. Servers
    drop clients unauthenticated after `login_grace_time` (120 s), and
    count `none` requests after the first as failures. `EXT_INFO` only in
    RFC 8308's slots. Key files are capped at 4096 bcrypt rounds,
    10 million PBKDF2 iterations and Argon2 at 256 MiB or 1024 passes.
    `tests/hardening.rs` plays the hostile client against each. `ssh-rsa`
    is never signed with, and certificates signed by a DSA authority are
    refused.
  - `zlib` feature: `zlib` and `zlib@openssh.com` (deflate-turbo), offered
    only by `Preferred::COMPRESSED`.
  - Not supported: finite-field DH key exchange, SHA-1 RSA/DSA signing,
    writing PuTTY or legacy PEM keys. Names that would be ignored are
    left out of the API, so such code fails to compile.
  - Tested against OpenSSH 10.0 (`ssh`, `sshd`, `ssh-agent`, `ssh-keygen`)
    both ways; `scripts/api-compat.sh` diffs the API against russh
    (`tools/api-compat-ssh.allow`).
- `glomar-pgp`: OpenPGP with rPGP 0.21's API.
  - RFC 9580 v4 and v6 keys, signatures and messages (SEIPDv1, SEIPDv2 with
    OCB, EAX or GCM; Argon2 and iterated S2K; cleartext signatures; armor).
  - RFC 9980 PQC (ML-KEM+X25519/X448, ML-DSA+Ed25519/Ed448, SLH-DSA) and
    draft-ietf-openpgp-nist-bp-comp-05 composites on P-384, P-521,
    brainpoolP384r1 and brainpoolP512r1.
  - ECDSA/ECDH on Brainpool, GnuPG's ECDH on secp256k1, GnuPG's Ed448/X448
    v5 keys, LibrePGP v5 keys and OCB packets, forwardee keys
    (draft-wussler-openpgp-forwarding).
  - Legacy keyrings: DSA, ElGamal, RSA from 1024 bits, Camellia, Twofish,
    IDEA, 3DES, CAST5, Blowfish, MD5 and RIPEMD-160 (verify, S2K, v3
    fingerprints per RFC 4880 §12.2), PGP 2 key protection and conventional
    encryption. Nothing signs with MD5, SHA-1 or RIPEMD-160.
  - `types::Argon2Limits` caps the Argon2 S2K cost a message may ask for
    (default 2 GiB, 4 passes).
  - Compression: ZIP and ZLIB through deflate-turbo, BZip2 through
    bzip2-turbo-rs 0.1.0, reading and writing.
  - Hardened against hostile input: secret key material must match its
    public key (key overwriting), messages nest at most 8 compressed or
    encrypted layers (GnuPG allows 32, Sequoia 16; each costs a decoder of
    up to ~8 MiB) and read in linear time (each nested
    layer used to cost four reads of the one below, so a few hundred bytes
    of stored compression hung the reader), a truncated packet header is an
    error rather than the end of the stream, and a signature with an
    unusable hash fails alone instead of failing the message. Unlocked
    keys and SEIPDv1/v2 plaintext no longer leave unwiped copies behind
    when buffers grow.
  - Bounded against amplification: 16 signatures per layer (each hashes
    all the data), 1024 session key packets per message, and per key or
    subkey at most 32 matching PKESKs (anonymous ones match every key),
    all tried with the key unlocked once per passphrase rather than once
    per PKESK; at most 4 SKESKs, each running the sender's S2K; 1024
    subpackets per signature area. Packets have GnuPG's size caps (keys
    and signatures 256 KiB, user attributes 16 MiB) plus 64 KiB for user
    IDs and 16 KiB for session key, one-pass signature, marker and trust
    packets, refused from the header before the body is read; only data
    packets may have an indeterminate length.
  - Nothing may follow the data unsigned: a packet after the literal
    inside a compressed layer, bytes after a compressed stream's end and
    a second concatenated stream are errors (the packets used to be
    skipped unread).
  - A SEIPDv2 packet naming an unknown AEAD algorithm is an error; it
    used to panic.
  - GnuPG's Ed448 and X448 values (keys, seeds, Ed448 signatures, X448
    ephemeral points) are SOS (LibrePGP §3.2.2): a leading zero octet stays,
    with all its bits counted. They were written as minimal MPIs, so about
    one GnuPG key in 128 failed its checksum or self-signature, a v5
    fingerprint could be wrong, and GnuPG could reject our ECDH or
    signatures; a v5 secret key's checksum now covers the octets as sent.
  - Session keys that disagree are told apart by the data instead of
    failing the message (rPGP refuses them): a wrong passphrase opens a
    checksum-less v4 SKESK about once in 50, and an injected SKESK may
    carry any key. Each candidate is tried until the first chunk (AEAD) or
    the MDC (SEIPDv1, `CheckFirst` only) authenticates, the ciphertext read
    on the way replayed; every passphrase is tried on every SKESK, and
    `RingResult` marks the losers `InconsistentSessionKey`. Streaming
    SEIPDv1 and SED still refuse disagreeing keys.
  - Not supported: the forwarding proxy transformation, persistent
    symmetric keys.
  - Tested against RFC 9580/9980 samples, rPGP's interop samples, RNP's PGP
    2.6.3i key and GnuPG (when installed); API diffed against rPGP
    (`tools/api-compat-pgp.allow`).

#### Algorithms

- s2n-bignum scalar multiplication for P-256, P-384, P-521, X25519 and
  Ed25519 (sign, verify, keygen; Red25519, Elligator2) on x86-64 with
  BMI2+ADX and little-endian AArch64, on ELF targets only; reported by
  `cpu::curves`. Elsewhere (macOS/iOS included) fiat-crypto as before.
  - The machine code is the byte list in each HOL Light proof, vendored at
    `421518d` by `tools/vendor.sh` via `tools/s2n-asm.py`, which refuses
    proofs with axioms or cheats, without `_SUBROUTINE_CORRECT`, or whose
    `_SUBROUTINE_SAFE` assumes more than the binding provides.
  - Argument sizes are checked at compile time against the proof; inputs
    go in blinded. Base-point tables are hash-pinned and linked as private
    statics; asm-audit checks the binary holds exactly the vendored bytes
    and relocations.
- `kem`: HQC-1/3/5 (spec 5.1, reference 5.1.0 KATs). Encapsulation keys
  must leave `s`'s bits past `n` clear, which the reference does not check.
- `kem`: NTRU Prime round 3, all sets: `SNTRUP_653`..`SNTRUP_1277` and
  `NTRULPR_653`..`NTRULPR_1277`, with AVX2 kernels. `from_seed` expands a
  glomar-specific 32-byte seed with SHAKE256. RustCrypto's `sntrup-kem`
  disagrees on about 1 in 6 sntrup1277 ciphertexts (its rounding bug).
- ShangMi: SM3 (`digest::SM3`, `HMAC_SM3`, `HKDF_SM3`); SM4 (`cipher::SM4`,
  `aead::SM4_GCM`, `SM4_CCM`) with a table-free S-box (GFNI, AES-NI, Arm SM4
  or bitsliced); SM2 signatures (`SM2_SM3_ASN1`/`_FIXED`, `sm2_digest`),
  ECDH (`agreement::ECDH_SM2`) and encryption (`sm2` module, `C1||C3||C2`,
  messages up to `(2^32 - 1) * 32` bytes). No GB/T 32918.3 key exchange.
- Ascon (SP 800-232): `aead::ASCON_AEAD128` with truncated tags and nonce
  masking, `digest::ASCON_HASH256`, Ascon-XOF128 and -CXOF128
  (`digest::AsconXofContext`); and `hmac::HMAC_ASCON_HASH256` (8-byte block,
  as RustCrypto's `SimpleHmac`; no standard defines it).
- `aead::AEGIS_128L` and `AEGIS_256` (draft-irtf-cfrg-aegis-aead-18) on
  AES-NI, Armv8 AES or bitsliced rounds.
- `aead::AES_128_EAX`, `AES_192_EAX`, `AES_256_EAX` (nonces 1–128 bytes).
- `aead::CAMELLIA_128_GCM` and `CAMELLIA_256_GCM` (RFC 6367), legacy only.
- Brainpool P256r1/P384r1/P512r1 (RFC 5639): ECDH and ECDSA with SHA-2 in
  both encodings, plus OpenPGP's other pairings (fixed only).
- `argon2`: Argon2d/i/id (RFC 9106) with caller-provided memory, wiped
  before return; AVX2 kernel. Argon2i is constant time.
- `blake2`: keyed BLAKE2b/BLAKE2s (RFC 7693) as MAC or hash, plus
  `digest::BLAKE2B_256`, `BLAKE2B_512`, `BLAKE2S_256`; AVX2 kernels.
- `umac`: UMAC-32/64/96/128 (RFC 4418) with AES-128, on fiat-crypto
  Montgomery arithmetic.
- `dhe`: finite-field DH over RFC 7919 FFDHE and RFC 3526 MODP groups
  (2048–8192), per SP 800-56A Rev. 3.
- `tls_cbc`: TLS 1.2 MAC-then-encrypt CBC records (AES, Camellia, 3DES with
  HMAC-SHA1/256/384), opened in constant time against Lucky Thirteen.
- `digest::Sha1CheckedContext` and `sha1_checked`: SHA-1 with collision
  detection (as in Git); for public data only.
- `hazmat::threefish`: Threefish-256/512/1024, one raw block at a time.
- `signature`: the remaining OpenPGP ECDSA pairings (fixed-length, with
  `_SIGNING` twins) and verify-only short-digest variants for composites;
  `ECDSA_P384_SHA1_ASN1`; `RSA_PKCS1_2048_8192_SHA224`, `_SHA3_256`,
  `_SHA3_512` and their encodings.
- `rsa::KeyPair::from_primes` (`e = 65537`) and
  `rsa::PrivateDecryptingKey::from_key_pair`.

#### Legacy algorithms

Each carries a `# Security` warning; for OpenPGP, SSH, TLS 1.2 and X.509
data. All are constant time without table lookups.

- Hashes: `digest::MD5_FOR_LEGACY_USE_ONLY`, `digest::RIPEMD160`, and their
  HMACs. Verify-only RSA PKCS#1 over MD5 and RIPEMD-160, and from 1024-bit
  keys (`RSA_PKCS1_1024_8192_*`).
- 128-bit block ciphers: Camellia (RFC 3713) and Twofish, every `cipher`
  mode but XTS.
- 64-bit block ciphers (Sweet32): DES, 2TDEA and 3TDEA under `aws-lc-rs`'s
  names (weak keys refused), CAST5, IDEA and Blowfish, all
  `_FOR_LEGACY_USE_ONLY`. New `OperatingMode::CFB64` and 8-byte IV/PKCS#7
  support. `cmac::DES_EDE3_FOR_LEGACY_USE_ONLY` (alias
  `TDES_FOR_LEGACY_USE_ONLY`); `cmac::Tag` now holds 8 or 16 bytes.
- DSA (FIPS 186-4): verify from 1024 bits, sign from 2048; parameters are
  checked, not generated.
- `elgamal`: OpenPGP ElGamal; decryption rejects bad padding implicitly. No
  key generation (RFC 9580 forbids it).

#### glomar-rustls

All in `ALL_*` only, never in `default_provider`.

- Groups: FFDHE2048–8192 (TLS 1.3 and 1.2), Brainpool (RFC 8734, RFC
  7027), `SECP256K1` (TLS 1.2), `CURVESM2` and `CURVESM2MLKEM768`.
- TLS 1.3 suites: `TLS13_AEGIS_128L_SHA256`, the four Ascon suites
  (`0x006e`–`0x0071`), RFC 8998 `TLS13_SM4_GCM_SM3`/`_CCM_SM3`, and RFC
  9150 integrity-only `TLS13_SHA256_SHA256`.
- TLS 1.2 suites: `TLS_DHE_RSA_*` with AES-GCM, ChaCha20-Poly1305 and
  AES-CCM; Camellia-GCM (RFC 6367); CBC suites with SHA-1, SHA-256 and
  SHA-384 MACs (3DES connections close after `2^13` records). RFC 10015
  forbids DHE in TLS 1.2; it is a fallback for legacy peers.
- Signatures: Brainpool ECDSA, `sm2sig_sm3`, verify-only TLS 1.2
  `rsa_pkcs1_sha1`/`ecdsa_sha1`, and `CLIENT_AUTH_SIG_ALGS` with RFC 9963's
  `rsa_pkcs1_sha*_legacy` for servers.
- `tests/external.rs` handshakes every new suite, group and scheme with
  OpenSSL 3.5 and, for Camellia-GCM, GnuTLS 3.8 (skipped when missing).

#### Verification and tooling

- Kani proofs of every `unsafe` site touching memory or entering SIMD code
  (67 on x86-64), including CPU dispatch for any CPUID/XCR0/`AT_HWCAP`.
- `tools/unsafe.allow`: every `unsafe` site counted per file; `check.sh`
  fails on any change.
- `tools/ct-coverage.py` (functions ct-audit never links),
  `tools/declassify.allow` per function, and `tools/panic-scan.py`
  (panics in code panic-audit never links).
- `scripts/cross.sh` runs the core suite on i686 and under QEMU AArch64,
  hardware tiers included.
- `scripts/ct.sh` builds and audits its configurations in parallel, and
  splits the debug build's Valgrind run into shards (42 → 16 min on 4 vCPUs).
- `tools/asm-audit` accepts `VBLENDVPD` and `VORPD` only inside
  `cpu_dispatch::detect`, where AVX2 builds vectorise the one-time fold of
  CPUID bits into feature sets.
- Fuzz targets for the new algorithms and for the `glomar-pgp` and
  `glomar-ssh` parsers; tamper tests for every signature family.
- Benches for every new algorithm, and against
  [verified-garbage](https://github.com/pyca/verified-garbage)
  (`BENCH_TARGET=verified-garbage`, git dev-dependency at `8c40366`).

### Changed

- **Breaking:** `chacha`, `poly1305`, `siphash` and `elligator2` moved to
  `hazmat`. Only the path changed.
- `cipher::UnboundCipherKey` and derived keys hold Blowfish's
  4 KiB of S-boxes inline, so each is that large; key setup wipes 36 KiB
  (was 24 KiB). `cipher::Algorithm::block_len` is 8 for 64-bit ciphers.
- MSRV is Rust 1.95 (was 1.94).
- `rand`'s default source is an SP 800-90C DRBG tree: an `HMAC_DRBG`
  (SHA-512) root seeded from both the OS and an SP 800-90B-tested CPU-jitter
  source (secure if either is), feeding per-thread AES-256 `CTR_DRBG`s.
  32-byte `SystemRandom::fill` drops from 6.9 µs to ~0.4 µs; the first call
  in a process takes 40–75 ms. A host whose cycle counter fails the health
  tests gets an error; `--cfg glomar_rng="os"` opts out.
- Elliptic curves on the fiat path (where s2n-bignum isn't used), i7-8750H,
  before → after, µs:
  - Weierstrass `[k]G` is a 6-tooth signed comb over static tables, blinded
    per call by a random isomorphism; ECDH uses signed 5-bit windows;
    doublings are Jacobian. Sign/verify/ECDH: P-256 98/149/223 → 64/131/177,
    P-384 305/474/734 → 192/426/570, P-521 412/550/801 → 261/506/592;
    Brainpool similar.
  - Ed448/X448: blinded comb and RFC 7748 4-isogeny for keygen, width-5
    NAFs for verify. X448 555 → 428, Ed448 sign 292 → 162, verify 404 → 318.
  - Curve25519 uses ref10 point forms and a compile-time base table.
  - Ed25519 rejects small-order `A` or `R` by encoding (~3% faster verify).
- Short SHA-1/SHA-2 hashes (and HMAC, HKDF, PBKDF2) are faster on AVX2:
  PBKDF2 iterations 9–13% fewer cycles.
- `_FOR_LEGACY_USE_ONLY` follows `ring`'s rule: broken, or withdrawn or
  disallowed by NIST. ECDSA statics come from one table that also generates
  their docs.
- `kem`'s inline ciphertext grows to HQC-5's 14421 bytes; ML-KEM-1024
  encapsulation's stack peak drops to ~24 KiB.
- All inline assembly lives in `src/platform/asm/`, and `unsafe` only in
  `src/platform`. `Proves` is sealed. Targets without inline asm wipe with
  a `memset` kept by `black_box`, as `zeroize` does.
- `tools/asm-audit` (was `asm-audit.py`) also audits AArch64 against Arm's
  `PSTATE.DIT` list, and AVX-512 builds (`x86-64-v4`, `sapphirerapids`,
  `znver5`). `ct.sh` skips Valgrind where it can't decode the build (AVX-512,
  SVE) and says so.
- `scripts/check.sh` runs the whole suite in release with fat LTO, checks
  MSRV and `cargo audit`, and is faster (`--quick` mode, parallel builds);
  `scripts/status.sh` lists which gates are current.
- README, crate docs and crates.io metadata cover `glomar-ssh` and
  `glomar-pgp`, and say when to use something else. SECURITY.md notes that
  DOIT needs DOITM on Ice Lake and later, and lists the stack wipe depths
  (classical private keys 32 KiB, not 28).

### Security

- RSA decryption's time depended on the message length, a Bleichenbacher
  oracle against PKCS#1 v1.5 implicit rejection. The block is now shifted
  into place with masks.
- `PaddedBlockEncryptingKey` could free an unwiped copy of the plaintext
  when its `Vec` grew. It now encrypts in place and appends ciphertext.
- Stack wipes were too shallow on AVX-512: AES modes and GMAC now wipe
  7 KiB, AES-GCM-SIV 9 KiB.
- The stack wipe could miss a signal frame; it now covers `AT_MINSIGSTKSZ`
  and clears registers before the stack.
- The register wipe used AVX-512VL forms after checking only AVX-512F
  (`SIGILL` on Xeon Phi or VMs hiding VL), and left SVE predicates
  `P0`–`P15` on SVE builds.
- Constant time on AVX-512 builds: LLVM emitted non-DOIT instructions
  (`VPDPWSSD` in ML-KEM, `POPCNT` in RSA, gathers on public data). No leak
  known; each is now prevented.
- KWP unwrapping branched on the padding length in debug builds.

### Fixed

- `rsa::KeyPair::generate` failed with `Unspecified` about once in 2300
  calls; it now restarts.
- Failed opens could permanently disable sealing for CCM, OCB, GCM-SIV and
  SIV keys (after ~128–512 GiB of forgeries). Seals now count against the
  confidentiality bound only.
- XTS accepted `2^20` blocks plus a partial one; SP 800-38E caps a data unit
  at `2^20` blocks in all.
- x86 detection crashed on CPUIDs reporting OSXSAVE without XSAVE, or a
  highest leaf of 0. Found by Kani.
- `SystemRandom` with `std` kept a reentrancy panic path.
- At `opt-level = "z"`, P-384/P-521 and RSA inversions kept a `DIV` on
  public operands.
- Streaming CBC/ECB decryption branched on the unpadded length after valid
  padding; now declassified there.
- Non-x86 builds failed to compile in 0.3.0 (unused Poly1305 item).
- `aead` docs on what a failed or refused open leaves in the buffer.

### Removed

- Miri (`scripts/miri.sh`, the instruction transcriptions, every
  `cfg(miri)`). Kani proves the `unsafe` sites; hardware tiers are tested on
  EC2 and under QEMU.
- The x86 SHA512-extension tier: no EC2 instance has it and it is missing
  from Intel's DOIT list. Those CPUs use the AVX2 + BMI2 kernel.
- README's claim that RustCrypto's `rsa` is open to Marvin; 0.10 fixed it.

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

[0.6.0]: https://crates.io/crates/glomar/0.6.0
[0.5.0]: https://crates.io/crates/glomar/0.5.0
[0.4.4]: https://crates.io/crates/glomar/0.4.4
[0.4.3]: https://crates.io/crates/glomar/0.4.3
[0.4.2]: https://crates.io/crates/glomar/0.4.2
[0.4.1]: https://crates.io/crates/glomar/0.4.1
[0.4.0]: https://crates.io/crates/glomar/0.4.0
[0.3.0]: https://crates.io/crates/glomar/0.3.0
[0.2.0]: https://crates.io/crates/glomar/0.2.0
[0.1.0]: https://crates.io/crates/glomar/0.1.0
