# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Pre-1.0, a minor bump (`0.x`) is where breaking changes land; patch releases stay
compatible.

## [Unreleased]

## [0.4.0] - 2026-11-16

### Added

- P-256, P-384, P-521, X25519 and Ed25519 scalar multiplication on
  [s2n-bignum](https://github.com/awslabs/s2n-bignum)'s `p256_montjscalarmul`,
  `p384_montjscalarmul`, `p521_jscalarmul`, `curve25519_x25519` and
  `curve25519_x25519base` (their `_byte` forms on `AArch64`),
  `edwards25519_scalarmulbase` (Ed25519 signing and key generation, Red25519,
  Elligator2) and `edwards25519_scalarmuldouble` (Ed25519 verification). They
  run on x86-64 with BMI2 and ADX and on little-endian `AArch64`, on Unix
  other than Apple's, and are reported by `cpu::curves`. Elsewhere, macOS and
  iOS included (Mach-O has no form of the table relocations), the curves use
  fiat-crypto as before. The
  machine code is the byte list in each HOL Light proof, vendored at commit
  `421518d` by `tools/vendor.sh` through the new `tools/s2n-asm.py`. That
  tool refuses a proof with axioms or cheats, without a
  `_SUBROUTINE_CORRECT` theorem, or whose `_SUBROUTINE_SAFE` theorem
  (constant time and memory safety) assumes more than the binding provides.
  `tools/vendor.sh` also refuses functions upstream lists as not constant
  time. The binding checks argument sizes at compile time against the
  proof's bounds and probes the proven stack frame first. The point goes in
  blinded, the base point included, so `mul_base` skips the comb on this
  path. The base-point functions read a constant table through PC-relative
  relocations (`R_X86_64_PC32`; `ADRP` and `ADD` on `AArch64`): the table is
  taken from upstream's `.S`, hash-pinned and length-checked against the
  theorem, and linked as a private static the linker must place within
  range. asm-audit checks that the binary holds exactly the vendored bytes
  and table, with each relocation filled in for that table, and doesn't
  descend into them. `tools/ct-audit` now also runs verification's
  double-base multiplication on public operands, so asm-audit checks that
  code too. ADX joins the CPUID features, and `tools/unsafe.allow` gets the
  one naked-function site.
- Benches against [verified-garbage](https://github.com/pyca/verified-garbage)
  (`BENCH_TARGET=verified-garbage`, x86-64 and AArch64): SHA-256, SHA-512,
  SHA3-256, AES-128/256-GCM, ChaCha20-Poly1305, X25519, Ed25519, P-256
  ECDH and ECDSA, and ML-KEM-768/1024. It is unpublished, so it is a git
  dev-dependency pinned to commit `8c40366`.
- `kem`: HQC (`HQC_1`, `HQC_3`, `HQC_5`), as specification 5.1 and its
  reference 5.1.0, whose known answers it matches (the first two of each
  set, vendored in `vectors/hqc`). The decapsulation key is the 32-byte
  `seed_kem`; an encapsulation key must leave `s`'s bits past `n` clear,
  which the reference does not check. Products in `GF(2)[X]/(X^n - 1)` are
  Karatsuba over carry-less multiplies (PCLMULQDQ, PMULL, or portable);
  key generation's fixed-weight sampling goes through masks in fixed
  batches, so only whether a batch fell short (below `2^-200`) is public.
  In `scripts/ct.sh`'s matrix, the stack-residue test and panic-audit.
  Benched (`benches/hqc.rs`) and fuzzed (`fuzz_targets/hqc.rs`, against the
  scheme's own invariants); `fuzzing::kem_encapsulate` now takes a slice,
  as HQC's randomness is `k + 16` bytes.
- The Chinese national algorithms. SM3 (GB/T 32905-2016) as
  `digest::SM3`, `hmac::HMAC_SM3` and `hkdf::HKDF_SM3`, on adds, rotations
  and logic only (scalar, BMI2, Arm SM3 instructions). SM4 (GB/T
  32907-2016) as `cipher::SM4` in the SP 800-38A modes, and
  `aead::SM4_GCM` and `aead::SM4_CCM` (RFC 8998 §2.2); its S-box is AES's
  field inversion through an isomorphism, never a table: GFNI on AVX-512
  (16 blocks) and AVX2 (8), AES-NI on AVX2 (8) and SSE (4), the Arm SM4
  instructions, or AES's bitsliced circuit. SM2 (GB/T 32918) on its own
  curve (fiat-crypto field and scalar): signatures over `SM3(Z_A || M)` in
  `signature::SM2_SM3_ASN1`/`_FIXED` and their `_SIGNING` forms, with
  ECDSA's keys, encodings and hedged nonces, and `signature::sm2_digest` for
  identifiers other than `SM2_DEFAULT_ID`; RFC 8998 ECDH as
  `agreement::ECDH_SM2`; and public-key encryption (GB/T 32918.4-2016,
  `C1 || C3 || C2`) in the new `sm2` module. Not the GB/T 32918.3 key
  exchange. Tested against the standards' examples, RFC 8998 Appendix A,
  OpenSSL's SM2 ciphertext and signature (from RustCrypto's tests), and
  RustCrypto's `sm2`, `sm3` and `sm4` on random inputs, every tier the CPU
  has (Arm tiers under QEMU); fuzzed against them in
  `fuzz_targets/sm.rs`. Covered by `audit`'s `op_sm2`, `op_hashes`,
  `op_aead`, `op_cipher`, `op_mac_kdf` and `op_ecdh`, the stack-wipe scan
  and panic-audit. `benches/sm.rs` benches all three against RustCrypto.
- Ascon (NIST SP 800-232), the whole suite: `aead::ASCON_AEAD128` and its
  `_TAGLEN96`, `_TAGLEN64`, `_TAGLEN32` truncations (§4.2.1), the same four
  with nonce masking (`ASCON_AEAD128_NONCE_MASKING*`, 32-byte keys,
  §4.2.2), `digest::ASCON_HASH256`, and Ascon-XOF128 and Ascon-CXOF128 in
  `digest::AsconXofContext` (customization strings up to 256 bytes). One
  `Ascon-p` (64-bit logic and rotations only, so constant time without
  tables). Keys stop at R6's `2^54` bytes, nonces included, counted over
  seals and failed opens; failed opens at the lower of R5 and the module's
  `2^-57` rule (one for 32-bit tags). Tested against NIST ACVP's
  `Ascon-AEAD128-SP800-232` and `Ascon-Hash256-SP800-232` (whole-byte cases,
  truncated tags, nonce masking and failing ones included; also
  `Ascon-XOF128-` and `Ascon-CXOF128-SP800-232`) and the designers' known
  answers from `ascon-c` (AEAD, Hash256, XOF128, CXOF128), all vendored.
  Differential against `RustCrypto`'s `ascon-aead` 0.6 and `ascon-hash`
  0.4 in `matches_rustcrypto` and `fuzz_targets/ascon.rs`
  (CXOF128, which `ascon-hash` lacks, for split consistency). Covered by the
  stack-wipe scan, `audit`'s `op_aead` and `op_hashes`, and panic-audit,
  whose AEAD pass now walks `aead::ALL_ALGORITHMS`. `benches/ascon.rs`
  benches AEAD128 and Hash256 against `RustCrypto`.
- `hazmat::threefish`: Threefish-256, Threefish-512 and Threefish-1024 (Skein
  v1.3 §3.3), the tweakable block ciphers, one raw block at a time:
  `Threefish256::new(&key)`, then `encrypt_block(&tweak, &mut block)` and
  `decrypt_block`. Additions, rotations and xors only, so constant time
  without tables; the key schedule rotates its key and tweak cycles rather
  than indexing them mod `N_w + 1` and 3. Tested against the Skein team's
  traced encryptions in `skein_golden_kat_short_internals.txt` (vendored
  from their NIST package) both ways, and covered by the stack-wipe scan,
  `audit`'s `op_threefish` and panic-audit. Benched against `RustCrypto`'s
  `threefish` (`benches/threefish.rs`, a tweak per block): on an i7-8750H,
  197, 252 and 200 MiB/s for the three widths (`RustCrypto`: 129, 153
  and 99).
- Brainpool: `agreement::ECDH_BRAINPOOLP256R1`, `ECDH_BRAINPOOLP384R1`
  and `ECDH_BRAINPOOLP512R1`, and ECDSA on each curve
  (`signature::ECDSA_BRAINPOOLP256R1_SHA256_ASN1` and the rest: each curve's
  SHA-2 in both encodings, and the further pairings OpenPGP allows in the
  fixed one) (RFC 5639). Field and scalar arithmetic is fiat-crypto's
  word-by-word Montgomery, generated by the pinned prover-checked generator
  that `tools/vendor.sh` already verifies; points use Renes, Costello and
  Batina's complete formulas for any `a` (Algorithms 1 and 3). Tested
  against Wycheproof's Brainpool ECDH and ECDSA vectors (vendored; the SHA-3
  ones through the fixed-length pairings). Fuzzed against `RustCrypto`'s
  `bp256` and `bp384` (`fuzz_targets/brainpoolp256r1.rs`, `p384r1`), and
  P512r1, which no `RustCrypto` crate has, for consistency; benched against
  them (`benches/brainpool.rs`). To verify only, the shorter digests
  OpenPGP's ML-DSA+ECDSA composites accept:
  `ECDSA_BRAINPOOLP384R1_SHA256_FIXED`, `_SHA3_256_`, and
  `ECDSA_BRAINPOOLP512R1_SHA256_FIXED`, `_SHA384_`, `_SHA3_256_`.
- Legacy algorithms, each with a `# Security` warning in its docs, for the
  data of RFC 4880 OpenPGP, LibrePGP, X.509 and TLS 1.2:
  - `digest::MD5_FOR_LEGACY_USE_ONLY` and `digest::RIPEMD160`, and
    `hmac::HMAC_MD5_FOR_LEGACY_USE_ONLY` and `hmac::HMAC_RIPEMD160`. Tested
    against RFC 1321, the RIPEMD-160 authors' vectors, RFC 2202 and RFC 2286,
    and fuzzed against `RustCrypto`'s `md-5` and `ripemd` in the `hashing`
    and `hmac` targets.
    With them, to verify old OpenPGP signatures only,
    `signature::RSA_PKCS1_2048_8192_MD5_FOR_LEGACY_USE_ONLY` and
    `RSA_PKCS1_2048_8192_RIPEMD160`, their
    `DigestInfo` prefixes checked against OpenSSL's; and for 1024-bit keys
    (PGP 2 and GnuPG 1.x), `RSA_PKCS1_1024_8192_MD5_FOR_LEGACY_USE_ONLY`,
    `_RIPEMD160_`, `_SHA224_` and `_SHA384_`, beside `ring`'s `_SHA1_`,
    `_SHA256_` and `_SHA512_` ones.
  - `cipher::CAMELLIA_128`, `_192` and `_256` (RFC 3713) and
    `cipher::TWOFISH_128`, `_192` and `_256`, in every `cipher` mode but
    XTS, streaming included. Both are constant time without tables:
    Camellia's S-box is computed as its specification defines it, an
    inversion in GF(2^8) over GF(2^4), and Twofish computes its key-dependent
    S-boxes every round, `q0` and `q1` reading their 4-bit tables through a
    tree of masked selects. That costs speed: in CFB on an i7-8750H,
    Camellia-256 runs at 16 MiB/s (`RustCrypto`'s, with tables, 97 MiB/s)
    and Twofish-256 at 9 MiB/s (`RustCrypto`'s 2 MiB/s). MD5 and RIPEMD-160
    hash 590 and 410 MiB/s (`RustCrypto`: 590 and 320).
    Tested against RFC 3713's vectors and S-box, NTT's `t_camellia.txt`
    known answers, Wycheproof's Camellia-CBC, and the Twofish team's
    `ECB_VK`, `ECB_VT` and `ECB_TBL` known answers (all vendored); fuzzed
    against `RustCrypto`'s `camellia` and `twofish`
    (`fuzz_targets/legacy_ciphers.rs`).
  - DSA (FIPS 186-4): `signature::DsaParameters`, `DsaPublicKey` (from
    components or an X.509 SPKI) and `DsaKeyPair`, fixed-length or DER
    signatures, RFC 6979 nonces hedged as ECDSA's are. FIPS 186-4's sizes
    only; 1024-bit `p` verifies but does not sign. Domain parameters are
    checked (`q | p - 1`, `g` of order `q`) but not generated. Tested
    against RFC 6979 §A.2 and Wycheproof's DSA vectors (vendored), fuzzed
    against `RustCrypto`'s `dsa` (`fuzz_targets/dsa.rs`), and covered by the
    stack-wipe scan.
  - `elgamal`: OpenPGP's ElGamal encryption (RFC 4880 §13.1), from
    components. Decryption rejects bad PKCS#1 v1.5 padding implicitly, as
    RSA's does, keyed by `HMAC-SHA256(SHA256(x), c1 || c2)`; it takes
    1024-bit keys, encryption only 2048 bits or more. No key generation,
    which RFC 9580 forbids. Tested against a ciphertext built outside
    glomar, fuzzed for consistency (`fuzz_targets/elgamal.rs`), and covered
    by the stack-wipe scan.
  - `benches/legacy.rs` measures each against `RustCrypto` (ElGamal alone:
    no `RustCrypto` crate has it).
- `glomar-ssh`: an SSH client and server with russh 0.65's API (`client`,
  `server`, `Channel`, `ChannelMsg`, `keys`, ...), on tokio, backed by
  glomar. Key exchange `mlkem768x25519-sha256`, `sntrup761x25519-sha512`
  (also under its `@openssh.com` name; not in russh), RFC 10042's
  `mlkem768nistp256-sha256` and `mlkem1024nistp384-sha384` and RFC 8731's
  `curve448-sha512` (not in russh), `curve25519-sha256` and
  `ecdh-sha2-nistp256/384/521`. A `Preferred` list left with no algorithm
  glomar-ssh implements fails early with `Error::InvalidConfig`; Ed25519,
  ECDSA and RSA-SHA2 keys;
  ChaCha20-Poly1305, AES-GCM and AES-CTR with HMAC-SHA2 (encrypt-then-MAC
  first) or HMAC-SHA1. Strict key exchange against Terrapin, RFC 8308's
  `server-sig-algs`, rekeying, and OpenSSH's private key and
  `authorized_keys` formats. Encrypted OpenSSH keys are read as
  `ssh-keygen` writes them (`bcrypt_pbkdf`, in-house, with AES-CTR, -CBC or
  -GCM) and written with `PrivateKey::to_openssh_encrypted`; PKCS#8 keys,
  plain or PBES2-encrypted (`keys::pkcs8`, `encode_pkcs8_pem*`), PKCS#1
  and RFC 5915 keys are read too. `PrivateKey::random` generates RSA keys
  (4096 bits) with `rsa::KeyPair::generate`. Tested against OpenSSH 10.0's
  `ssh` and `sshd` both ways. With the `zlib` feature, compression: RFC 4253's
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
  `ssh-dss` host and user keys of peers verify when `Preferred::key` lists
  `Algorithm::Dsa`, which the defaults don't; SSH's DSA is 1024 bits, which
  glomar does not sign with, so DSA private keys are refused (tested
  against `openssl`'s signatures). For old peers, and only when listed in
  `Preferred` (`cipher::ALL_CIPHERS` and `mac::ALL_MAC_ALGORITHMS` have
  them all): RFC 5647's `AEAD_AES_256_GCM` and `AEAD_AES_128_GCM`; AES,
  Twofish, 3DES, Blowfish, CAST-128 and IDEA in CBC and CTR, and DES-CBC;
  OpenSSH's UMAC-64 and UMAC-128, plain and encrypt-then-MAC; and
  `hmac-sha1-96`, `hmac-md5`, `hmac-md5-96` and `hmac-ripemd160`, each also
  `-etm@openssh.com`. CBC, 3DES, UMAC and the truncated and MD5 HMACs are
  tested against OpenSSH. A MAC-then-encrypt packet whose decrypted length
  is invalid fails only after as many bytes as a bad MAC would, as in
  OpenSSH (CVE-2008-5161). Signing with SHA-1 RSA or DSA is left out on
  purpose; finite-field DH and OpenSSL's legacy PKCS#5 encryption are not
  supported. Their algorithm names, `client::Config::anonymous` and
  `AgentClient::query_extension`'s contents are left out too, and
  `PrivateKey::random` takes only `OsRng`, so code relying on what would be
  ignored fails to compile instead.
  `scripts/api-compat.sh` checks the API against russh's, with each
  difference in `tools/api-compat-ssh.allow`.
- `glomar-pgp`: OpenPGP with rPGP 0.21's API, backed by glomar. RFC 9580's
  v4 and v6 keys, signatures and messages (SEIPDv1, and SEIPDv2 with OCB,
  EAX or GCM; Argon2 and iterated S2K; cleartext signatures; armor), RFC
  9980's ML-KEM-768+X25519, ML-KEM-1024+X448, ML-DSA-65+Ed25519,
  ML-DSA-87+Ed448 and SLH-DSA, and draft-ietf-openpgp-nist-bp-comp-05's
  composites on P-384, P-521, brainpoolP384r1 and brainpoolP512r1 (not in
  rPGP). ECDSA and ECDH on the Brainpool curves, generated too, and
  GnuPG's ECDH on secp256k1 (not in rPGP). The legacy algorithms of old
  keyrings: DSA (signing with 2048 bits or more; no key generation),
  ElGamal (decryption, and encryption to 2048 bits or more; no key
  generation), RSA signatures from 1024 bits, Camellia (CFB, and GCM in
  SEIPDv2 for Camellia-128 and -256), Twofish, IDEA, Triple DES, CAST5 and
  Blowfish (CFB: SEIPDv1, SED, SKESK v4 and secret keys), MD5 and
  RIPEMD-160 (verification, S2K, and v3 fingerprints, which follow RFC 4880
  §12.2 where rPGP's include the MPI lengths), and PGP 2's MD5-keyed secret
  key protection, v3 keys' per-MPI resynchronized CFB included, and its
  conventional encryption (a bare SED packet, IDEA keyed with the
  passphrase's MD5). GnuPG's Ed448 (`EdDSALegacy`) and X448 (ECDH) v5 keys
  are read, verify and decrypt (not in rPGP). Nothing
  signs with MD5, SHA-1 or RIPEMD-160, nor uses them in the ECDH KDF (RFC
  9580 §9.5, §11.5). LibrePGP's v5 keys and signatures and its OCB
  Encrypted Data packet are read, and draft-wussler-openpgp-forwarding's
  forwardee keys decrypt. `types::Argon2Limits` bounds the Argon2 S2K
  parameters a message or key may ask for (default 2 GiB and 4 passes), so
  callers on untrusted input can lower them (not in rPGP). BZip2 is left
  out on purpose; the forwarding proxy's transformation and persistent
  symmetric keys are not supported. Tested against the samples of RFC 9580 and RFC 9980 Appendix A
  and rPGP's interoperability samples (vendored), by round trips of every
  key type through every message format, against RNP's PGP 2.6.3i v3 key
  (vendored), and against GnuPG for the legacy algorithms and its curves,
  both ways (when `gpg` is installed).
  `scripts/api-compat.sh` checks the API against rPGP's, with each
  difference in `tools/api-compat-pgp.allow`.
- `signature`: the rest of the ECDSA pairings OpenPGP allows (RFC 9580
  §5.2.3.2: a digest at least the curve's size), fixed-length:
  `ECDSA_P256_SHA384_FIXED`, `_SHA512_`, `_SHA3_256_`, `_SHA3_512_`,
  `ECDSA_P384_SHA512_FIXED`, `_SHA3_512_` and `ECDSA_P256K1_SHA384_FIXED`,
  `_SHA512_`, `_SHA3_512_`, each with its `_SIGNING` twin; and, to verify
  only, the shorter digests OpenPGP's ML-DSA+ECDSA composites accept:
  `ECDSA_P384_SHA256_FIXED`, `ECDSA_P384_SHA3_256_FIXED` and
  `ECDSA_P521_SHA3_256_FIXED`.
- `signature::ECDSA_P384_SHA1_ASN1`, to verify TLS 1.2's `ecdsa_sha1` from
  P-384 keys (P-256's and P-521's were already there, as in `aws-lc-rs`).
- `signature::RSA_PKCS1_2048_8192_SHA224`, `_SHA3_256` and `_SHA3_512`, and
  the `RSA_PKCS1_SHA224`, `RSA_PKCS1_SHA3_256` and `RSA_PKCS1_SHA3_512`
  encodings, for OpenPGP. Tested against Wycheproof's RSA SHA-224 vectors.
- `rsa::PrivateDecryptingKey::from_key_pair`: a key pair as a decryption
  key, for formats that keep one RSA key for signing and decryption
  (OpenPGP's).
- `kem`: NTRU Prime, every parameter set of its round-3 submission:
  Streamlined NTRU Prime (`SNTRUP_653` to `SNTRUP_1277`; `SNTRUP_761` is
  OpenSSH's) and NTRU LPRime (`NTRULPR_653` to `NTRULPR_1277`). Neither
  ever fails to decrypt. A port of the submission's reference `kem.c`, one
  core for all twelve, matching each set's known answers (the first two of
  each, vendored).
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
  In `scripts/ct.sh`'s matrix on x86-64 and AArch64, where LLVM had turned
  the reductions' add-back masks into `TBNZ` until they passed an optimiser
  barrier.
- `rsa::KeyPair::from_primes`: a key with `e = 65537` from `p` and `q`,
  deriving the other components as `generate` does, for formats that omit
  `dP` and `dQ`, such as OpenSSH's.
- `argon2`: Argon2d, Argon2i and Argon2id (RFC 9106, version `0x13`), with
  the optional secret key and associated data, and RFC 9106 §4's two
  recommended parameter sets. glomar still allocates nothing: the caller
  passes the memory (`Params::block_count` blocks), wiped before return.
  Lanes run in turn, not in parallel. Argon2i is constant time and in
  `scripts/ct.sh`'s matrix; Argon2d and Argon2id's later passes index memory
  by the password, by design. `BlaMka`'s multiply is built from 16-bit limbs
  on 32-bit targets. An AVX2 kernel (`cpu::blake2`) halves the time:
  Argon2id at 19 MiB and two passes takes 16 ms on an i7-8750H (portable:
  31 ms; RustCrypto's `argon2`: 20 ms). Tested against RFC 9106 §5 and
  RustCrypto's `argon2`, and each tier against the portable code.
- `blake2`: keyed `BLAKE2b` and `BLAKE2s` (RFC 7693) with any output length,
  as a MAC (`Key`, `sign`, `verify`) or a hash (`Context::new`); and
  `digest::BLAKE2B_256`, `BLAKE2B_512` and `BLAKE2S_256`. AVX2 kernels
  (`cpu::blake2`): 3.4 cycles per byte for BLAKE2b and 5.2 for BLAKE2s on an
  i7-8750H (portable: 4.4 and 7.1). Tested against the BLAKE2 team's known
  answers (vendored) and RustCrypto's `blake2`, and each tier against the
  portable code.
- `aead::AES_128_EAX`, `AES_192_EAX` and `AES_256_EAX`: EAX (Bellare,
  Rogaway and Wagner), as in OpenPGP, with nonces of 1 to 128 bytes (16
  recommended) and usage limits from the paper's Corollary 6. Tested against
  Wycheproof's EAX vectors (vendored), fuzzed against the paper's
  construction over RustCrypto's `cmac` and `ctr` (`fuzz_targets/aes.rs`)
  and benched in `benches/aes_extended.rs`.
- `digest::Sha1CheckedContext` and `digest::sha1_checked`: SHA-1 that fails
  on the near-collision blocks of `SHAttered`, `SHA-mbles` and any attack on
  the same 32 disturbance vectors (Stevens and Shumow's detection, as in Git),
  and is plain SHA-1 otherwise. For public data: it branches on the message.
  `tools/sha1dc-gen.py` generates its vectors and checks from
  sha1collisiondetection's pinned `lib/ubc_check.c`, one Rust line per C
  statement (`vendor/sha1dc`); `SHAttered`'s colliding blocks are the test
  vectors.
- Kani proofs of every `unsafe` site that touches memory or enters SIMD
  code (`cargo kani -p glomar --lib`, 67 on x86-64, about four minutes; run
  by `scripts/check.sh`). Dispatch: for any CPUID and XCR0 values, as a
  hypervisor or emulator may report them, each tier is entered only if the CPU and OS
  support every feature its kernels enable (rustc's implied ones included),
  and always if they do; CPUID and XGETBV are modelled from the SDM's
  pseudocode, and each AArch64 tier is proven likewise from `AT_HWCAP`
  (`src/platform/cpu/verify.rs`). The vector loads and stores, each
  generated with its proof, read or write exactly their array. `zero` and
  `overwrite` write exactly what they wipe. Tests check the CPU model and
  the features each tier needs against `std`'s detection on the host, and
  the implied features against `rustc --print cfg`.
- `tools/unsafe.allow`: every `unsafe` site in the workspace, counted per
  file, with what checks it; `scripts/check.sh` fails on any change. Every
  `allow`, `expect` or `warn` of `unsafe_code` counts, and a module-wide one
  fails outright.
- `scripts/cross.sh` runs the AArch64 hardware tiers under QEMU
  (`qemu-aarch64 -cpu max`, which reports every feature they use), against
  the portable code.
- The 64-bit legacy block ciphers, for OpenPGP, SSH, TLS 1.2 and PKCS#12
  data, each with a `# Security` warning (Sweet32): DES and Triple DES under
  `aws-lc-rs`'s names, `cipher::DES_FOR_LEGACY_USE_ONLY`,
  `DES_EDE_FOR_LEGACY_USE_ONLY` (2TDEA) and `DES_EDE3_FOR_LEGACY_USE_ONLY`
  (3TDEA, SP 800-67 Rev. 2), with their `AlgorithmId`s and `DES_KEY_LEN`,
  `DES_EDE_KEY_LEN`, `DES_EDE3_KEY_LEN` and `DES_CBC_IV_LEN` (keys with a
  weak or semi-weak `Ki` or two equal ones, parity aside, are refused, as
  `aws-lc-rs` refuses them, but in `UnboundCipherKey::new`),
  `cipher::CAST5_128_FOR_LEGACY_USE_ONLY` (RFC 2144),
  `cipher::IDEA_128_FOR_LEGACY_USE_ONLY` and
  `cipher::BLOWFISH_128_FOR_LEGACY_USE_ONLY`. Every `cipher` mode but XTS and streaming, with
  the new `OperatingMode::CFB64` (`EncryptingKey::cfb64`, OpenPGP's mode),
  `EncryptionContext::Iv64`/`DecryptionContext::Iv64`, `iv::IV_LEN_64_BIT`
  and 8-byte PKCS#7 blocks. All constant time without table lookups: DES's
  eight S-boxes are read together, a byte lane each, by a tree of masked
  selects over all 64 entries; CAST5's and Blowfish's four 8-to-32-bit
  S-boxes (Blowfish's key-dependent, in its key schedule too) by one tree
  over all 256 entries, the four lanes in each select; IDEA has no tables
  and multiplies mod `2^16 + 1` without branches. CAST5's S-boxes are
  transcribed by script from RFC 2144's text and Blowfish's computed from
  pi. Tested against NIST ACVP's TDES ECB, CBC, CFB64, CFB8, CFB1, OFB and
  CTR vectors (vendored), RFC 2144 B.1, Lai's IDEA example and Eric Young's
  Blowfish vectors, and `RustCrypto`'s `des`, `cast5`, `idea` and `blowfish`
  on random keys (dev-only oracles). Fuzzed against them in CTR and CBC
  (`fuzz_targets/legacy_ciphers64.rs`), benched in CFB64
  (`benches/legacy.rs`, plus Blowfish's key setup), and covered by the
  stack-wipe scan, `audit`'s `op_cipher` and panic-audit.
  ACVP's TDES cases on SP 800-20's weak keys run on a test-only unchecked
  key.
- `cmac::DES_EDE3_FOR_LEGACY_USE_ONLY` (CMAC with 3TDEA, 8-byte tags) and
  its deprecated alias `cmac::TDES_FOR_LEGACY_USE_ONLY`, as in `aws-lc-rs`;
  `cmac::Tag` now holds 8 or 16 bytes. The internal CMAC takes 64-bit
  block ciphers (`R_64 = 0x1b`, SP 800-38B §5.3). Tested against NIST
  ACVP's CMAC-TDES (vendored) and `RustCrypto`'s `cmac`. `api-compat.sh`
  now checks against `aws-lc-rs` with `legacy-des`.
- `aead::AEGIS_128L` and `aead::AEGIS_256` (draft-irtf-cfrg-aegis-aead-18
  §3, §4) with 128-bit tags; 16- and 32-byte nonces. One `aegis!` body over
  each AES tier's lane and `AESRound`: AESENC on AES-NI (VEX-encoded on the
  AVX tiers), AESE+AESMC on Armv8, and bitsliced rounds, four state blocks
  at a time, without AES instructions. Whole blocks go straight between the
  buffer and registers, and seal and open wipe 4 KiB of stack, like
  Ascon-AEAD128. No data limit; forgeries are unlimited at 2^-128 each. Tested
  against the draft's Appendix A vectors (A.1 to A.3, the failing ones
  included) on every tier the CPU has; fuzzed hardware tier against the
  bitsliced one (`fuzz_targets/aegis.rs`), benched against the `aegis`
  crate (libaegis) in `benches/aegis.rs`, and covered by the stack-wipe
  scan, `audit`'s `op_aead` and panic-audit.
- `dhe`: finite-field Diffie-Hellman over RFC 7919's `FFDHE2048` to
  `FFDHE8192` and RFC 3526's `MODP2048` to `MODP8192` (g = 2), as SP 800-56A
  Rev. 3 computes it: `PrivateKey::generate` (short exponents of `2s` bits,
  at least RFC 7919's sizes), `from_private_key` (`1 <= x < (p - 1) / 2`),
  `compute_public_key` and `agree` (peer keys in `[2, p - 2]`, secrets
  zero-padded to `p`'s length). On `ffc`'s constant-time Montgomery
  exponentiation. The primes are transcribed by script from the RFCs'
  text, which also checked `p` and `(p - 1) / 2` prime and `p = 7 mod 8`.
  Tested against known answers computed with Python's `pow` and by
  agreement in every group; fuzzed for consistency
  (`fuzz_targets/dhe.rs`), benched (`benches/dhe.rs`), and covered by the
  stack-wipe scan, `audit`'s `op_dhe` and panic-audit.
- `aead::CAMELLIA_128_GCM` and `aead::CAMELLIA_256_GCM`: GCM over Camellia,
  as in TLS's RFC 6367 suites, for legacy protocols only. Checked against
  `RustCrypto`'s `AesGcm<Camellia>` in `matches_rustcrypto`, and covered by
  the stack-wipe scan and `audit`'s `op_aead`.
- `glomar-rustls`: FFDHE groups `FFDHE2048` to `FFDHE8192` (RFC 7919) for
  TLS 1.3 and 1.2; the `TLS_DHE_RSA_*` suites with AES-GCM, ChaCha20-Poly1305
  and AES-CCM (RFC 5288, 7905, 6655); Brainpool groups for TLS 1.3 (RFC
  8734, `BRAINPOOLP256R1TLS13` and up) and 1.2 (RFC 7027,
  `BRAINPOOLP256R1` and up); ECDSA on the Brainpool curves for signing,
  handshakes (TLS 1.3, `0x081a`–`0x081c`) and certificates; and the six
  Camellia-GCM suites of RFC 6367 (ECDHE-ECDSA, ECDHE-RSA, DHE-RSA). All in
  `ALL_*` and `SUPPORTED_SIG_ALGS` only, not in `default_provider`. TLS 1.3
  FFDHE shares must be padded to `p`'s length (RFC 8446 §4.2.8.1); TLS 1.2
  takes them unpadded and strips the secret (RFC 5246 §8.1.2). New
  `tests/external.rs`: every new suite, group and scheme handshakes both ways
  with OpenSSL 3.5 (`s_server`, `s_client`) and, for Camellia-GCM, GnuTLS
  3.8 (`gnutls-serv`, `gnutls-cli`; under `$GLOMAR_GNUTLS_ROOT`); OpenSSL
  mints the certificates. Skipped when a tool is missing. RFC 10015 forbids
  FFDHE (`DHE`) suites in TLS 1.2; they stay in `ALL_CIPHER_SUITES` only, as
  a fallback for legacy peers.
- `hmac::HMAC_ASCON_HASH256`: HMAC over Ascon-Hash256 with its 8-byte rate
  as the block, as `RustCrypto`'s `SimpleHmac` does. No standard fixes the
  block, so it matches no other implementation known. Checked against
  `SimpleHmac<AsconHash256>` in `matches_rustcrypto_incrementally`.
- `tls_cbc`: TLS 1.2 MAC-then-encrypt CBC records (RFC 5246 §6.2.3.2) for
  AES-128/256, Camellia-128/256 and Triple DES with HMAC-SHA-1 or
  HMAC-SHA-256, and AES-256 and Camellia-256 with HMAC-SHA-384
  (`AES_256_CBC_SHA384`, `CAMELLIA_256_CBC_SHA384`), for legacy peers only.
  `OpeningKey::open_in_place` takes the same time for every record of a
  length (Lucky Thirteen): masked padding
  check, an HMAC that compresses the most blocks the record could need and
  keeps the state at the real end (as BoringSSL's
  `EVP_tls_cbc_digest_record`), a masked MAC scan, and one error for every
  failure. Records with every valid padding length checked against
  `RustCrypto`'s HMAC; tampering with the MAC input, MAC, padding or length
  fails. A dudect-style Welch's t-test on same-length records (padding 0,
  padding 255, bad padding; 10^6 samples per pair) gave |t| < 3 for each
  MAC (|t| ≤ 1.2 for SHA-384), against |t| > 100 for an injected Lucky
  Thirteen leak and |t| ≈ 130 for a plain HMAC over the real length.
  Fuzzed against a reference over RustCrypto's `cbc` and `hmac`
  (`fuzz_targets/tls_cbc.rs`: each opens what the other seals, and both
  agree on tampered and arbitrary records) and benched in
  `benches/aes_extended.rs`. Opening is in `scripts/ct.sh`'s matrix
  (`audit`'s `op_tls_cbc`, for AES with SHA-1, SHA-256 and SHA-384, and
  Triple DES), and both keys are in panic-audit.
- `umac`: UMAC-32, -64, -96 and -128 (RFC 4418) with AES-128, as `Key`,
  `sign` and `verify` with nonces of 1 to 16 bytes; OpenSSH's `umac-64` and
  `umac-128` use it. Not in `ring` or `aws-lc-rs`. The arithmetic modulo
  2^36 − 5, 2^64 − 59 and 2^128 − 159 is fiat-crypto's Montgomery code,
  generated by `tools/vendor.sh` (`src/umac/field.rs`), with keys in
  Montgomery form so each Horner step is one fiat multiply and add; tested
  against shift-and-add on random values, 0 and p − 1. Tested against RFC
  4418's appendix (Errata ID 3507's `'a' * 2^25` included, the one case
  that reaches L2-HASH's 128-bit prime), and UMAC-64 and -128 against
  OpenSSH through `glomar-ssh`. Fuzzed for self-consistency
  (`fuzz_targets/umac_kmac.rs`), benched in `benches/mac.rs` with KMAC, and
  in `scripts/ct.sh`'s matrix (`audit`'s `op_umac`), the stack-wipe scan
  and panic-audit.
- `glomar-rustls`:
  - TLS 1.3 `TLS13_AEGIS_128L_SHA256` (`0x1307`, draft-denis-tls-aegis) and
    the Ascon suites `TLS13_ASCONAEAD128_SHA256`,
    `TLS13_ASCONAEAD128_ASCONHASH256`, `TLS13_AES_128_GCM_ASCONHASH256` and
    `TLS13_AES_128_CCM_ASCONHASH256` (`0x006e`–`0x0071`). AEGIS-128L and
    Ascon-AEAD128 take 16-byte record IVs; their suites' HKDF derives the IV
    with the key, since rustls's is 12 bytes. Checked against
    draft-denis-tls-aegis-07's key schedule vector; the Ascon suites have no
    vectors or other implementation to check against. No QUIC.
    `TLS_AEGIS_256_SHA512` does not fit rustls's 32-byte key slot.
  - The CBC suites with SHA-1 and SHA-256 MACs over `tls_cbc`: ECDHE-ECDSA
    and ECDHE-RSA with AES-128/256-CBC-SHA, AES-128-CBC-SHA256,
    Camellia-128-CBC-SHA256 and 3DES-EDE-CBC-SHA, and DHE-RSA with all nine.
    rustls can't negotiate `encrypt_then_mac`, so RFC 9325 §4.2 discourages
    them. Triple DES connections close after `2^13` records (Sweet32).
  - `SECP256K1` (`0x0016`) for TLS 1.2.
  - `CLIENT_AUTH_SIG_ALGS`: `SUPPORTED_SIG_ALGS` plus RFC 9963's
    `rsa_pkcs1_sha*_legacy`, for servers verifying TLS 1.3 clients whose RSA
    keys sign only PKCS #1 v1.5. Never for clients, which RFC 9963 forbids
    from offering them.
  - RFC 8998's ShangMi profile: `TLS13_SM4_GCM_SM3` (`0x00c6`) and
    `TLS13_SM4_CCM_SM3` (`0x00c7`), group `CURVESM2` (`0x0029`), and
    `sm2sig_sm3` (`0x0708`) signing and verifying. `CertificateVerify` uses
    the identifier `TLSv1.3+GM+Cipher+Suite`, certificates
    `1234567812345678`. SM2 keys load from PKCS #8 and SEC 1. Checked with
    an SM2 chain and key that OpenSSL minted; no OpenSSL or GnuTLS build
    here speaks RFC 8998 in TLS, so the handshake is ours at both ends.
  - `CURVESM2MLKEM768` (`0x11ee`, draft-yang-tls-hybrid-sm2-mlkem).
  - RFC 9150's integrity-only `TLS13_SHA256_SHA256` (`0xc0b4`): records in
    the clear with an HMAC-SHA-256 tag. Its 32-byte key and IV overflow
    rustls's key slot, so its HKDF hands over the traffic secret and the
    record layer derives both. `TLS_SHA384_SHA384` can't fit.
  - The `CBC_SHA384` suites: ECDHE-ECDSA and ECDHE-RSA with AES-256 and
    Camellia-256. Their 48-byte MAC keys overflow rustls's key slot, so
    their PRF reorders the key block and the record layer rejoins them.
  - TLS 1.2's `rsa_pkcs1_sha1` and `ecdsa_sha1`, verification only, in
    `SUPPORTED_SIG_ALGS`, for legacy servers. RFC 9155 forbids them;
    certificates signed with SHA-1 are still rejected. Checked against
    OpenSSL servers restricted to each.
  - All in `ALL_*` only. The handshake matrix now also exchanges data after a
    `KeyUpdate` for every TLS 1.3 suite.
- Tamper tests for every signature family (ECDSA on each curve, SM2,
  Ed25519, Ed448, ML-DSA, SLH-DSA, RSA PKCS#1 v1.5 and PSS): no truncated,
  extended or bit-flipped signature, public key or message verifies, parsed
  or unparsed; and a damaged PKCS#8 or RFC 5915 private key (signing or
  ECDH) is rejected or loads the same key, never another. RSA public-key
  bounds (modulus length, leading zero, parity; exponent range) are checked
  with their reasons, the 2048-bit minimum through a parsed key. Red25519's
  import, export and Ed25519 conversion are tested.
- Fuzz targets for the parsers of untrusted input outside the core:
  `fuzz_targets/pgp.rs` (glomar-pgp messages with decompression and password
  decryption, keys with a serialize-and-reparse check, detached and
  cleartext signatures) and `fuzz_targets/ssh_keys.rs` (glomar-ssh public
  keys, certificates, OpenSSH and PKCS#8 private keys).
- Gates: `check.sh` runs the whole core suite in release with fat LTO, not
  only the stack test, and `cargo audit`; `cross.sh` runs the core suite on
  i686, not only builds it. Tests for `rsa::KeyPair::from_primes`'s size
  bounds and the DRBG self-test's failure verdict, which mutation found
  untested.
- Gate completeness checks. `tools/ct-coverage.py`: every function glomar
  compiles that `tools/ct-audit` never links, so neither Valgrind nor
  asm-audit sees it, is counted per file in `tools/ct-coverage.allow` and
  tagged public, glue or GAP (1764 functions, 116 files; the GAPs are the
  known holes). `tools/declassify.allow` lists each declassify site by
  function, and marks those ct-audit runs: the debug build records the sites
  it reaches, and `scripts/ct.sh` fails if that set changes.
  `tools/panic-scan.py` follows the relocations of glomar's whole rlib to
  any panic, for functions panic-audit never links: on every panic-audit
  config, a `std` build and the cross targets' ELF builds.
- Gates: `ct.sh`'s probe plants a secret-indexed load too, which Valgrind
  must report, and `asm-audit --self-test` checks its instruction lists on
  known verdicts. Valgrind skips are declared per target CPU; any other
  fails. The unsafe gate also counts `unsafe` blocks, fns and impls per file
  and catches `allow(…, unsafe_code)` in a list. `check.sh` lints and tests
  `glomar-ssh`'s and `glomar-pgp`'s optional features, runs the ignored slow
  tests (in release) and `glomar-rustls`'s SLH-DSA certificate test, audits
  `fuzz/Cargo.lock`, checks the MSRV, and fails if Kani verifies fewer
  harnesses than expected. `cross.sh` runs every core test under QEMU
  AArch64, not a module list, as `check.sh`'s software-tier run does.

### Fixed

- `umac` branched on secrets in optimised builds: LLVM turned fiat's
  selects modulo `2^36 - 5` into branches, or into `VBLENDVPD` (not in
  Intel's DOIT list), inside L3-HASH's and key setup's loops. Those calls
  stay out of line now, and `scripts/ct.sh` passes on them.
- `glomar-ssh` could lose the end of a channel's data when its reader lagged:
  a closed channel was removed with the messages kept for that reader, Close
  included. They are now handed over as the reader makes room.
- `SystemRandom` with `std` kept a panic path: the thread's DRBG was
  initialised with `OnceCell::get_or_init`, which panics on reentrancy.
  panic-audit builds without `std`, so only `tools/panic-scan.py` saw it.
- `rsa::KeyPair::generate` and `PrivateDecryptingKey::generate` failed with
  `Unspecified` about once in 2300 calls: FIPS 186-5 §A.1.3 gives up on a
  prime after `5 * bits` candidates, which happens with probability about
  `2^-12` (the code claimed `2^-21`). Key generation now starts again, as
  it does for a small `d`.
- CAST5 and Blowfish S-box lookups (`block::sbox::lookup4`) branched on
  secret index bits at `opt-level=3` with fat LTO: LLVM turned the 0 or
  all-ones select masks into a branch. Each mask now passes a barrier;
  Valgrind and asm-audit flagged it.
- `PaddedBlockDecryptingKey` chose PKCS#7 or ISO 10126 unpadding through a
  function pointer, which asm-audit can't follow; it is now a branch on
  the key's padding.
- CFB8 and CFB1 now compute each keystream byte in a function of its own.
  Inlined, LLVM hoisted the cipher's tier dispatch out of the loop as a
  jump target spilled to the stack, which asm-audit can't resolve, for AES
  and SM4.
- x86 detection ran XGETBV on a CPUID reporting OSXSAVE without XSAVE, which
  raises `#UD` (the SDM's XGETBV), and read leaf 1 when CPUID's highest leaf
  is 0, where it returns the vendor string. A VM or emulator reporting
  either crashed glomar's first call. Both found by the new Kani proofs.
- The register wipe cleared `ZMM16`-`ZMM31` with 128-bit EVEX forms, which
  need AVX-512VL, after checking only AVX-512F: an illegal instruction on
  Xeon Phi or a VM that hides VL. Without VL it now uses the 512-bit forms.
- The stack wipe could miss a signal frame: one taken at a call's peak
  writes every register below the peak, and a small call's spare depth
  (a quarter and 1 KiB) can be less than the frame (1.8 KiB on an AVX2
  Linux host, more with AVX-512). The wipe now also covers the kernel's
  `AT_MINSIGSTKSZ` (4 KiB where it isn't reported). It also zeroes the
  caller-saved general-purpose registers before the stack, not after, so a
  signal during the wipe can't spill them below it.
- On AArch64 builds with SVE enabled (`target-cpu=neoverse-v1` and the
  like), the register wipe left the SVE predicates `P0`-`P15`, which LLVM's
  vectorised compares can leave secret. It now clears them, as x86 clears
  its AVX-512 masks.
- RSA decryption's time depended on the message's length: it copied just
  the message out of the decrypted block. With PKCS#1 v1.5's implicit
  rejection, that tells a valid message of a known length (TLS's 48-byte
  premaster secret) from a rejected ciphertext's pseudo-random one, a
  Bleichenbacher oracle for an attacker who can time enough decryptions. The
  whole block is now shifted into place on masks, as OpenSSL does, and
  `ct-audit` checks the shift. `decrypt_session_key` was not affected.
- KWP unwrapping branched on the secret padding length in debug builds:
  core's precondition check of `wrapping_shl`'s shift count. The shift is a
  rotate now, which has no check.
- `glomar-ssh`'s OpenSSH tests failed or hung with OpenSSH before 10.0
  (Ubuntu 24.04 has 9.6) and found an extracted `sshd`'s libraries only on
  x86-64. They skip the suites and key types the local OpenSSH lacks
  (`ssh -Q`), set `SshdSessionPath` and `SshdAuthPath` only where those
  binaries exist, use the host's library directory, and fail after 120 s
  without progress instead of hanging `scripts/check.sh`.
- `tools/asm-audit` failed every AVX-512 build with binutils 2.42 (Ubuntu
  24.04), whose objdump prints an `{evex}` pseudo-prefix on EVEX encodings
  of VEX instructions; it is skipped like other prefixes now.
- `scripts/check.sh` ran each panic-audit binary after linking it, so a
  fixed-CPU build beyond the host (now `x86-64-v4`) died with `SIGILL`. The
  link is the proof; the binary runs only where the CPU has the target's
  features.
- `scripts/check.sh`'s panic audit failed to link in every configuration:
  `tls_cbc`'s MAC copy kept a length-mismatch panic, and with overflow
  checks on, unbounded counters (`(0u32..)`, `enumerate`) in HQC, PKCS#7
  unpadding, SM4, SM2's KDF and CAST5's key schedule, the signal-frame
  rounding of the stack wipe and shifts in UMAC and the CAST5 and Blowfish
  S-box lookup kept overflow panics LLVM couldn't rule out. SM2 encryption
  and decryption now reject a message longer than the KDF's 32-bit counter
  allows (`(2^32 - 1) * 32` bytes, §5.4.3) instead of reaching one.
- `scripts/ct.sh` failed at `opt-level=z`, where LLVM keeps a `DIV` for a
  division by a constant: the lengths of `chunks`, `skip(1)` and zips over
  slices of 3- or 40-byte rows in HQC, `tls_cbc`'s MAC output, CAST5's key
  schedule and the Weierstrass table lookups. Only public lengths were
  divided; those loops no longer divide at all. On `x86-64-v3`, LLVM turned
  the branches on SM4's public affine-matrix bits into masked stores
  (`VPMASKMOVQ`, not in Intel's DOIT table); they are masks now. In the
  debug build, IDEA's multiplication, DES's P permutation, SM4's
  decryption key schedule and the CAST5 and Blowfish S-box masks narrowed
  secrets with `try_from`, whose unoptimised range check branches on them.
  On SVE (`neoverse-v1`), ElGamal decryption's last copy became a loop
  dividing its public length by a vector length spilled to the stack,
  beyond what asm-audit can prove; it is a `memcpy` now.
- The `aead` docs said a failed open zeroes all of `in_out`; it zeroes the
  plaintext area and leaves the trailing tag, as it always has. The docs
  now say so.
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

- MSRV is Rust 1.95 (was 1.94).
- `glomar-pgp`'s ZIP and ZLIB packets and `glomar-ssh`'s `zlib` feature
  compress and decompress with deflate-turbo instead of `miniz_oxide`.
- `scripts/check.sh` is faster: tests build with an optimised `checked`
  profile that keeps debug assertions and overflow checks, panic-audit's
  configs build in parallel as memory allows, Kani runs its harnesses in
  parallel, and the panic coverage and probe reuse the default config's
  build. `--quick` runs formatting, the allowlists, clippy, the tests and
  the default panic-audit configs. `scripts/ct.sh` skips Valgrind on a
  binary that already passed on this CPU. Each gate stamps its pass with the
  tree's state, and `scripts/status.sh` lists which are current.
- `kem`'s inline ciphertext storage grows to HQC-5's 14421 bytes. Its
  encapsulation keeps the ciphertext out of the wiped stack, which lowers
  ML-KEM-1024 encapsulation's peak to about 24 KiB; HPKE's buffers are sized
  to its own KEMs, not every KEM's. SECURITY.md's stack table matches the
  wipe depths again (KEM keys 96 KiB, RSA keys 140 KiB, KEM operations 48 or
  64 KiB).
- README, crate docs and crates.io metadata: the README lists
  `glomar-ssh` and `glomar-pgp` next to `glomar-rustls`, says when to use
  something else (no audit, no FIPS validation, slower elliptic curves),
  and states that nothing allocates. The rename snippets now say `0.4`
  (they said `0.2` and `0.1.0`). Descriptions, keywords and categories
  (`no-std::no-alloc`, `wasm`, `embedded`, `email`) say what each crate
  is and what it replaces.
- **Breaking:** `chacha`, `poly1305`, `siphash` and `elligator2` moved
  from the crate root to `hazmat`, with the new `threefish`: raw
  primitives that are easy to misuse alone, which neither `ring` nor
  `aws-lc-rs` exposes. Only the path changed.
- One rule for `_FOR_LEGACY_USE_ONLY`, as `ring` uses it: broken, or
  withdrawn or disallowed by NIST. So CAST5, IDEA and Blowfish carry it, as
  3DES does (64-bit blocks, Sweet32), and RIPEMD-160's RSA verifier, like
  `digest::RIPEMD160`, does not. The crate docs state the rule.
- ECDSA statics are rows of one table that generates their docs (curve,
  digest, format, which of `ring` and `aws-lc-rs` has it, verification
  only), and `signature` re-exports them all without listing them; a test
  checks each name against its row.
- `aead`'s docs explain the suffixes: CCM's count bytes, OCB's and Ascon's
  `_TAGLEN` bits.
- Elliptic-curve performance, on fiat's arithmetic as before (i7-8750H,
  before → after, µs):
  - Ed448 key generation and signing use a four-tooth comb with a per-call
    blinded table, as the Weierstrass curves do, instead of 4-bit windows;
    X448 key generation is `[k]B` on edwards448 mapped by RFC 7748's
    4-isogeny (`u = y^2/x^2`, which takes `B` to `u = 5`) instead of a
    ladder; verification uses width-5 NAFs; p448 inversion and square roots
    use an addition chain. X448 555 → 428, Ed448 sign 292 → 162, verify
    404 → 318 (`RustCrypto`: 960, 495, 1101; `cx448`: 1065, 1052, 2725).
  - Curve25519 points use ref10's completed, projective and Niels forms;
    the base table is affine Niels, built at compile time, and verification
    reads a static width-8 table for `B`. A `Loose` field element feeds
    sums into fiat's multiply without a carry, in these formulas and in the
    X25519 and X448 ladder. Ed25519 sign 20.0 (ring 25.2), verify 55.2
    (ring 46.9); X25519 78.6 (ring 63.2).
  - Weierstrass curves (NIST, secp256k1, Brainpool, SM2). Doublings are
    Jacobian (exception-free on these odd-order curves). The Montgomery
    field and scalar operations are inlined into the formulas, and P-256,
    P-384 and P-521 field inversions use addition chains (P-384 key
    generation 2.5% faster, P-256 within noise). Then:
    - `[k]G` (key generation, signing) is a signed comb of 6 teeth
      (Hamburg, ePrint 2012/309), so no column is the identity. It reads
      32 static affine entries per curve (`src/weierstrass/comb/`, from
      `tools/comb-gen.py`) and maps them per call onto the isomorphic curve
      `(λ²x, λ³y)` for a secret `λ` before selecting, so no selected entry
      repeats across calls, as before. The comb uses mixed Jacobian
      additions and keeps the complete formulas only for the last
      `6⌈N/6⌉ − N + 1` columns, the only ones where a sum can meet an
      exception.
    - Variable-base `[k]P` (ECDH) uses signed odd 5-bit windows (Joye and
      Tunstall) over a blinded Jacobian table of `[1]P … [31]P`, so no digit
      is zero. It uses Jacobian additions throughout and the complete
      formulas on the last window only.
    - Verification adds `[u1]G` column by column from the same static
      entries, sharing `[u2]Q`'s doublings, with mixed additions. Its
      coincidences are handled on public values (`tools/declassify.allow`).
    Earlier in this cycle (criterion), ECDH/sign/verify: P-256
    265/101/193 → 218/99/150, P-384 851/306/610 → 635/280/431, P-521
    975/409/765 → 773/437/570. The comb and windows then, sign/verify/ECDH
    (key generation and agreement), per call: P-256 98/149/223 →
    64/131/177 (`aws-lc-rs` 24/52/61), P-384 305/474/734 → 192/426/570
    (97/204/204), P-521 412/550/801 → 261/506/592 (183/338/291),
    brainpoolP256r1 122/184/288 → 71/163/214 (`RustCrypto` sign/verify
    286/266), P384r1 365/562/879 → 204/509/658, P512r1 811/1321/2004 →
    460/1214/1526.
  - The Ed448 variable-base `Point::mul`, now unused, is gone.
  - Ed25519 verification rejects a small-order `A` or `R` by its encoding,
    against the eight canonical encodings of the points of order dividing
    8, instead of computing `[8]P` for each: the same signatures verify,
    about 3% faster.
- `cipher::UnboundCipherKey` and the keys built from it hold Blowfish's
  4 KiB of S-boxes inline (no allocator), so every one is that large; key
  setup now wipes 36 KiB of stack (`stack::CIPHER_KEY`) instead of 24 KiB.
  `cipher::Algorithm::block_len` is 8 for the 64-bit ciphers.
- `tools/api-compat.py` passes `?Sized` and bounds the reference's imply
  through a blanket impl (`RngCore` for rand's `Rng`).
- `scripts/api-compat.sh` documents rPGP in a crate of its own, its `kem`
  pinned to 0.3.0-pre.0: rPGP's ml-kem 0.2 breaks on russh's kem 0.3.0,
  which semver lets one lockfile pick for both.
- `rand`: the default source is now a DRBG tree after SP 800-90C §7, no
  longer trusting the OS alone. Its root, an RBG2(NP) `HMAC_DRBG` with
  SHA-512, is seeded once per process (per `Drbg` without `std`) from the
  OS CSPRNG and a CPU-jitter entropy source, concatenated, each bringing
  512 bits on its own (3s/2 = 384 needed), so it holds if either source
  does. The jitter source is now SP 800-90B-shaped: the repetition count
  and adaptive proportion tests (α = 2^-30, constant-time) on every raw
  sample, the first 1024 as the start-up test, and SHA-512 conditioning to
  full entropy at a credited 1/4 bit per sample. Before, its raw samples
  went into the personalization string, untested and uncredited. `Drbg` is
  now AES-256 `CTR_DRBG` (no derivation function) seeded from the root,
  still reseeded from the OS before every request, and checked against
  ACVP's `ctrDRBG` vectors (now vendored). Known-answer tests of both
  mechanisms run before the root's first use. `SystemRandom::fill` of 32
  bytes went from 6.9 µs to 0.35-0.4 µs on x86-64 (1 µs on Graviton4), its
  stack wipe from 24 KiB to 6 KiB, and a thread's `Drbg` from 7 ms
  to 4-7 µs; the process's first takes 40-75 ms to collect jitter. A host
  whose cycle counter fails the health tests (an emulated counter) now
  gets an error from the default source; `--cfg glomar_rng="os"` opts out.
  `scripts/jitter.sh` and `tools/jitter-dump` also run the whole source
  1000 times, counting health-test failures and timing each output, and
  `ea_restart` now runs at the lower of the estimate and the claimed
  entropy (SP 800-90B §3.1.3); SECURITY.md has the results on five EC2
  instance types.
- README no longer cites RustCrypto's `rsa` as open to the Marvin attack
  (RUSTSEC-2023-0071); 0.10 fixed it.
- `tools/asm-audit` (was `tools/asm-audit.py`) also audits AArch64 machine
  code, against Arm's `PSTATE.DIT` list (2026-09, SVE included), with the
  same reachability, straight-line kernels and resolution of indirect
  branches and jump tables as on x86-64. Its reviewed exceptions are listed
  in SECURITY.md. `scripts/ct.sh` runs it on both, and on AArch64 also
  builds for `neoverse-v1` and `neoverse-v2` (SVE) and `apple-m4`. A build
  beyond the baseline that stops Valgrind at an instruction it can't
  decode (SVE, SHA-512 and SHA-3 in Valgrind 3.22, so `native` on
  Graviton4) gets asm-audit only, and says so; before, `ct.sh` failed
  there.
- `scripts/check.sh`'s panic audit also builds for `x86-64-v4` on x86-64
  and `neoverse-v2` on AArch64, the code `native` gives on AVX-512 and SVE
  hosts.
- `scripts/ct.sh` audits `x86-64-v4`, `sapphirerapids` and `znver5` machine
  code with asm-audit, and skips Valgrind (which has no AVX-512) for any
  build that enables AVX-512. Before, its `native` configuration died with
  `SIGILL` on an AVX-512 host.
- `tools/asm-audit` accepts the AVX-512 instructions in Intel's DOIT
  table that LLVM emits (mask instructions, EVEX compares and mask tests,
  two-table permutes, down-converts, masked blends, IFMA, GFNI, VBMI2
  shifts and rotates in every element size, `VINSERTI64X2` and
  `VINSERTI32X8`), the horizontal adds `PHADDW`, `PHADDD` and `PHSUBD`,
  and, as reviewed exceptions, VBMI byte permutes, `VPCMPD`, `VMOVW`,
  `VMOVLPD`, `BEXTR` and SSE4a's `EXTRQ` and `INSERTQ`.
- `tools/asm-audit` follows pointers spilled to the red zone (below
  `rsp`, in leaf functions), as LLVM does with CFB1's jump table on AES's
  tier at `target-cpu=native`.
- `tools/asm-audit` on AArch64 follows a jump target across a call to an
  outlined fragment (`OUTLINED_FUNCTION_*`, `opt-level=z`) that runs straight
  to its `ret`: such a call clobbers only the registers the fragment writes.
  The streaming API's cipher dispatch is one.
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
- All inline assembly is in `src/platform/asm/`, one file per architecture,
  and `unsafe` only in `src/platform`. The register clears use
  `clobber_abi("C")` instead of hand-written output lists, and one list per
  instruction for their template. The jitter source's counters moved there
  too.
- `Proves` is sealed: only `platform::cpu` can make a type prove a tier.
- POLYVAL and GHASH keys keep their powers in one array outside the tier
  enum, so they are always initialised and wiped by a plain volatile store.
  The raw-byte wipe of the enum (and its `unsafe`) is gone.
- 32-bit x86 wipes its stack in assembly too, as x86-64 does.
- On targets without inline asm (WebAssembly, PowerPC, MIPS, SPARC, …) a
  wipe is a `memset` (`memory.fill` on WebAssembly) kept by `black_box` and a
  volatile read that is not inlined, as the `zeroize` crate does there,
  instead of one volatile store per byte.

### Removed

- The `cx448` dev-dependency, a bench comparison only. Its rand_core 0.6
  pulled a second `getrandom` into `glomar-pgp`, and its `crypto-bigint`
  0.5.5 carries RUSTSEC-2026-0387.
- Miri: `scripts/miri.sh`, the Miri transcriptions of the x86 SHA-NI and
  SHA512 and Arm AES, SHA and SHA-3 instructions, and every `cfg(miri)`
  (about 1,250 lines). Kani proves the `unsafe` sites; the hardware tiers
  are tested on EC2 and, for AArch64, under QEMU.
- The x86 SHA512-extension tier (`VSHA512RNDS2`, for SHA-384 and SHA-512).
  Only Arrow Lake and Lunar Lake have it, no EC2 instance does, so no test
  could run it; it was also missing from Intel's DOIT list. Those CPUs use
  the AVX2 + BMI2 kernel.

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
