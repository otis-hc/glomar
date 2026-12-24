//! Pure-Rust cryptography with the APIs of [`ring`] 0.17 and [`aws-lc-rs`] 1.x.
//!
//! - No C, no build script, no allocator; `no_std` works.
//! - Constant time is checked on the compiled machine code (x86-64, `AArch64`).
//! - Post-quantum (ML-KEM, ML-DSA, SLH-DSA, hybrid KEMs, HPKE), modern and
//!   legacy algorithms in one crate.
//!
//! <div class="warning">
//!
//! Not independently audited. Any 0.x release may break the API.
//! [`SECURITY.md`] says what is guaranteed, what is best effort and what is
//! out of scope.
//!
//! </div>
//!
//! # Quick start
//!
//! Existing `ring` or `aws-lc-rs` code switches with a dependency rename:
//!
//! ```toml
//! ring = { package = "glomar", version = "0.6" }
//! # or
//! aws-lc-rs = { package = "glomar", version = "0.6" }
//! ```
//!
//! HPKE with a hybrid post-quantum KEM:
//!
//! ```
//! use glomar::hpke::{Aead, Kdf, Kem, Suite};
//!
//! let suite = Suite::new(Kem::MlKem768X25519, Kdf::HkdfSha256, Aead::Aes128Gcm);
//! let (public_key, private_key) = suite.generate_key_pair()?;
//!
//! let (enc, mut sender) = suite.setup_sender(public_key.as_ref(), b"info", None)?;
//! let mut message = b"hello".to_vec();
//! sender.seal_in_place_append_tag(b"aad", &mut message)?;
//!
//! let mut recipient = suite.setup_recipient(enc.as_ref(), private_key.as_ref(), b"info", None)?;
//! assert_eq!(recipient.open_in_place(b"aad", &mut message)?, b"hello");
//! # Ok::<(), glomar::error::Unspecified>(())
//! ```
//!
//! Protocol crates built on glomar: [`glomar-rustls`] (rustls provider),
//! [`glomar-ssh`] (`russh` API), [`glomar-pgp`] (rPGP API).
//!
//! # Modules by task
//!
//! | Task | Module |
//! |---|---|
//! | Encrypt and authenticate | [`aead`]; [`hpke`] to a public key |
//! | Encrypt without authenticating | [`cipher`], [`hazmat::chacha`] |
//! | Hash, XOF | [`digest`], [`blake2`] |
//! | MAC | [`hmac`], [`cmac`], [`gmac`], [`kmac`], [`umac`], [`blake2`] |
//! | Short-input keyed hash (`SipHash`) | [`hazmat::siphash`] |
//! | Derive keys | [`hkdf`], [`pbkdf2`], [`kdf`], [`tls_prf`], [`gost`] |
//! | Hash passwords | [`argon2`], [`pbkdf2`] |
//! | Wrap keys | [`key_wrap`], [`gost`] |
//! | Key agreement | [`agreement`]; [`kem`] (post-quantum); [`dhe`] (finite field) |
//! | Hide X25519 keys as random bytes | [`hazmat::elligator2`] |
//! | Sign and verify | [`signature`], [`rsa`] |
//! | Encrypt to a public key | [`hpke`], [`crypto_box`], [`rsa`], [`sm2`], [`elgamal`] |
//! | Random bytes | [`rand`] |
//! | Wipe secrets from memory, stack and registers | [`zeroize`] |
//! | Check which CPU path is in use | [`cpu`] |
//! | Raw primitives (`ChaCha20`, Poly1305, Threefish, ...) | [`hazmat`] |
//!
//! # Differences from `ring` and `aws-lc-rs`
//!
//! ## API coverage
//!
//! - Follow both: every module not listed below.
//! - Follow `aws-lc-rs` only: [`cipher`], [`cmac`], [`kdf`], [`kem`],
//!   [`key_wrap`], [`tls_prf`].
//! - In neither: [`argon2`], [`blake2`], [`crypto_box`], [`dhe`], [`elgamal`],
//!   [`gmac`], [`gost`], [`hazmat`], [`hpke`], [`kmac`], [`sm2`], [`zeroize`].
//! - Extra algorithms inside shared modules: AES-EAX, AEGIS, Ascon
//!   (SP 800-232), XAES-256-GCM, XChaCha20-Poly1305, (X)Salsa20-Poly1305,
//!   AES-CBC-HMAC-SHA2, libsodium secretstream, cSHAKE, `TurboSHAKE`, parallel
//!   SHAKE, SHA-1 with collision detection, X448, Ed448, Red25519, secp256k1
//!   ECDH, Brainpool ECDSA/ECDH, SM2/SM3/SM4, GOST R 34.10, 34.11 and 34.12
//!   (see [`gost`]), SLH-DSA, UOV, hybrid KEMs, NTRU Prime, and the [legacy algorithms](#legacy-algorithms).
//!
//! ## Signatures
//!
//! - `EcdsaKeyPair::from_pkcs8` and `from_private_key_and_public_key` take an
//!   RNG, as in `ring` 0.17 (not `aws-lc-rs`).
//! - `open_in_place_separate_tag` takes `ring`'s `Tag` and ciphertext range,
//!   not `aws-lc-rs`'s tag slice.
//! - `LessSafeKey` is not `Clone`: a clone would carry its own copy of the
//!   usage limits.
//! - `Nonce` has no `AsRef<[u8; 12]>`: it holds 1 to 128 bytes.
//! - Scatter seals take `extra_in` only for GCM and (X)ChaCha20-Poly1305.
//!   Other modes return `Err` if it is not empty.
//!
//! ## Behaviour
//!
//! - Ed25519 and Ed448 nonces are hedged per
//!   draft-irtf-cfrg-det-sigs-with-noise-05 §3; ECDSA per §4, on top of
//!   RFC 6979. If the RNG fails, the deterministic nonce is used.
//! - RSA PKCS#1 v1.5 decryption uses implicit rejection (as OpenSSL ≥ 3.2):
//!   bad padding returns a pseudo-random message, byte-identical to OpenSSL's,
//!   not `Err`. Prefer OAEP.
//! - ML-DSA and SLH-DSA are pure with an empty context (as `aws-lc-rs`): no
//!   HashML-DSA, HashSLH-DSA or external `μ`.
//! - `pbkdf2::derive` past `(2^32 - 1) * HashLen` bytes, and OpenSSH's
//!   `seal_in_place` on a packet shorter than its length field, zero their
//!   output (and tag) where `ring` panics. The matching `verify` and
//!   `open_in_place` return `Err`.
//!
//! ## Stricter checks
//!
//! - Ed25519 and Ed448 verification rejects non-canonical keys and
//!   small-order `A` and `R` (`ring` accepts them).
//! - RSA keys run one trial private operation at import.
//! - RSA private keys: two-prime, 2048 to 8192 bits, primes a multiple of 512
//!   bits, `65537 <= e < 2^33`. Verification: 1024 to 8192 bits,
//!   `3 <= e < 2^33`. (`ring`'s rules, extended to 8192 bits.)
//! - `DecapsulationKey::new` runs FIPS 203's hash check and the modulus check
//!   on the embedded `ek` (`aws-lc-rs` checks only the length).
//!   `encapsulation_key()` works on restored keys.
//! - EC public keys are uncompressed SEC 1 only, as in `ring`. Exception:
//!   `agreement::ParsedPublicKey` reads every form. Export can be compressed.
//! - secp256k1 ECDSA accepts high `s` (FIPS 186-5, SEC 1). Low `s` is a
//!   Bitcoin protocol rule, not checked here.
//!
//! ## Left out
//!
//! - `untrusted` types in any signature.
//! - AWS-LC and FIPS introspection (`awslc_version`, `fips_version`, NIDs).
//!   `try_fips_mode`, `try_fips_cpu_jitter_entropy` and `try_fips_self_test`
//!   always fail; [`init`] does nothing.
//!
//! # Key material and randomness
//!
//! - Every private key imports and exports the key material its standard
//!   defines: ML-KEM `d || z`, hybrid KEM and `EdDSA` seeds, ML-DSA `ξ`,
//!   SLH-DSA seeds, raw X25519, X448 and EC scalars. `generate()` is the same
//!   path with a random seed.
//! - Per-operation randomness (ML-KEM's `m`, ML-DSA's `rnd`, ECDSA's nonce) is
//!   never an input: reusing one leaks the shared secret or the key.
//! - `SecureRandom` is sealed for the same reason.
//! - secp256r1, secp384r1 and secp521r1 are P-256, P-384 and P-521; there is no
//!   separate API.
//!
//! # Legacy algorithms
//!
//! Only for reading and writing what older protocols require (OpenPGP RFC 4880
//! and LibrePGP, X.509, TLS 1.2). Each has a `# Security` section.
//!
//! - `_FOR_LEGACY_USE_ONLY` suffix (as in `ring`): broken, or withdrawn or
//!   disallowed by NIST.
//! - No suffix: weak but unbroken (RIPEMD-160, Camellia, Twofish), or no
//!   algorithm static to carry one (DSA, ElGamal).
//!
//! | Algorithm | Where | Status |
//! |---|---|---|
//! | MD5 | [`digest::MD5_FOR_LEGACY_USE_ONLY`], [`hmac::HMAC_MD5_FOR_LEGACY_USE_ONLY`] | Collisions broken |
//! | SHA-1 | [`digest::SHA1_FOR_LEGACY_USE_ONLY`], ... | Collisions broken |
//! | RIPEMD-160 | [`digest::RIPEMD160`], [`hmac::HMAC_RIPEMD160`] | 80-bit collision resistance |
//! | DSA | [`signature::DsaKeyPair`], [`signature::DsaPublicKey`] | Withdrawn (FIPS 186-5) |
//! | ElGamal | [`elgamal`] | Deprecated (RFC 9580) |
//! | Camellia, Twofish | [`cipher::CAMELLIA_128`], [`cipher::TWOFISH_256`], ... | Sound; little analysed, slow here |
//! | DES | [`cipher::DES_FOR_LEGACY_USE_ONLY`] | Broken (56-bit key) |
//! | 3DES | [`cipher::DES_EDE3_FOR_LEGACY_USE_ONLY`], [`cmac::DES_EDE3_FOR_LEGACY_USE_ONLY`] | Withdrawn (SP 800-131A Rev. 2); Sweet32 |
//! | CAST5, IDEA, Blowfish | [`cipher::CAST5_128_FOR_LEGACY_USE_ONLY`], [`cipher::IDEA_128_FOR_LEGACY_USE_ONLY`], [`cipher::BLOWFISH_128_FOR_LEGACY_USE_ONLY`] | Sweet32; slow here |
//!
//! Sweet32 (CVE-2016-2183): 64-bit blocks collide after about 32 GiB under one
//! key.
//!
//! Brainpool (RFC 5639) is not legacy. Use it where a protocol or regulation
//! (BSI TR-02102) requires it.
//!
//! # Hashes per MAC and KDF
//!
//! | Hash | [`hmac`] | [`hkdf`] | [`pbkdf2`] | [`kdf`] |
//! |---|:---:|:---:|:---:|:---:|
//! | SHA-1 (legacy) | ✓ | ✓ | ✓ | |
//! | SHA-224, SHA-256, SHA-384, SHA-512 | ✓ | ✓ | ✓ | ✓ |
//! | SHA-512/224, SHA-512/256 | ✓ | ✓ | ✓ | ✓ |
//! | SHA3-224, SHA3-256, SHA3-384, SHA3-512 | ✓ | ✓ | ✓ | ✓ |
//! | SM3 | ✓ | ✓ | | |
//! | Streebog-256, Streebog-512 | ✓ | ✓ | ✓ | |
//!
//! # Feature flags
//!
//! | Feature | Default | Effect |
//! |---|:---:|---|
//! | `std` | ✓ | Per-thread [`rand::Drbg`] behind `SystemRandom`, seeded from one process-wide root. Implies `alloc`. |
//! | `alloc` | | [`zeroize::Zeroize`] for `Vec`, `String`, `Box<[T]>`. |
//! | `wasm-js` | | Web Crypto randomness (`crypto.getRandomValues`) on `wasm32-unknown-unknown` and `wasm32v1-none`: browsers, workers, Node.js 19 or later, through `wasm-bindgen`. WASI targets need nothing. |
//! | `wasm-simd` | | SIMD128 code for `ChaCha20`, `XSalsa20` and Poly1305 on `wasm32`, as `-C target-feature=+simd128` also enables. Wasm has no feature detection: an engine without SIMD128 rejects the whole module. |
//!
//! Nothing allocates, with or without `std` and `alloc`.
//!
//! Two options are `--cfg` flags, so no dependency can turn them on. Set them
//! in the application's `.cargo/config.toml`:
//!
//! ```toml
//! [build]
//! rustflags = ['--cfg', 'glomar_rng="os"']
//! ```
//!
//! | Flag | Effect |
//! |---|---|
//! | `glomar_rng = "os"` or `"drbg"` | Randomness source; see [`rand`]. |
//! | `glomar_static_dispatch` | Select algorithm backends at compile time. See [`cpu`] for the DIT exception. |
//!
//! # Platforms
//!
//! Rust 1.95 or later, including `no_std`. Targets need 32-bit or 64-bit
//! atomic compare-and-exchange and a [randomness backend](rand).
//!
//! | Target | Constant time | Wiping secrets |
//! |---|---|---|
//! | x86-64, `AArch64` | Checked on machine code | `asm!` wipes stack and registers |
//! | 32-bit x86 | Same code, unchecked | `asm!` wipes stack and registers |
//! | Arm, RISC-V, `LoongArch`, s390x, `Arm64EC` | `asm!` barriers, software paths | `asm!` barrier; stack via a zeroed local |
//! | WebAssembly | Best effort: volatile reads | Volatile writes; shadow stack via a zeroed local, checked for residue |
//! | Others (PowerPC, MIPS, SPARC, ...) | Best effort: volatile reads | Volatile writes; stack via a zeroed local |
//!
//! <div class="warning">
//!
//! WebAssembly gives no constant-time guarantee against an attacker on the
//! same machine: V8, `SpiderMonkey` and Wasmtime recompile the module beyond the
//! reach of any Rust-side barrier. Only linear memory is wiped: values the
//! engine keeps in its own registers and stack, and any copy JavaScript makes,
//! are out of reach.
//!
//! </div>
//!
//! - x86 and `AArch64` pick CPU instructions at run time: AES-NI, VAES,
//!   PCLMULQDQ, SHA-NI, GFNI, AVX2, AVX-512; Armv8 crypto extensions.
//!   [`cpu`] reports which path each primitive uses.
//! - x86 without SSE2 (`x86_64-unknown-uefi`, `x86_64-unknown-none`, i586)
//!   and `AArch64` without NEON (`aarch64-unknown-none-softfloat`) use
//!   software paths only and never touch vector registers. Big-endian
//!   `AArch64` uses software paths too.
//! - s2n-bignum assembly (P-256/384/521, X25519, Ed25519) runs on x86-64 with
//!   BMI2 and ADX, and on `AArch64`, on Unix other than Apple's. Elsewhere,
//!   fiat-crypto's portable code is used. [`cpu`] has the exact split.
//!
//! [`ring`]: https://docs.rs/ring
//! [`aws-lc-rs`]: https://docs.rs/aws-lc-rs
//! [`SECURITY.md`]: https://tee-git.com/hacer-bark/glomar/src/branch/main/SECURITY.md
//! [`glomar-rustls`]: https://docs.rs/glomar-rustls
//! [`glomar-ssh`]: https://docs.rs/glomar-ssh
//! [`glomar-pgp`]: https://docs.rs/glomar-pgp
#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        reason = "tests report failure by panicking"
    )
)]

#[cfg(not(any(target_has_atomic = "32", target_has_atomic = "64")))]
compile_error!(
    "glomar requires 32-bit or 64-bit atomic compare-and-exchange for AEAD usage counters"
);

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

// The public API: `ring` / `aws-lc-rs` compatible facades.
pub mod aead;
pub mod agreement;
pub mod argon2;
pub mod blake2;
pub mod cipher;
pub mod cmac;
pub mod constant_time;
pub mod cpu;
pub mod crypto_box;
pub mod dhe;
pub mod digest;
pub mod elgamal;
pub mod encoding;
pub mod error;
pub mod gmac;
pub mod gost;
pub mod hazmat;
pub mod hkdf;
pub mod hmac;
pub mod hpke;
pub mod io;
pub mod iv;
pub mod kdf;
pub mod kem;
pub mod key_wrap;
pub mod kmac;
pub mod pbkdf2;
pub mod pkcs8;
pub mod rand;
pub mod rsa;
pub mod signature;
pub mod sm2;
pub mod tls_cbc;
pub mod tls_prf;
pub mod umac;
pub mod zeroize;

// Internal paths predate `hazmat`.
use hazmat::{chacha, poly1305};

// The primitives behind them.
mod aes;
mod aria;
mod ascon;
mod bignum;
mod bits;
mod block;
mod blowfish;
mod camellia;
mod cast5;
mod curve25519;
mod curve448;
mod der;
mod des;
mod ffc;
mod fiat;
mod field;
mod fndsa;
mod frodo;
mod hqc;
mod idea;
mod keccak;
mod md5;
mod mldsa;
mod mlkem;
mod modes;
mod montgomery;
mod ntruprime;
mod platform;
mod polyval;
mod ripemd160;
mod seed;
mod sha1;
mod sha2;
mod slhdsa;
mod sm3;
mod sm4;
mod twofish;
mod uov;
mod weierstrass;

/// Does nothing: glomar needs no initialization. As in `aws-lc-rs`.
pub const fn init() {}

/// Runs `load`, then wipes the stack it used and the vector registers, so that
/// a long-lived key is left only where `load` put it. Not in `ring` or
/// `aws-lc-rs`.
///
/// Every call here wipes its own stack, but a key returned by value still gets
/// moved in the caller's frame: `new(..)?` copies it out of its `Result`, and
/// [`Box::new`] off the stack, and nothing wipes those copies. Build the key
/// and store it inside `load`, whose frames this wipes. It needs 384 KiB of
/// stack, and clears every copy only in optimised builds. For a depth of your
/// own, see [`zeroize::scrub_stack`].
///
/// [`Box::new`]: https://doc.rust-lang.org/std/boxed/struct.Box.html#method.new
///
/// # Example
///
/// ```
/// use glomar::kem::{DecapsulationKey, ML_KEM_768};
///
/// # let bytes = DecapsulationKey::generate(&ML_KEM_768)?.key_bytes()?;
/// let key = glomar::with_scrubbed_stack(|| {
///     DecapsulationKey::new(&ML_KEM_768, bytes.as_ref()).map(Box::new)
/// })?;
/// # let _ = key;
/// # Ok::<(), Box<dyn core::error::Error>>(())
/// ```
pub fn with_scrubbed_stack<R>(load: impl FnOnce() -> R) -> R {
    platform::stack::scrubbed::<{ platform::stack::ALL }, R>(load)
}

/// Whether glomar runs as a FIPS-validated module: it never does. As in
/// `aws-lc-rs`.
///
/// # Errors
///
/// Always, as glomar has no FIPS validation.
pub const fn try_fips_mode() -> Result<(), &'static str> {
    Err("FIPS mode not enabled!")
}

/// Whether the FIPS module draws entropy from CPU jitter: glomar has no FIPS
/// module, so never. As in `aws-lc-rs`.
///
/// # Errors
///
/// Always, as glomar has no FIPS validation.
pub const fn try_fips_cpu_jitter_entropy() -> Result<(), &'static str> {
    Err("FIPS CPU Jitter Entropy not enabled!")
}

/// Runs the FIPS module's self-tests: glomar has no FIPS module, so there is
/// nothing to run. As in `aws-lc-rs`, where `Ok` would not imply FIPS mode
/// either.
///
/// # Errors
///
/// Always, as glomar has no FIPS validation.
pub const fn try_fips_self_test() -> Result<(), error::Unspecified> {
    Err(error::Unspecified)
}

#[cfg(glomar_audit)]
pub mod audit;
#[cfg(fuzzing)]
pub mod fuzzing;
#[cfg(test)]
mod test_vectors;
