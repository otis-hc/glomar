//! Constant-time cryptography in pure Rust, behind the API of [`ring`] and
//! [`aws-lc-rs`]: no C, no assembly but formally proven curve code, no
//! build script and no allocator. Post-quantum (ML-KEM, ML-DSA, SLH-DSA, hybrid KEMs, HPKE),
//! modern and legacy algorithms in one crate.
//!
//! **Nobody independent has audited this code yet, and while it's on 0.x any
//! release may break the API.** [`SECURITY.md`] says what is guaranteed, what
//! is best effort and what is out of scope.
//!
//! Module paths, types and signatures follow `ring` 0.17 and `aws-lc-rs` 1.x,
//! so existing code can switch with a dependency rename:
//!
//! ```toml
//! ring = { package = "glomar", version = "0.5" }
//! # or
//! aws-lc-rs = { package = "glomar", version = "0.5" }
//! ```
//!
//! [`glomar-rustls`], [`glomar-ssh`] and [`glomar-pgp`] do the same for
//! rustls's provider, `russh` and rPGP.
//!
//! # Example
//!
//! HPKE with a hybrid post-quantum KEM, which neither of those crates has:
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
//! # Where things are
//!
//! | Need | Module |
//! |---|---|
//! | Encrypt and authenticate | [`aead`], or [`hpke`] to a public key |
//! | Encrypt without authenticating | [`cipher`], [`hazmat::chacha`] |
//! | Hash, or stretch output with an XOF | [`digest`], [`blake2`] |
//! | Authenticate with a shared key | [`hmac`], [`cmac`], [`gmac`], [`kmac`], [`blake2`] |
//! | Keyed short-input hash (`SipHash`) | [`hazmat::siphash`] |
//! | Derive keys | [`hkdf`], [`pbkdf2`], [`kdf`], [`tls_prf`] |
//! | Hash passwords | [`argon2`], [`pbkdf2`] |
//! | Wrap keys | [`key_wrap`] |
//! | Agree on a secret | [`agreement`], [`kem`] for post-quantum, [`dhe`] for finite-field groups |
//! | Hide X25519 keys as random bytes | [`hazmat::elligator2`] |
//! | Sign and verify | [`signature`], [`rsa`] |
//! | Encrypt to a public key | [`crypto_box`], [`hpke`], [`rsa`], [`sm2`] |
//! | Read and write legacy OpenPGP data | [`elgamal`], and see [Legacy algorithms](#legacy-algorithms) |
//! | Get random bytes | [`rand`] |
//! | See which CPU paths are in use | [`cpu`] |
//! | Raw primitives: `ChaCha20`, Poly1305, Threefish, ... | [`hazmat`] |
//! | Wipe secrets from memory, the stack and registers | [`zeroize`] |
//!
//! Most of this follows both crates. Some modules have only one model:
//! [`cipher`], [`cmac`], [`kdf`], [`kem`], [`key_wrap`] and [`tls_prf`] follow
//! `aws-lc-rs`, and neither has [`argon2`], [`blake2`], [`dhe`], [`elgamal`],
//! [`crypto_box`], [`gmac`], [`hazmat`], [`hpke`], [`kmac`], [`sm2`] or [`zeroize`]. Inside the shared modules, the additions
//! are AES-EAX, AEGIS, Ascon (SP 800-232), XAES-256-GCM, XChaCha20-Poly1305,
//! (X)Salsa20-Poly1305, AES-CBC-HMAC-SHA2, libsodium's secretstream, BLAKE2,
//! cSHAKE, `TurboSHAKE`, parallel SHAKE, SHA-1 with collision detection,
//! X448, ECDH on secp256k1, ECDSA and ECDH on the Brainpool curves, the
//! Chinese national algorithms (SM2 signatures and ECDH, SM3, SM4 and its
//! AEADs), Ed448, Red25519, SLH-DSA, the hybrid KEMs, NTRU Prime, and the legacy algorithms
//! below.
//!
//! # Legacy algorithms
//!
//! For reading and writing what older protocols require (OpenPGP's RFC 4880
//! and LibrePGP keys and messages, X.509, TLS 1.2 suites), never for new
//! designs. Each carries a `# Security` warning that says how weak it is.
//!
//! As in `ring`, a `_FOR_LEGACY_USE_ONLY` suffix marks an algorithm that is
//! broken, or withdrawn or disallowed by NIST: MD5, SHA-1, DES, 3DES, and
//! the 64-bit block ciphers, whose blocks wear out after about 32 GiB under one
//! key (Sweet32, CVE-2016-2183). Weak but unbroken ones, RIPEMD-160,
//! Camellia and Twofish, carry no suffix, nor does Brainpool. DSA and
//! ElGamal have no algorithm statics to carry one.
//!
//!
//! | Algorithm | Where | Status |
//! |---|---|---|
//! | MD5 | [`digest::MD5_FOR_LEGACY_USE_ONLY`], [`hmac::HMAC_MD5_FOR_LEGACY_USE_ONLY`] | Collisions broken |
//! | RIPEMD-160 | [`digest::RIPEMD160`], [`hmac::HMAC_RIPEMD160`] | 80-bit collision resistance |
//! | DSA | [`signature::DsaKeyPair`], [`signature::DsaPublicKey`] | Withdrawn by FIPS 186-5 |
//! | ElGamal | [`elgamal`] | Deprecated by RFC 9580 |
//! | Camellia, Twofish | [`cipher::CAMELLIA_128`], [`cipher::TWOFISH_256`], ... | Sound, but little analysed and slow here |
//! | DES, 3DES | [`cipher::DES_EDE3_FOR_LEGACY_USE_ONLY`], [`cipher::DES_FOR_LEGACY_USE_ONLY`], [`cmac::DES_EDE3_FOR_LEGACY_USE_ONLY`], ... | DES broken; 3DES withdrawn by SP 800-131A Rev. 2; 64-bit blocks (Sweet32) |
//! | CAST5, IDEA, Blowfish | [`cipher::CAST5_128_FOR_LEGACY_USE_ONLY`], [`cipher::IDEA_128_FOR_LEGACY_USE_ONLY`], [`cipher::BLOWFISH_128_FOR_LEGACY_USE_ONLY`] | 64-bit blocks (Sweet32); slow here |
//!
//! Brainpool (RFC 5639, [`signature::ECDSA_BRAINPOOLP256R1_SHA256_ASN1`],
//! [`agreement::ECDH_BRAINPOOLP256R1`], ...) is not legacy: use it where a
//! protocol or regulation (BSI TR-02102) asks for it.
//!
//! # Hashes in each MAC and KDF
//!
//! | Hash | [`hmac`] | [`hkdf`] | [`pbkdf2`] | [`kdf`] |
//! |---|:---:|:---:|:---:|:---:|
//! | SHA-1 (legacy) | ✓ | ✓ | ✓ | |
//! | SHA-224 | ✓ | ✓ | ✓ | ✓ |
//! | SHA-256, SHA-384, SHA-512 | ✓ | ✓ | ✓ | ✓ |
//! | SHA-512/224, SHA-512/256 | ✓ | ✓ | ✓ | ✓ |
//! | SHA3-224, SHA3-256, SHA3-384, SHA3-512 | ✓ | ✓ | ✓ | ✓ |
//! | SM3 | ✓ | ✓ | | |
//!
//! # Differences from `ring` and `aws-lc-rs`
//!
//! Signatures that differ:
//!
//! - `EcdsaKeyPair::from_pkcs8` and `from_private_key_and_public_key` take an
//!   RNG, as in `ring` 0.17. `aws-lc-rs`'s don't.
//! - `open_in_place_separate_tag` takes `ring`'s `Tag` and ciphertext range
//!   rather than `aws-lc-rs`'s tag slice.
//! - `LessSafeKey` isn't `Clone`, since a clone would carry its own copy of the
//!   usage limits.
//! - `Nonce` has no `AsRef<[u8; 12]>`, because it holds 1 to 128 bytes.
//! - Only GCM and (X)ChaCha20-Poly1305 take `extra_in` in scatter seals. Other
//!   modes return `Err` if it isn't empty.
//!
//! Signing and encryption:
//!
//! - Ed25519 and Ed448 hedge their nonces per
//!   draft-irtf-cfrg-det-sigs-with-noise-05 §3, and ECDSA per §4 on top of
//!   RFC 6979. They fall back to the deterministic nonce if the RNG fails.
//! - RSA PKCS#1 v1.5 decryption uses implicit rejection, as OpenSSL ≥ 3.2 does.
//!   Bad padding yields a pseudo-random message, byte-identical to OpenSSL's,
//!   instead of `Err`. Prefer OAEP.
//! - ML-DSA and SLH-DSA are pure with an empty context, as in `aws-lc-rs`:
//!   no HashML-DSA, HashSLH-DSA or external `μ`.
//!
//! Stricter or different checks:
//!
//! - Ed25519 and Ed448 verification rejects non-canonical keys and small-order
//!   `A` and `R`, which `ring` accepts.
//! - RSA keys go through one trial private operation at import, so a key `ring`
//!   would accept but never sign with fails early. `ring`'s rules are extended
//!   to 8192 bits: private keys are two-prime, 2048 to 8192 bits, with primes a
//!   multiple of 512 bits and `65537 <= e < 2^33`. Verification takes 1024 to
//!   8192 bits and `3 <= e < 2^33`.
//! - `DecapsulationKey::new` runs FIPS 203's hash check, and its modulus check
//!   on the `ek` inside, where `aws-lc-rs` checks only the length.
//!   `encapsulation_key()` works on restored keys.
//! - EC public keys are uncompressed SEC 1 only, as in `ring`, except that
//!   `agreement::ParsedPublicKey` reads every form. Export can be compressed.
//! - secp256k1 ECDSA accepts high `s`, as FIPS 186-5 and SEC 1 define it. Low
//!   `s` is Bitcoin's protocol rule.
//! - `pbkdf2::derive` and OpenSSH's `seal_in_place` zero their output (and tag)
//!   where `ring` panics: past `(2^32 - 1) * HashLen` bytes, or on a packet
//!   shorter than its length field. The matching `verify` and `open_in_place`
//!   return `Err`.
//!
//! # Left out on purpose
//!
//! - `untrusted` types in any signature.
//! - AWS-LC and FIPS introspection (`awslc_version`, `fips_version`, NIDs),
//!   which glomar could only answer falsely. `try_fips_mode`,
//!   `try_fips_cpu_jitter_entropy` and `try_fips_self_test` always fail and
//!   `init` does nothing.
//!
//! # Seeds go in, randomness doesn't
//!
//! Every private key can be built from and exported as the key material its
//! standard defines: ML-KEM's `d || z`, hybrid KEM and `EdDSA` seeds, ML-DSA's
//! `ξ`, SLH-DSA's seeds, raw X25519, X448 and EC scalars. `generate()` is the
//! same path with a random seed.
//!
//! Per-operation randomness (ML-KEM's encapsulation `m`, ML-DSA's `rnd`,
//! ECDSA's nonce) is never an input, since reusing one leaks the shared secret
//! or the key. `SecureRandom` stays sealed for the same reason, so callers can't
//! supply their own "randomness". secp256r1, secp384r1 and secp521r1 are P-256,
//! P-384 and P-521 and have no separate API.
//!
//! # Feature flags
//!
//! - `std` (default): a per-thread [`rand::Drbg`], seeded from one process-wide
//!   root, behind `SystemRandom`. Turn it off for `no_std`. Nothing allocates
//!   either way.
//! - `wasm-js`: Web Crypto randomness on `wasm32-unknown-unknown`.
//!
//! Two `--cfg` options stay out of Cargo's reach, so no dependency can set them
//! for you: `glomar_rng` (see [`rand`]) and `glomar_static_dispatch` (see
//! [`cpu`]).
//!
//! # The name
//!
//! After the *Hughes Glomar Explorer*, the ship the CIA built to raise a Soviet
//! submarine in secret (Project Azorian), and the "neither confirm nor deny"
//! Glomar response that came out of it.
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
mod sha1;
mod sha2;
mod slhdsa;
mod sm3;
mod sm4;
mod twofish;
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
