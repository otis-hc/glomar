//! OpenPGP (RFC 9580, with RFC 9980's post-quantum algorithms) with
//! [rPGP]'s API, backed by [`glomar`].
//!
//! <div class="warning">
//!
//! Not independently audited. Any 0.x release may break the API.
//!
//! </div>
//!
//! Code written for rPGP 0.21 switches with a dependency rename, within the
//! [differences](#differences-from-rpgp) below:
//!
//! ```toml
//! pgp = { package = "glomar-pgp", version = "0.6" }
//! ```
//!
//! # Example
//!
//! A v6 key signs and encrypts a message to itself, then decrypts and
//! verifies it. `rng` is any rand 0.8 RNG, such as `rand::thread_rng()`.
//!
//! ```
//! use glomar_pgp::composed::{
//!     EncryptionCaps, KeyType, Message, MessageBuilder, SecretKeyParamsBuilder,
//!     SubkeyParamsBuilder,
//! };
//! use glomar_pgp::crypto::aead::{AeadAlgorithm, ChunkSize};
//! use glomar_pgp::crypto::hash::HashAlgorithm;
//! use glomar_pgp::crypto::sym::SymmetricKeyAlgorithm;
//! use glomar_pgp::types::{KeyVersion, Password};
//!
//! # fn run<R: rand_core::CryptoRng + rand_core::RngCore>(mut rng: R) -> Result<(), Box<dyn std::error::Error>> {
//! let subkey = SubkeyParamsBuilder::default()
//!     .key_type(KeyType::MlKem768X25519)
//!     .version(KeyVersion::V6)
//!     .can_encrypt(EncryptionCaps::All)
//!     .build()?;
//! let key = SecretKeyParamsBuilder::default()
//!     .key_type(KeyType::Ed25519)
//!     .version(KeyVersion::V6)
//!     .can_sign(true)
//!     .primary_user_id("Alice <alice@example.org>".into())
//!     .subkeys(vec![subkey])
//!     .build()?
//!     .generate(&mut rng)?;
//! let cert = key.to_public_key();
//!
//! let mut builder = MessageBuilder::from_bytes("", "Hello, world!").seipd_v2(
//!     &mut rng,
//!     SymmetricKeyAlgorithm::AES256,
//!     AeadAlgorithm::Ocb,
//!     ChunkSize::default(),
//! );
//! builder
//!     .sign(&key.primary_key, Password::empty(), HashAlgorithm::Sha512)
//!     .encrypt_to_key(&mut rng, &cert.public_subkeys[0].key)?;
//! let encrypted = builder.to_vec(&mut rng)?;
//!
//! let mut msg = Message::from_bytes(&encrypted[..])?.decrypt(&Password::empty(), &key)?;
//! assert_eq!(msg.as_data_string()?, "Hello, world!");
//! msg.verify(&cert)?;
//! # Ok(())
//! # }
//! ```
//!
//! # Supported algorithms
//!
//! ## Signing
//!
//! | Algorithm | Notes | Specification |
//! |---|---|---|
//! | Ed25519, Ed448 | | RFC 9580 |
//! | ECDSA | P-256, P-384, P-521, brainpoolP256r1, brainpoolP384r1, brainpoolP512r1, secp256k1 | RFC 9580 |
//! | RSA | Generate 3072, 4096 or 8192 bits, sign from 2048 bits, verify from 1024 bits | RFC 9580 |
//! | EdDSA (legacy format) | Curve25519 | RFC 9580 |
//! | EdDSA (GnuPG legacy format) | Ed448, v5 keys; verify only | LibrePGP |
//! | ML-DSA-65+Ed25519, ML-DSA-87+Ed448 | | RFC 9980 |
//! | SLH-DSA-SHAKE-128s, -128f, -256s | | RFC 9980 |
//! | ML-DSA-65+ECDSA | P-384 or brainpoolP384r1 | draft-ietf-openpgp-nist-bp-comp-05 |
//! | ML-DSA-87+ECDSA | P-521 or brainpoolP512r1 | draft-ietf-openpgp-nist-bp-comp-05 |
//! | DSA (legacy) | FIPS 186-4 sizes verify; signs from 2048 bits; no key generation | RFC 9580 |
//!
//! ## Encryption
//!
//! | Algorithm | Notes | Specification |
//! |---|---|---|
//! | X25519, X448 | | RFC 9580 |
//! | ECDH | P-256, P-384, P-521, brainpoolP256r1, brainpoolP384r1, brainpoolP512r1; Curve25519 (legacy format) | RFC 9580 |
//! | ECDH | secp256k1; X448 (GnuPG legacy format) | GnuPG, LibrePGP |
//! | RSA | 2048 to 8192 bits | RFC 9580 |
//! | ML-KEM-768+X25519, ML-KEM-1024+X448 | | RFC 9980 |
//! | ML-KEM-768+ECDH | P-384 or brainpoolP384r1 | draft-ietf-openpgp-nist-bp-comp-05 |
//! | ML-KEM-1024+ECDH | P-521 or brainpoolP512r1 | draft-ietf-openpgp-nist-bp-comp-05 |
//! | ElGamal (legacy) | Decrypts from 1024 bits; encrypts to 2048 bits or more; no key generation | RFC 4880 |
//!
//! ## Symmetric
//!
//! | Kind | Algorithms | Specification |
//! |---|---|---|
//! | Ciphers | AES-128, AES-192, AES-256 | RFC 9580 |
//! | Ciphers (legacy) | Camellia-128, -192, -256, Twofish: SEIPDv1, SKESK v4, secret keys | RFC 9580 |
//! | Ciphers (legacy, 64-bit block) | IDEA, Triple DES, CAST5, Blowfish: SEIPDv1, SED, SKESK v4, secret keys | RFC 4880 |
//! | AEAD | OCB, EAX, GCM with AES; GCM with Camellia-128 and -256 | RFC 9580 |
//! | Hashes | SHA-224, SHA-256, SHA-384, SHA-512, SHA3-256, SHA3-512 | RFC 9580 |
//! | Hashes (legacy) | SHA-1 (with collision detection), MD5, RIPEMD-160: verify old signatures, read old S2Ks and v3 fingerprints | RFC 9580 |
//! | Passphrases | Argon2, iterated and salted S2K | RFC 9580 |
//! | Passphrases (legacy) | PGP 2's MD5-keyed secret keys (v3 included) and conventional encryption: read only | RFC 4880 |
//! | Compression | ZIP, ZLIB, BZip2 | RFC 9580 |
//!
//! ## Formats
//!
//! - Version 4 and 6 keys, signatures and messages: read and write, with
//!   SEIPDv1 and SEIPDv2.
//! - LibrePGP version 5 keys and signatures, and its OCB Encrypted Data
//!   packet: read only (as in rPGP).
//! - Version 3 keys: MD5 fingerprints.
//!
//! ## Randomness
//!
//! - The caller's RNG: session keys, salts, IVs, and seeds of elliptic-curve
//!   and post-quantum keys.
//! - glomar's DRBG: RSA primes, ephemeral ECDH keys, hedged signature nonces.
//!
//! # Feature flags
//!
//! | Feature | Effect |
//! |---|---|
//! | `draft-wussler-openpgp-forwarding` | Forwardee keys decrypt forwarded messages, once `DecryptionOptions::enable_draft_forwarding` is set |
//! | `pqc` | No effect: the post-quantum algorithms are always built. Kept for rPGP compatibility. |
//!
//! # Differences from rPGP
//!
//! ## Left out on purpose
//!
//! - **DSA key generation** (`KeyType::Dsa`, `DsaKeySize`): glomar does not
//!   generate DSA domain parameters. Existing DSA keys sign and verify.
//! - **AEAD with Twofish, Camellia-192, or Camellia in OCB/EAX** (SEIPDv2, OCB
//!   Encrypted Data, AEAD SKESK, secret keys): glomar has no such AEAD.
//! - **RSA under 2048 bits or with `e` ≠ 65537** (e.g. PGP 2 keys) cannot
//!   sign or decrypt. Their protection still unlocks and their signatures
//!   verify.
//! - **Signing with MD5, SHA-1 or RIPEMD-160** (forbidden by RFC 9580 §9.5),
//!   and the ECDH KDF with them (§11.5).
//! - **Other crates' types** (RustCrypto, dalek, num-bigint, `SmallVec`):
//!   public keys are raw encodings or [`types::Mpi`]s; the `adapter` signers
//!   are gone; `SmallVec` parameters are `Vec` or `IntoIterator`.
//! - **Panics**: the deprecated `PublicOrSecret::into_public` and
//!   `into_secret`, and the post-quantum `SecretKey::generate`s, return a
//!   `Result`.
//!
//! ## Not supported
//!
//! - The proxy side of draft-wussler-openpgp-forwarding:
//!   `PublicKeyEncryptedSessionKey::forwarding_transform` returns
//!   [`errors::Error::Unsupported`].
//! - draft-ietf-openpgp-persistent-symmetric-keys.
//!
//! ## Beyond rPGP
//!
//! - draft-ietf-openpgp-nist-bp-comp's NIST and Brainpool composites.
//! - GnuPG's secp256k1 ECDH, Ed448 and X448 keys (new `Secp256k1`,
//!   `Curve448Legacy` and `Ed448` variants).
//! - PGP 2's MD5-keyed secret keys and conventional encryption.
//! - [`types::Argon2Limits`] bounds the memory and passes an Argon2 S2K may
//!   request (rPGP accepts any).
//!
//! [rPGP]: https://docs.rs/pgp/0.21
#![cfg_attr(docsrs, feature(doc_cfg))]

#[macro_use]
mod macros;

pub mod armor;
pub mod base64;
mod bitfield;
pub mod composed;
mod compression;
pub mod crypto;
pub mod errors;
pub mod line_writer;
pub mod normalize_lines;
pub mod packet;
mod parsing;
mod secret;
pub mod ser;
pub mod types;
mod util;

/// The crate version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
