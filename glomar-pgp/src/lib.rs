//! OpenPGP (RFC 9580, with RFC 9980's post-quantum algorithms) with
//! [rPGP]'s API, backed by [`glomar`].
//!
//! **Nobody independent has audited this code yet, and while it's on 0.x any
//! release may break the API.**
//!
//! Code written for rPGP 0.21 ports with a dependency rename, within the
//! limits under [Differences from rPGP](#differences-from-rpgp):
//!
//! ```toml
//! pgp = { package = "glomar-pgp", version = "0.4" }
//! ```
//!
//! # Example
//!
//! A v6 key signs and encrypts a message to itself, which then decrypts and
//! verifies. `rng` is any rand 0.8 RNG, such as `rand::thread_rng()`.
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
//! | Kind | Algorithms | Specification |
//! |---|---|---|
//! | Signing | Ed25519, Ed448 | RFC 9580 |
//! | | ECDSA on P-256, P-384, P-521, brainpoolP256r1, -P384r1, -P512r1 and secp256k1 | RFC 9580 |
//! | | RSA, 2048 to 8192 bits; verification from 1024 bits | RFC 9580 |
//! | | EdDSA on Curve25519 in the legacy format | RFC 9580 |
//! | | EdDSA on Ed448 in GnuPG's legacy format (v5 keys); verification only, as glomar does not sign with v5 keys | LibrePGP |
//! | | ML-DSA-65+Ed25519, ML-DSA-87+Ed448, SLH-DSA-SHAKE-128s, -128f, -256s | RFC 9980 |
//! | | ML-DSA-65+ECDSA on P-384 or brainpoolP384r1, ML-DSA-87+ECDSA on P-521 or brainpoolP512r1 | draft-ietf-openpgp-nist-bp-comp-05 |
//! | | DSA, legacy: FIPS 186-4 sizes verify, 2048 bits or more sign; no key generation | RFC 9580 |
//! | Encryption | X25519, X448 | RFC 9580 |
//! | | ECDH on P-256, P-384, P-521, the Brainpool curves and Curve25519 in the legacy format | RFC 9580 |
//! | | ECDH on secp256k1, and on X448 in GnuPG's legacy format | GnuPG, LibrePGP |
//! | | RSA, 2048 to 8192 bits | RFC 9580 |
//! | | ML-KEM-768+X25519, ML-KEM-1024+X448 | RFC 9980 |
//! | | ML-KEM-768+ECDH on P-384 or brainpoolP384r1, ML-KEM-1024+ECDH on P-521 or brainpoolP512r1 | draft-ietf-openpgp-nist-bp-comp-05 |
//! | | ElGamal, legacy: decrypts from 1024 bits, encrypts to 2048 bits or more; no key generation | RFC 4880 |
//! | Ciphers | AES-128, AES-192, AES-256 | RFC 9580 |
//! | | Camellia-128, -192, -256 and Twofish, legacy: SEIPDv1, SKESK v4 and secret keys; AEAD only Camellia-128 and -256 in GCM | RFC 9580 |
//! | | IDEA, Triple DES, CAST5 and Blowfish, legacy 64-bit ciphers: SEIPDv1, SED, SKESK v4 and secret keys | RFC 4880 |
//! | AEAD | OCB, EAX, GCM, with AES; GCM with Camellia | RFC 9580 |
//! | Hashes | SHA-224, SHA-256, SHA-384, SHA-512, SHA3-256, SHA3-512 | RFC 9580 |
//! | | SHA-1 (with collision detection), MD5 and RIPEMD-160, to verify old signatures, read old S2Ks and v3 fingerprints only | RFC 9580 |
//! | Passphrases | Argon2, iterated and salted S2K; PGP 2's MD5-keyed secret keys (v3 keys included) and conventional encryption, read only | RFC 9580, RFC 4880 |
//! | Compression | ZIP, ZLIB | RFC 9580 |
//!
//! Version 4 and 6 keys, signatures and messages are read and written, with
//! SEIPDv1 and SEIPDv2. LibrePGP's version 5 keys and signatures and its OCB
//! Encrypted Data packet are read, as rPGP reads them. With the
//! `draft-wussler-openpgp-forwarding` feature, forwardee keys decrypt
//! forwarded messages once `DecryptionOptions::enable_draft_forwarding` is
//! set.
//!
//! The caller's RNG makes session keys, salts, IVs and the seeds of the
//! elliptic-curve and post-quantum keys; RSA primes, ephemeral ECDH keys and
//! hedged signatures come from glomar's own DRBG.
//!
//! # Differences from rPGP
//!
//! `scripts/api-compat.sh` checks the API against rPGP's, and
//! `tools/api-compat-pgp.allow` lists every difference.
//!
//! Left out on purpose:
//!
//! - Generating DSA keys (`KeyType::Dsa`, `DsaKeySize`): glomar does not
//!   generate DSA domain parameters. Existing DSA keys sign and verify.
//! - Twofish, Camellia-192, and Camellia in OCB and EAX, in AEAD (SEIPDv2,
//!   OCB Encrypted Data, AEAD SKESK and secret keys): glomar has no AEAD
//!   for them.
//! - Signing and decrypting with RSA keys under 2048 bits, or with `e`
//!   other than 65537 (PGP 2's keys): glomar's RSA does not take them. Their
//!   protection still unlocks, and their signatures verify.
//! - Signing with MD5, SHA-1 or RIPEMD-160, which RFC 9580 §9.5 forbids, and
//!   the ECDH KDF with them (§11.5).
//! - BZip2 compression.
//! - Types of other crates (RustCrypto, dalek, num-bigint, `SmallVec`) in the
//!   API: public keys are raw encodings or [`types::Mpi`]s, the `adapter`
//!   signers are gone, and `SmallVec` parameters are `Vec` or
//!   `IntoIterator`.
//! - Panics: the deprecated `PublicOrSecret::into_public` and `into_secret`
//!   return a `Result`.
//! - The post-quantum `SecretKey::generate`s return a `Result`.
//!
//! Not supported:
//!
//! - The proxy's side of draft-wussler-openpgp-forwarding:
//!   `PublicKeyEncryptedSessionKey::forwarding_transform` is
//!   [`errors::Error::Unsupported`].
//! - draft-ietf-openpgp-persistent-symmetric-keys.
//!
//! Beyond rPGP: draft-ietf-openpgp-nist-bp-comp's NIST composites;
//! GnuPG's secp256k1 ECDH and Ed448 and X448 keys (new `Secp256k1`,
//! `Curve448Legacy` and `Ed448` variants); PGP 2's MD5-keyed secret keys and
//! conventional encryption; [`types::Argon2Limits`], which bounds the memory
//! and passes an Argon2 S2K may ask for (rPGP takes any). The
//! post-quantum algorithms are always built; the `pqc` feature exists for
//! compatibility.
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
pub mod ser;
pub mod types;
mod util;

/// The crate version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
