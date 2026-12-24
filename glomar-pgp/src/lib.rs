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
//!     EncryptionCaps, KeyType, KeyUsage, Message, MessageBuilder, SecretKeyParamsBuilder,
//!     SubkeyParamsBuilder,
//! };
//! use glomar_pgp::crypto::aead::{AeadAlgorithm, ChunkSize};
//! use glomar_pgp::crypto::hash::HashAlgorithm;
//! use glomar_pgp::crypto::sym::SymmetricKeyAlgorithm;
//! use glomar_pgp::types::{KeyDetails as _, KeyVersion, Password, Timestamp};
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
//! let trusted = key.primary_key.fingerprint();
//! let cert = key.to_public_key();
//! let valid = cert.validate_at(&trusted, Timestamp::now())?;
//! let recipient = valid.subkey(&cert.public_subkeys[0].key.fingerprint(), KeyUsage::EncryptCommunications)?;
//!
//! let mut builder = MessageBuilder::from_bytes("", "Hello, world!").seipd_v2(
//!     &mut rng,
//!     SymmetricKeyAlgorithm::AES256,
//!     AeadAlgorithm::Ocb,
//!     ChunkSize::default(),
//! );
//! builder
//!     .sign(&key.primary_key, Password::empty(), HashAlgorithm::Sha512)
//!     .encrypt_to_key(&mut rng, recipient)?;
//! let encrypted = builder.to_vec(&mut rng)?;
//!
//! let mut msg = Message::from_bytes(&encrypted[..])?.decrypt(&Password::empty(), &key)?;
//! let data = msg.as_data_vec_with_limit(1024)?;
//! msg.verify(valid.primary_key(KeyUsage::Sign)?)?;
//! assert_eq!(data, b"Hello, world!");
//! # Ok(())
//! # }
//! ```
//!
//! # Processing imported keys and messages
//!
//! Pin the primary fingerprint through a trusted channel and keep the
//! certificate up to date. [`composed::SignedPublicKey::validate_at`] checks
//! self-signatures at the supplied time. Select the key for its [`composed::KeyUsage`]
//! before encrypting or verifying. [`composed::SignedPublicKey::verify_bindings`]
//! checks signatures alone, including correctly signed revocations.
//!
//! Budget for concurrent requests. The defaults allow 2 GiB and four passes
//! per Argon2 derivation, a 1 GiB armor buffer limit and up to 1 GiB for the
//! SEIPDv1 integrity check. Use [`armor::DearmorOptions::set_limit`] and
//! [`composed::TheRing::decrypt_options`] with
//! [`composed::DecryptionOptions::set_argon2_limits`] and
//! [`composed::DecryptionOptions::set_seipdv1_read_mode`] to lower these.
//! Bound total input, password attempts and decompressed output separately.
//! [`composed::Message::as_data_vec_with_limit`] caps the returned plaintext.
//! For streaming, stage the output until EOF and all required integrity and
//! signature checks succeed.
//!
//! # Encrypting for GnuPG
//!
//! Which packet to write depends on what the recipient's key announces.
//!
//! | Recipient | [`composed::MessageBuilder`] method |
//! |---|---|
//! | v6 key, or [`packet::Features::seipd_v2`] | `seipd_v2` |
//! | GnuPG 2.3 or later, with [`packet::Features::librepgp_ocb`] | `gnupg_ocb` |
//! | Any other | `seipd_v1` |
//!
//! - Reading `gnupg_ocb` messages needs [`composed::DecryptionOptions::enable_gnupg_aead`].
//! - Only LibrePGP implementations read v5 keys, Kyber and OCB packets. Prefer
//!   v6 keys and RFC 9980's algorithms otherwise.
//! - Kyber follows GnuPG where it differs from draft-koch-librepgp §14.1.2: on
//!   the NIST and Brainpool curves it hashes the whole shared point.
//!
//! # Supported algorithms
//!
//! ## Signing
//!
//! | Algorithm | Notes | Specification |
//! |---|---|---|
//! | Ed25519, Ed448 | | RFC 9580 |
//! | ECDSA | P-256, P-384, P-521, brainpoolP256r1, brainpoolP384r1, brainpoolP512r1, secp256k1 | RFC 9580 |
//! | RSA | Generate 3072, 4096 or 8192 bits, sign and verify from 2048 bits, verify from 1024 with `legacy` | RFC 9580 |
//! | EdDSA (legacy format) | Curve25519 | RFC 9580 |
//! | EdDSA (GnuPG legacy format) | Ed448, v5 keys only | LibrePGP |
//! | ML-DSA-65+Ed25519, ML-DSA-87+Ed448 | | RFC 9980 |
//! | SLH-DSA-SHAKE-128s, -128f, -256s | | RFC 9980 |
//! | ML-DSA-65+ECDSA | P-384 or brainpoolP384r1 | draft-ietf-openpgp-nist-bp-comp-05 |
//! | ML-DSA-87+ECDSA | P-521 or brainpoolP512r1 | draft-ietf-openpgp-nist-bp-comp-05 |
//! | DSA (`legacy`) | Verify FIPS 186-4 sizes, sign from 2048 bits, no key generation | RFC 9580 |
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
//! | Kyber: ML-KEM-768 or -1024 with ECDH | X25519, X448, P-256, P-384, P-521, brainpoolP256r1, brainpoolP384r1, brainpoolP512r1; v5 keys only | LibrePGP |
//! | ElGamal (legacy) | Decrypt from 1024 bits, encrypt from 2048 with `legacy`, no key generation | RFC 4880 |
//!
//! ## Symmetric
//!
//! | Kind | Algorithms | Specification |
//! |---|---|---|
//! | Ciphers | AES-128, AES-192, AES-256 | RFC 9580 |
//! | Ciphers (legacy) | Camellia-128, -192, -256, Twofish: SEIPDv1, SKESK v4, secret keys | RFC 9580 |
//! | Ciphers (legacy, 64-bit block) | IDEA, Triple DES, CAST5, Blowfish: SEIPDv1, SED, SKESK v4, secret keys | RFC 4880 |
//! | AEAD | OCB, EAX, GCM with AES, Camellia-128, -192, -256 and Twofish | RFC 9580 |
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
//!   packet: read and write.
//! - Signatures: binary, text, cleartext, standalone, timestamp and
//!   third-party confirmation.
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
//! | `legacy` | Allows DSA, ElGamal encryption, RSA verification below 2048 bits or with MD5, SHA-1 or RIPEMD-160, and encryption with IDEA, Triple DES, CAST5 or unauthenticated SED |
//! | `draft-wussler-openpgp-forwarding` | Forwardee keys decrypt forwarded messages, once `DecryptionOptions::enable_draft_forwarding` is set |
//! | `pqc` | No effect: the post-quantum algorithms are always built. Kept for rPGP compatibility. |
//!
//! # Differences from rPGP
//!
//! The `legacy` feature is off by default. Reading unauthenticated SED
//! packets still requires [`composed::DecryptionOptions::enable_legacy`].
//! Enabling a Cargo feature affects every user of the crate in that build.
//!
//! Generated v4 and v5 keys require a primary User ID. Subkeys must match the
//! primary key version, but v5 subkeys may join a v4 key. Generated keys
//! prefer SHA-512, SHA-384 and SHA-256: for rPGP's empty list, GnuPG signs
//! with SHA-1. Armor omits CRC-24 by default. File writers replace
//! the destination by rename, including a symlink itself. On Unix the new
//! file has at most owner read and write permissions.
//!
//! ## Left out on purpose
//!
//! - **DSA key generation** (`KeyType::Dsa`, `DsaKeySize`): glomar does not
//!   generate DSA domain parameters. Existing DSA keys sign and verify with `legacy`.
//! - **RSA under 2048 bits or with `e` ≠ 65537** (e.g. PGP 2 keys) cannot
//!   sign or decrypt. Their protection still unlocks and their signatures
//!   verify with `legacy`.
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
//! - LibrePGP's v5 keys and Kyber: generate, sign and encrypt, for GnuPG.
//!   See [Encrypting for GnuPG](#encrypting-for-gnupg).
//! - Certificate editing on [`composed::SignedSecretKey`]: add subkeys and
//!   User IDs, set lifetimes, revoke.
//! - Key and subkey lifetimes in the key builders.
//! - Padding in SEIPDv2 messages.
//! - Standalone, timestamp and third-party confirmation signatures.
//! - PGP 2's MD5-keyed secret keys and conventional encryption.
//! - AEAD (OCB, EAX, GCM) with Camellia and Twofish, as RFC 9580 §5.13
//!   allows: rPGP takes AES only.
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
