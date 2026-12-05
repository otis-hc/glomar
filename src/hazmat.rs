//! Low-level primitives, for building protocols that need them directly.
//!
//! Neither `ring` nor `aws-lc-rs` exposes these: each is a building block
//! that is easy to misuse on its own. Prefer the composed APIs where one
//! fits.
//!
//! | Module | What | Prefer |
//! |---|---|---|
//! | [`chacha`] | `ChaCha20`, `XChaCha20`, unauthenticated | [`aead::CHACHA20_POLY1305`], [`aead::XCHACHA20_POLY1305`] |
//! | [`poly1305`] | One-time authenticator: one key, one message | [`aead::CHACHA20_POLY1305`] |
//! | [`salsa`] | `Salsa20`, `XSalsa20`, `HSalsa20`, unauthenticated (`NaCl`) | [`aead::XSALSA20_POLY1305`], [`aead::XCHACHA20_POLY1305`] |
//! | [`siphash`] | SipHash-2-4, a short-input PRF with 64-bit tags | [`hmac`] |
//! | [`threefish`] | Skein's tweakable block ciphers, no mode | [`aead`] |
//! | [`elligator2`] | X25519 public keys as uniform random bytes | [`agreement::X25519`] |
//! | [`modular`] | Arithmetic modulo a public odd number, up to 4096 bits | [`dhe`], [`rsa`] |
//!
//! [`aead`]: crate::aead
//! [`aead::CHACHA20_POLY1305`]: crate::aead::CHACHA20_POLY1305
//! [`aead::XCHACHA20_POLY1305`]: crate::aead::XCHACHA20_POLY1305
//! [`aead::XSALSA20_POLY1305`]: crate::aead::XSALSA20_POLY1305
//! [`agreement::X25519`]: crate::agreement::X25519
//! [`dhe`]: crate::dhe
//! [`hmac`]: crate::hmac
//! [`rsa`]: crate::rsa

// The files stay at the crate root so their paths in the audit lists hold.
#[path = "chacha/mod.rs"]
pub mod chacha;
#[path = "elligator2.rs"]
pub mod elligator2;
#[path = "modular.rs"]
pub mod modular;
#[path = "poly1305/mod.rs"]
pub mod poly1305;
#[path = "salsa/mod.rs"]
pub mod salsa;
#[path = "siphash.rs"]
pub mod siphash;
#[path = "threefish/mod.rs"]
pub mod threefish;
