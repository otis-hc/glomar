//! Packet ciphers.
//!
//! [`ALL_CIPHERS`] has every name glomar can run;
//! [`Preferred::DEFAULT`](crate::Preferred::DEFAULT) offers only the AEADs
//! and AES-CTR. The rest are for peers that offer nothing better:
//!
//! - CBC packets leak plaintext bits (Albrecht, Paterson and Watson, 2009);
//!   OpenSSH turned them off by default in 2016.
//! - The 64-bit block ciphers (3DES, Blowfish, CAST-128, IDEA, DES) wear
//!   out after about `2^32` blocks under one key (Sweet32), so glomar
//!   rekeys them every `2^16` blocks (512 KiB), as RFC 4344 §3.2 asks,
//!   whatever [`Limits`](crate::Limits) says. Single DES (`des-cbc`) has a
//!   56-bit key and is broken outright.
//! - Twofish is sound, but has had far less analysis than AES.

crate::names::algorithm_names!(ALL_CIPHERS: "a packet cipher");

use glomar::aead::{AES_128_GCM as GCM_128, AES_256_GCM as GCM_256};
use glomar::cipher as c;

/// No cipher, before the first key exchange. Never negotiated.
pub const CLEAR: Name = Name("clear");
/// AES-128 in CTR mode (RFC 4344).
pub const AES_128_CTR: Name = Name("aes128-ctr");
/// AES-192 in CTR mode (RFC 4344).
pub const AES_192_CTR: Name = Name("aes192-ctr");
/// AES-256 in CTR mode (RFC 4344).
pub const AES_256_CTR: Name = Name("aes256-ctr");
/// AES-128-GCM (RFC 5647, as OpenSSH names it).
pub const AES_128_GCM: Name = Name("aes128-gcm@openssh.com");
/// AES-256-GCM (RFC 5647, as OpenSSH names it).
pub const AES_256_GCM: Name = Name("aes256-gcm@openssh.com");
/// AES-128-GCM under RFC 5647's own name, which must also be the
/// negotiated MAC ([`crate::mac::AEAD_AES_128_GCM`]). Not in russh.
pub const AEAD_AES_128_GCM: Name = Name("AEAD_AES_128_GCM");
/// AES-256-GCM under RFC 5647's own name. Not in russh.
pub const AEAD_AES_256_GCM: Name = Name("AEAD_AES_256_GCM");
/// ChaCha20-Poly1305 (OpenSSH's `PROTOCOL.chacha20poly1305`).
pub const CHACHA20_POLY1305: Name = Name("chacha20-poly1305@openssh.com");
/// AES-128 in CBC mode (RFC 4253). Legacy.
pub const AES_128_CBC: Name = Name("aes128-cbc");
/// AES-192 in CBC mode (RFC 4253). Legacy.
pub const AES_192_CBC: Name = Name("aes192-cbc");
/// AES-256 in CBC mode (RFC 4253). Legacy.
pub const AES_256_CBC: Name = Name("aes256-cbc");
/// [`AES_256_CBC`] under its name before RFC 4253. Legacy.
pub const RIJNDAEL_CBC: Name = Name("rijndael-cbc@lysator.liu.se");
/// Three-key Triple DES in CBC mode (RFC 4253). Legacy.
pub const TRIPLE_DES_CBC: Name = Name("3des-cbc");
/// Three-key Triple DES in CTR mode (RFC 4344). Legacy.
pub const TRIPLE_DES_CTR: Name = Name("3des-ctr");
/// Blowfish with a 128-bit key in CBC mode (RFC 4253). Legacy.
pub const BLOWFISH_CBC: Name = Name("blowfish-cbc");
/// Blowfish with a 256-bit key in CTR mode (RFC 4344). Legacy.
pub const BLOWFISH_CTR: Name = Name("blowfish-ctr");
/// CAST-128 in CBC mode (RFC 4253). Legacy.
pub const CAST128_CBC: Name = Name("cast128-cbc");
/// CAST-128 in CTR mode (RFC 4344). Legacy.
pub const CAST128_CTR: Name = Name("cast128-ctr");
/// IDEA in CBC mode (RFC 4253). Legacy.
pub const IDEA_CBC: Name = Name("idea-cbc");
/// IDEA in CTR mode (RFC 4344). Legacy.
pub const IDEA_CTR: Name = Name("idea-ctr");
/// Twofish-128 in CBC mode (RFC 4253). Legacy.
pub const TWOFISH_128_CBC: Name = Name("twofish128-cbc");
/// Twofish-192 in CBC mode (RFC 4253). Legacy.
pub const TWOFISH_192_CBC: Name = Name("twofish192-cbc");
/// Twofish-256 in CBC mode (RFC 4253). Legacy.
pub const TWOFISH_256_CBC: Name = Name("twofish256-cbc");
/// [`TWOFISH_256_CBC`] under its RFC 4253 alias. Legacy.
pub const TWOFISH_CBC: Name = Name("twofish-cbc");
/// Twofish-128 in CTR mode (RFC 4344). Legacy.
pub const TWOFISH_128_CTR: Name = Name("twofish128-ctr");
/// Twofish-192 in CTR mode (RFC 4344). Legacy.
pub const TWOFISH_192_CTR: Name = Name("twofish192-ctr");
/// Twofish-256 in CTR mode (RFC 4344). Legacy.
pub const TWOFISH_256_CTR: Name = Name("twofish256-ctr");
/// Single DES in CBC mode (RFC 4253). **Broken**: a 56-bit key.
pub const DES_CBC: Name = Name("des-cbc");
/// No cipher. Never negotiated.
pub const NONE: Name = Name("none");

/// Every cipher that negotiates, strongest first.
pub static ALL_CIPHERS: &[&Name] = &[
    &CHACHA20_POLY1305,
    &AES_256_GCM,
    &AES_128_GCM,
    &AES_256_CTR,
    &AES_192_CTR,
    &AES_128_CTR,
    &AEAD_AES_256_GCM,
    &AEAD_AES_128_GCM,
    &TWOFISH_256_CTR,
    &TWOFISH_192_CTR,
    &TWOFISH_128_CTR,
    &AES_256_CBC,
    &RIJNDAEL_CBC,
    &AES_192_CBC,
    &AES_128_CBC,
    &TWOFISH_256_CBC,
    &TWOFISH_CBC,
    &TWOFISH_192_CBC,
    &TWOFISH_128_CBC,
    &TRIPLE_DES_CTR,
    &BLOWFISH_CTR,
    &CAST128_CTR,
    &IDEA_CTR,
    &TRIPLE_DES_CBC,
    &BLOWFISH_CBC,
    &CAST128_CBC,
    &IDEA_CBC,
    &DES_CBC,
];

/// How a cipher protects packets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    ChaCha20Poly1305,
    /// GCM; `true` for RFC 5647's names, which take the MAC field too.
    Gcm(&'static glomar::aead::Algorithm, bool),
    Ctr(&'static c::Algorithm),
    Cbc(&'static c::Algorithm),
}

impl Name {
    pub(crate) fn mode(self) -> Option<Mode> {
        Some(match self.0 {
            "chacha20-poly1305@openssh.com" => Mode::ChaCha20Poly1305,
            "aes128-gcm@openssh.com" => Mode::Gcm(&GCM_128, false),
            "aes256-gcm@openssh.com" => Mode::Gcm(&GCM_256, false),
            "AEAD_AES_128_GCM" => Mode::Gcm(&GCM_128, true),
            "AEAD_AES_256_GCM" => Mode::Gcm(&GCM_256, true),
            "aes128-ctr" => Mode::Ctr(&c::AES_128),
            "aes192-ctr" => Mode::Ctr(&c::AES_192),
            "aes256-ctr" => Mode::Ctr(&c::AES_256),
            "twofish128-ctr" => Mode::Ctr(&c::TWOFISH_128),
            "twofish192-ctr" => Mode::Ctr(&c::TWOFISH_192),
            "twofish256-ctr" => Mode::Ctr(&c::TWOFISH_256),
            "3des-ctr" => Mode::Ctr(&c::DES_EDE3_FOR_LEGACY_USE_ONLY),
            "blowfish-ctr" => Mode::Ctr(&c::BLOWFISH_256_FOR_LEGACY_USE_ONLY),
            "cast128-ctr" => Mode::Ctr(&c::CAST5_128_FOR_LEGACY_USE_ONLY),
            "idea-ctr" => Mode::Ctr(&c::IDEA_128_FOR_LEGACY_USE_ONLY),
            "aes128-cbc" => Mode::Cbc(&c::AES_128),
            "aes192-cbc" => Mode::Cbc(&c::AES_192),
            "aes256-cbc" | "rijndael-cbc@lysator.liu.se" => Mode::Cbc(&c::AES_256),
            "twofish128-cbc" => Mode::Cbc(&c::TWOFISH_128),
            "twofish192-cbc" => Mode::Cbc(&c::TWOFISH_192),
            "twofish256-cbc" | "twofish-cbc" => Mode::Cbc(&c::TWOFISH_256),
            "3des-cbc" => Mode::Cbc(&c::DES_EDE3_FOR_LEGACY_USE_ONLY),
            "blowfish-cbc" => Mode::Cbc(&c::BLOWFISH_128_FOR_LEGACY_USE_ONLY),
            "cast128-cbc" => Mode::Cbc(&c::CAST5_128_FOR_LEGACY_USE_ONLY),
            "idea-cbc" => Mode::Cbc(&c::IDEA_128_FOR_LEGACY_USE_ONLY),
            "des-cbc" => Mode::Cbc(&c::DES_FOR_LEGACY_USE_ONLY),
            _ => return None,
        })
    }
}

impl Mode {
    pub(crate) const fn key_len(self) -> usize {
        match self {
            Self::ChaCha20Poly1305 => glomar::aead::chacha20_poly1305_openssh::KEY_LEN,
            Self::Gcm(alg, _) => alg.key_len(),
            Self::Ctr(alg) | Self::Cbc(alg) => alg.key_len(),
        }
    }

    pub(crate) const fn iv_len(self) -> usize {
        match self {
            Self::ChaCha20Poly1305 => 0,
            Self::Gcm(..) => 12,
            Self::Ctr(alg) | Self::Cbc(alg) => alg.block_len(),
        }
    }

    pub(crate) const fn is_aead(self) -> bool {
        matches!(self, Self::ChaCha20Poly1305 | Self::Gcm(..))
    }

    /// RFC 5647 §5.1: these names negotiate as the MAC too.
    pub(crate) const fn is_rfc5647(self) -> bool {
        matches!(self, Self::Gcm(_, true))
    }
}
