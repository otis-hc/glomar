//! Packet ciphers.
//!
//! CBC modes and 3DES are left out on purpose: CBC packets in SSH leak
//! plaintext bits (Albrecht, Paterson and Watson, 2009), and OpenSSH turned
//! them off by default long ago. Their names are left out too, so code that
//! asks for them doesn't compile.

crate::names::algorithm_names!(ALL_CIPHERS: "a packet cipher");

/// No cipher, before the first key exchange. Never negotiated.
pub const CLEAR: Name = Name("clear");
/// AES-128 in CTR mode.
pub const AES_128_CTR: Name = Name("aes128-ctr");
/// AES-192 in CTR mode.
pub const AES_192_CTR: Name = Name("aes192-ctr");
/// AES-256 in CTR mode.
pub const AES_256_CTR: Name = Name("aes256-ctr");
/// AES-128-GCM (RFC 5647, as OpenSSH names it).
pub const AES_128_GCM: Name = Name("aes128-gcm@openssh.com");
/// AES-256-GCM (RFC 5647, as OpenSSH names it).
pub const AES_256_GCM: Name = Name("aes256-gcm@openssh.com");
/// ChaCha20-Poly1305 (OpenSSH's `PROTOCOL.chacha20poly1305`).
pub const CHACHA20_POLY1305: Name = Name("chacha20-poly1305@openssh.com");
/// No cipher. Never negotiated.
pub const NONE: Name = Name("none");

/// Every cipher that negotiates.
pub static ALL_CIPHERS: &[&Name] = &[
    &CHACHA20_POLY1305,
    &AES_256_GCM,
    &AES_128_GCM,
    &AES_256_CTR,
    &AES_192_CTR,
    &AES_128_CTR,
];

/// How a cipher protects packets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    ChaCha20Poly1305,
    Gcm(&'static glomar::aead::Algorithm),
    Ctr(&'static glomar::cipher::Algorithm),
}

impl Name {
    pub(crate) fn mode(self) -> Option<Mode> {
        Some(match self.0 {
            "chacha20-poly1305@openssh.com" => Mode::ChaCha20Poly1305,
            "aes128-gcm@openssh.com" => Mode::Gcm(&glomar::aead::AES_128_GCM),
            "aes256-gcm@openssh.com" => Mode::Gcm(&glomar::aead::AES_256_GCM),
            "aes128-ctr" => Mode::Ctr(&glomar::cipher::AES_128),
            "aes192-ctr" => Mode::Ctr(&glomar::cipher::AES_192),
            "aes256-ctr" => Mode::Ctr(&glomar::cipher::AES_256),
            _ => return None,
        })
    }
}

impl Mode {
    pub(crate) const fn key_len(self) -> usize {
        match self {
            Self::ChaCha20Poly1305 => glomar::aead::chacha20_poly1305_openssh::KEY_LEN,
            Self::Gcm(alg) => alg.key_len(),
            Self::Ctr(alg) => alg.key_len(),
        }
    }

    pub(crate) const fn iv_len(self) -> usize {
        match self {
            Self::ChaCha20Poly1305 => 0,
            Self::Gcm(_) => 12,
            Self::Ctr(_) => 16,
        }
    }

    pub(crate) const fn is_aead(self) -> bool {
        !matches!(self, Self::Ctr(_))
    }
}
