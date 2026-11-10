//! MACs, for the CTR ciphers. AEAD ciphers ignore the negotiated MAC.

crate::names::algorithm_names!(ALL_MAC_ALGORITHMS: "a MAC");

/// No MAC: only with AEAD ciphers, never negotiated.
pub const NONE: Name = Name("none");
/// HMAC-SHA-1 (RFC 4253 §6.4).
pub const HMAC_SHA1: Name = Name("hmac-sha1");
/// HMAC-SHA-256 (RFC 6668).
pub const HMAC_SHA256: Name = Name("hmac-sha2-256");
/// HMAC-SHA-512 (RFC 6668).
pub const HMAC_SHA512: Name = Name("hmac-sha2-512");
/// HMAC-SHA-1, encrypt-then-MAC (OpenSSH's `PROTOCOL` §1.5).
pub const HMAC_SHA1_ETM: Name = Name("hmac-sha1-etm@openssh.com");
/// HMAC-SHA-256, encrypt-then-MAC.
pub const HMAC_SHA256_ETM: Name = Name("hmac-sha2-256-etm@openssh.com");
/// HMAC-SHA-512, encrypt-then-MAC.
pub const HMAC_SHA512_ETM: Name = Name("hmac-sha2-512-etm@openssh.com");

/// Every MAC that negotiates, encrypt-then-MAC first.
pub static ALL_MAC_ALGORITHMS: &[&Name] = &[
    &HMAC_SHA512_ETM,
    &HMAC_SHA256_ETM,
    &HMAC_SHA512,
    &HMAC_SHA256,
    &HMAC_SHA1_ETM,
    &HMAC_SHA1,
];

impl Name {
    /// The HMAC and whether it's encrypt-then-MAC.
    pub(crate) fn hmac(self) -> Option<(glomar::hmac::Algorithm, bool)> {
        use glomar::hmac::{HMAC_SHA1_FOR_LEGACY_USE_ONLY, HMAC_SHA256, HMAC_SHA512};
        Some(match self.0 {
            "hmac-sha1" => (HMAC_SHA1_FOR_LEGACY_USE_ONLY, false),
            "hmac-sha2-256" => (HMAC_SHA256, false),
            "hmac-sha2-512" => (HMAC_SHA512, false),
            "hmac-sha1-etm@openssh.com" => (HMAC_SHA1_FOR_LEGACY_USE_ONLY, true),
            "hmac-sha2-256-etm@openssh.com" => (HMAC_SHA256, true),
            "hmac-sha2-512-etm@openssh.com" => (HMAC_SHA512, true),
            _ => return None,
        })
    }
}
