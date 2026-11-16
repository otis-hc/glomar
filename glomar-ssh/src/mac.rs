//! MACs, for the non-AEAD ciphers. AEAD ciphers ignore the negotiated MAC,
//! except RFC 5647's GCM names, which must be negotiated as both.
//!
//! [`ALL_MAC_ALGORITHMS`] has every name glomar can run;
//! [`Preferred::DEFAULT`](crate::Preferred::DEFAULT) leaves out UMAC and
//! the truncated (`-96`), MD5 and RIPEMD-160 HMACs. HMAC-MD5 is not known to
//! be forgeable, but MD5 collides in seconds; the `-96` tags and `umac-64`
//! save bytes a packet for weaker forgery bounds.

crate::names::algorithm_names!(ALL_MAC_ALGORITHMS: "a MAC");

use glomar::hmac::{self, HMAC_MD5_FOR_LEGACY_USE_ONLY as MD5, HMAC_RIPEMD160 as RIPEMD160};
use glomar::hmac::{HMAC_SHA1_FOR_LEGACY_USE_ONLY as SHA1, HMAC_SHA256 as SHA256};
use glomar::umac;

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
/// UMAC-64 (RFC 4418, OpenSSH's `PROTOCOL` §1.6). Not in russh.
pub const UMAC_64: Name = Name("umac-64@openssh.com");
/// UMAC-128. Not in russh.
pub const UMAC_128: Name = Name("umac-128@openssh.com");
/// UMAC-64, encrypt-then-MAC. Not in russh.
pub const UMAC_64_ETM: Name = Name("umac-64-etm@openssh.com");
/// UMAC-128, encrypt-then-MAC. Not in russh.
pub const UMAC_128_ETM: Name = Name("umac-128-etm@openssh.com");
/// HMAC-SHA-1 cut to 12 bytes (RFC 4253 §6.4). Legacy. Not in russh.
pub const HMAC_SHA1_96: Name = Name("hmac-sha1-96");
/// HMAC-SHA-1 cut to 12 bytes, encrypt-then-MAC. Legacy. Not in russh.
pub const HMAC_SHA1_96_ETM: Name = Name("hmac-sha1-96-etm@openssh.com");
/// HMAC-MD5 (RFC 4253 §6.4). Legacy. Not in russh.
pub const HMAC_MD5: Name = Name("hmac-md5");
/// HMAC-MD5 cut to 12 bytes (RFC 4253 §6.4). Legacy. Not in russh.
pub const HMAC_MD5_96: Name = Name("hmac-md5-96");
/// HMAC-MD5, encrypt-then-MAC. Legacy. Not in russh.
pub const HMAC_MD5_ETM: Name = Name("hmac-md5-etm@openssh.com");
/// HMAC-MD5 cut to 12 bytes, encrypt-then-MAC. Legacy. Not in russh.
pub const HMAC_MD5_96_ETM: Name = Name("hmac-md5-96-etm@openssh.com");
/// HMAC-RIPEMD-160, under its pre-OpenSSH name. Legacy. Not in russh.
pub const HMAC_RIPEMD160: Name = Name("hmac-ripemd160");
/// HMAC-RIPEMD-160, as OpenSSH named it until 7.6. Legacy. Not in russh.
pub const HMAC_RIPEMD160_OPENSSH: Name = Name("hmac-ripemd160@openssh.com");
/// HMAC-RIPEMD-160, encrypt-then-MAC. Legacy. Not in russh.
pub const HMAC_RIPEMD160_ETM: Name = Name("hmac-ripemd160-etm@openssh.com");
/// RFC 5647's MAC name for [`crate::cipher::AEAD_AES_128_GCM`]: chosen only
/// with that cipher, and always with it. Not in russh.
pub const AEAD_AES_128_GCM: Name = Name("AEAD_AES_128_GCM");
/// RFC 5647's MAC name for [`crate::cipher::AEAD_AES_256_GCM`]. Not in
/// russh.
pub const AEAD_AES_256_GCM: Name = Name("AEAD_AES_256_GCM");

/// Every MAC that negotiates, encrypt-then-MAC first.
pub static ALL_MAC_ALGORITHMS: &[&Name] = &[
    &HMAC_SHA512_ETM,
    &HMAC_SHA256_ETM,
    &UMAC_128_ETM,
    &UMAC_64_ETM,
    &HMAC_SHA1_ETM,
    &HMAC_RIPEMD160_ETM,
    &HMAC_SHA1_96_ETM,
    &HMAC_MD5_ETM,
    &HMAC_MD5_96_ETM,
    &HMAC_SHA512,
    &HMAC_SHA256,
    &UMAC_128,
    &UMAC_64,
    &HMAC_SHA1,
    &HMAC_RIPEMD160_OPENSSH,
    &HMAC_RIPEMD160,
    &HMAC_SHA1_96,
    &HMAC_MD5,
    &HMAC_MD5_96,
    &AEAD_AES_256_GCM,
    &AEAD_AES_128_GCM,
];

/// The function behind a MAC name.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Kind {
    Hmac(hmac::Algorithm),
    Umac(&'static umac::Algorithm),
}

/// How a MAC name runs.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Mac {
    pub(crate) kind: Kind,
    pub(crate) etm: bool,
    /// The tag length: the HMAC's, or 12 for the `-96` names.
    pub(crate) tag_len: usize,
}

impl Mac {
    /// The key length: the digest's for HMAC (RFC 4253 §7.2), 16 for UMAC.
    pub(crate) const fn key_len(self) -> usize {
        match self.kind {
            Kind::Hmac(alg) => alg.digest_algorithm().output_len(),
            Kind::Umac(alg) => alg.key_len(),
        }
    }
}

impl Name {
    pub(crate) fn mac(self) -> Option<Mac> {
        let hmac = |alg: hmac::Algorithm, etm, truncated: bool| Mac {
            kind: Kind::Hmac(alg),
            etm,
            tag_len: if truncated {
                12
            } else {
                alg.digest_algorithm().output_len()
            },
        };
        let umac = |alg: &'static umac::Algorithm, etm| Mac {
            kind: Kind::Umac(alg),
            etm,
            tag_len: alg.tag_len(),
        };
        Some(match self.0 {
            "hmac-sha1" => hmac(SHA1, false, false),
            "hmac-sha2-256" => hmac(SHA256, false, false),
            "hmac-sha2-512" => hmac(hmac::HMAC_SHA512, false, false),
            "hmac-sha1-etm@openssh.com" => hmac(SHA1, true, false),
            "hmac-sha2-256-etm@openssh.com" => hmac(SHA256, true, false),
            "hmac-sha2-512-etm@openssh.com" => hmac(hmac::HMAC_SHA512, true, false),
            "hmac-sha1-96" => hmac(SHA1, false, true),
            "hmac-sha1-96-etm@openssh.com" => hmac(SHA1, true, true),
            "hmac-md5" => hmac(MD5, false, false),
            "hmac-md5-96" => hmac(MD5, false, true),
            "hmac-md5-etm@openssh.com" => hmac(MD5, true, false),
            "hmac-md5-96-etm@openssh.com" => hmac(MD5, true, true),
            "hmac-ripemd160" | "hmac-ripemd160@openssh.com" => hmac(RIPEMD160, false, false),
            "hmac-ripemd160-etm@openssh.com" => hmac(RIPEMD160, true, false),
            "umac-64@openssh.com" => umac(&umac::UMAC_64, false),
            "umac-128@openssh.com" => umac(&umac::UMAC_128, false),
            "umac-64-etm@openssh.com" => umac(&umac::UMAC_64, true),
            "umac-128-etm@openssh.com" => umac(&umac::UMAC_128, true),
            _ => return None,
        })
    }

    /// RFC 5647's GCM names, which stand for the cipher's own tag.
    pub(crate) fn is_rfc5647(self) -> bool {
        self == AEAD_AES_128_GCM || self == AEAD_AES_256_GCM
    }
}
