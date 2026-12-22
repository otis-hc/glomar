//! Authenticated encryption with associated data.
//!
//! | Algorithm | Standard | Key | Nonce | Tag |
//! |---|---|---|---|---|
//! | [`AES_128_GCM`], [`AES_192_GCM`], [`AES_256_GCM`] | SP 800-38D | 16, 24, 32 | 12 | 16 |
//! | [`XAES_256_GCM`] | C2SP `XAES-256-GCM` | 32 | 24 | 16 |
//! | [`CAMELLIA_128_GCM`], [`CAMELLIA_192_GCM`], [`CAMELLIA_256_GCM`] | SP 800-38D with Camellia (RFC 3713, RFC 6367, RFC 9580) | 16, 24, 32 | 12 | 16 |
//! | [`CAMELLIA_128_CCM`], [`CAMELLIA_192_CCM`], [`CAMELLIA_256_CCM`] and `_12`, `_8` | RFC 5528, RFC 5529 | 16, 24, 32 | 7–13 (12 recommended) | 16, 12, 8 |
//! | [`CAMELLIA_128_OCB`], [`CAMELLIA_192_OCB`], [`CAMELLIA_256_OCB`] | RFC 7253 with Camellia (RFC 9580) | 16, 24, 32 | 1–15 (12 recommended) | 16 |
//! | [`CAMELLIA_128_EAX`], [`CAMELLIA_192_EAX`], [`CAMELLIA_256_EAX`] | EAX with Camellia (RFC 9580) | 16, 24, 32 | 1–128 (16 recommended) | 16 |
//! | [`TWOFISH_256_GCM`], [`TWOFISH_256_OCB`], [`TWOFISH_256_EAX`] | GCM, OCB and EAX with Twofish (RFC 9580) | 32 | 12; 1–15; 1–128 | 16 |
//! | [`SM4_GCM`], [`SM4_CCM`] | RFC 8998 §2.2: SP 800-38D and SP 800-38C with SM4 | 16 | 12 | 16 |
//! | [`ARIA_128_GCM`], [`ARIA_256_GCM`] | SP 800-38D with ARIA (RFC 5794, RFC 6209, RFC 8269) | 16, 32 | 12 | 16 |
//! | [`SEED_GCM`], [`SEED_CCM`] | SP 800-38D and SP 800-38C with SEED (RFC 4269, RFC 5669) | 16 | 12 | 16 |
//! | [`KUZNYECHIK_MGM`] and `_TAGLEN96`, [`MAGMA_MGM`] | RFC 9058 (GOST R 34.12-2015, R 1323565.1.026-2019) | 32 | 16, 8 | 16, 12, 8 |
//! | [`AES_128_GCM_SIV`], [`AES_256_GCM_SIV`] | RFC 8452 | 16, 32 | 12 | 16 |
//! | [`AES_128_CCM`], [`AES_192_CCM`], [`AES_256_CCM`] | SP 800-38C, RFC 5116 | 16, 24, 32 | 12 | 16 |
//! | [`AES_128_CCM_8`], [`AES_256_CCM_8`] | RFC 6655 | 16, 32 | 12 | 8 |
//! | [`AES_128_CCM_13_16`], [`AES_128_CCM_13_8`], [`AES_128_CCM_13_4`] | SP 800-38C (Matter, IEEE 802.15.4, Bluetooth LE) | 16 | 13 | 16, 8, 4 |
//! | [`AES_128_OCB`], [`AES_192_OCB`], [`AES_256_OCB`] and `_TAGLEN96`, `_TAGLEN64` | RFC 7253 | 16, 24, 32 | 1–15 (12 recommended) | 16, 12, 8 |
//! | [`AES_SIV_CMAC_256`], [`AES_SIV_CMAC_384`], [`AES_SIV_CMAC_512`] | RFC 5297 | 32, 48, 64 | 1–128 | 16 |
//! | [`AES_128_EAX`], [`AES_192_EAX`], [`AES_256_EAX`] | Bellare, Rogaway and Wagner (FSE 2004) | 16, 24, 32 | 1–128 (16 recommended) | 16 |
//! | [`CHACHA20_POLY1305`] | RFC 8439 | 32 | 12 | 16 |
//! | [`XCHACHA20_POLY1305`] | draft-irtf-cfrg-xchacha-03 | 32 | 24 | 16 |
//! | [`XSALSA20_POLY1305`], [`SALSA20_POLY1305`] | `NaCl` `crypto_secretbox`, no associated data | 32 | 24, 8 | 16 |
//! | [`AEGIS_128L`], [`AEGIS_256`] | draft-irtf-cfrg-aegis-aead-18 | 16, 32 | 16, 32 | 16 |
//! | [`AEGIS_128X2`], [`AEGIS_128X4`], [`AEGIS_256X2`], [`AEGIS_256X4`] | draft-irtf-cfrg-aegis-aead-18 §5 | 16, 32 | 16, 32 | 16 |
//! | [`ASCON_AEAD128`] and `_TAGLEN96`, `_TAGLEN64`, `_TAGLEN32` | SP 800-232 | 16 | 16 | 16, 12, 8, 4 |
//! | [`ASCON_AEAD128_NONCE_MASKING`] and `_TAGLEN96`, `_TAGLEN64`, `_TAGLEN32` | SP 800-232 §4.2.2 | 32 | 16 | 16, 12, 8, 4 |
//!
//! Names follow each standard's registry, and those count differently.
//! CCM's suffixes are bytes: `_8` is an 8-byte tag (RFC 6655), and `_13_4`
//! a 13-byte nonce with a 4-byte tag, in the same style. OCB's and Ascon's
//! `_TAGLEN` suffixes are bits: `_TAGLEN64` is an 8-byte tag (RFC 7253 §6,
//! SP 800-232). Without a suffix, the tag is 16 bytes.
//! [`Algorithm::tag_len`] is always in bytes.
//!
//! Lengths are in bytes. [`Algorithm::nonce_len`] is the recommended nonce
//! length, which [`Nonce::assume_unique_for_key`] produces; other lengths
//! in the algorithm's range go through [`Nonce::try_assume_unique_for_key`].
//!
//! Plaintext and associated data are bounded as each standard requires (GCM:
//! `2^36 - 32` and `2^61 - 1` bytes; GCM-SIV: `2^36` each; OCB: `2^32 - 1`
//! blocks each; CCM: the length field's range; (X)ChaCha20-Poly1305:
//! `2^32 - 1` blocks of 64 bytes; AEGIS: `2^61 - 1` bytes each; Ascon:
//! `2^54` bytes per key, nonces included; (X)Salsa20-Poly1305: no
//! associated data; MGM: both together under `2^61` bytes with Kuznyechik,
//! `2^29` with Magma, and not both empty); other inputs fail.
//!
//! GCM-SIV and SIV resist nonce reuse: repeating a nonce reveals only
//! whether two messages are equal. With the others it is catastrophic.
//! XAES-256-GCM's, XChaCha20-Poly1305's and XSalsa20-Poly1305's 24-byte
//! nonces are long enough to pick at random, as are AEGIS-256's and
//! AEGIS-256X's 32-byte ones; AEGIS-128L's, AEGIS-128X's and
//! Ascon-AEAD128's 16-byte nonces are, for up to `2^48` messages per key.
//! Short tags make forgeries likelier (SP 800-38C Appendix B): 4- and 8-byte
//! tags suit only protocols that bound the number of decryption failures.
//!
//! When authentication fails, the plaintext area is zeroed (a trailing tag
//! is left as it was): unauthenticated plaintext is never released. Input
//! refused before decrypting (a length, nonce or usage limit) is left as it
//! was, for open as for seal; but an `open_within` from a nonzero offset
//! refused for its tag's length or a usage limit has already moved the
//! ciphertext to the front.
//!
//! [`TlsRecordSealingKey`] and [`TlsRecordOpeningKey`] (TLS 1.2 and 1.3,
//! AES-GCM) refuse a sequence number that doesn't increase.
//! [`RandomizedNonceKey`] draws every nonce itself, at most `2^32` per key
//! for nonces under 128 bits (SP 800-38D §8.3). Keys can come straight from
//! HKDF with `UnboundKey::from(okm)`, as in `ring`.
//!
//! Every key enforces usage limits (draft-irtf-cfrg-aead-limits): it counts
//! the data it seals and the forgeries it rejects, and stops at the point
//! where an attacker's advantage could exceed `2^-57` (`2^-20` for 4-byte CCM
//! tags and Magma's 8-byte blocks, which cannot do better: 8 MiB per
//! [`MAGMA_MGM`] key; 4-byte Ascon tags stop after one failed
//! open, as SP 800-232 R5 asks). Past the data limit every seal fails;
//! GCM, for example, allows `2^36` blocks (1 TiB) of seals per key. Past
//! the forgery limit every open fails and seals still work. CCM, OCB, EAX,
//! GCM-SIV, SIV, MGM and Ascon, whose integrity bounds count both, also fail every open
//! once seals and failed opens together pass the data limit.
//!
//! Anyone who can inject messages can spend a key's opens, never its seals.
//! A short tag's forgery limit is small: 64 failed opens for `AES_*_CCM_8`,
//! `AES_*_OCB_TAGLEN64` and `ASCON_*_TAGLEN64`, 32 for `MAGMA_MGM`, 2048 for 4-byte CCM tags,
//! one for `ASCON_*_TAGLEN32`; the data limit takes
//! about 8 MiB of forgeries for `MAGMA_MGM`, 128 GiB for OCB and EAX, 256 GiB for CCM, 512 GiB for GCM-SIV
//! and SIV. A protocol that drops bad messages and keeps its key must count
//! them and rekey before then, or a spoofer can end its incoming traffic for
//! good; one that closes on the first bad message, as TLS over TCP does, is
//! unaffected.
//!
//! [`secretstream`] is libsodium's `crypto_secretstream_xchacha20poly1305`,
//! a stream of chunks under one key that rejects reordered, dropped or
//! replayed chunks; a reader that waits for the final tag also detects
//! truncation.
//! [`cbc_hmac`] is RFC 7518's AES-CBC-HMAC-SHA2, for JWE. `NaCl`'s
//! public-key boxes are in [`crate::crypto_box`].
//!
//! # Example
//!
//! ```
//! use glomar::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
//!
//! let key = LessSafeKey::new(UnboundKey::new(&aead::AES_256_GCM, &[0x42; 32])?);
//! let mut in_out = b"hello, world".to_vec();
//! key.seal_in_place_append_tag(Nonce::assume_unique_for_key([0; 12]), Aad::from(b"header"), &mut in_out)?;
//! let plaintext = key.open_in_place(Nonce::assume_unique_for_key([0; 12]), Aad::from(b"header"), &mut in_out)?;
//! assert_eq!(plaintext, b"hello, world");
//! # Ok::<(), glomar::error::Unspecified>(())
//! ```

use crate::aes::Aes;
use crate::aria::Aria;
use crate::ascon;
use crate::block::{BLOCK_LEN, Block};
use crate::camellia::Camellia;
use crate::error::Unspecified;
use crate::gost::{Kuznyechik, Magma};
use crate::hkdf;
use crate::modes::{
    Aead, aegis, ccm, chacha20_poly1305, eax, gcm, gcm_siv, mgm, ocb, salsa20_poly1305, siv,
    xaes_gcm,
};
use crate::platform::array::{ArrayBuf, copy};
use crate::platform::ct::Choice;
use crate::platform::stack::{self, scrubbed};
use crate::platform::zeroize::Zeroize;
use crate::seed::Seed;
use crate::sm4::Sm4;
use crate::twofish::Twofish;
use core::fmt;
use core::ops::{RangeFrom, RangeInclusive};
use limits::{Limits, Usage};

mod bound;
pub mod cbc_hmac;
pub mod chacha20_poly1305_openssh;
pub(crate) mod limits;
pub mod nonce_sequence;
pub mod quic;
mod randomized;
pub mod secretstream;
mod tls;

pub use bound::{
    BoundKey, OpeningKey, OpeningKeyPreparedNonce, SealingKey, SealingKeyPreparedNonce,
};
pub use randomized::RandomizedNonceKey;
pub use tls::{TlsProtocolId, TlsRecordOpeningKey, TlsRecordSealingKey};

/// The recommended nonce length in bytes, as in `ring`.
pub const NONCE_LEN: usize = 12;

/// The longest nonce any algorithm accepts, in bytes (1024 bits).
pub const MAX_NONCE_LEN: usize = 128;

/// The longest tag of any algorithm, in bytes.
pub const MAX_TAG_LEN: usize = BLOCK_LEN;

/// The longest key of any algorithm (AES-SIV-CMAC-512's), in bytes. Not in
/// `ring` or `aws-lc-rs`.
pub const MAX_KEY_LEN: usize = 64;

/// An AEAD algorithm: a mode with one key, nonce and tag size.
pub struct Algorithm {
    id: Id,
    name: &'static str,
    key_len: usize,
    nonce_len: usize,
    nonce_lens: RangeInclusive<usize>,
    tag_len: usize,
    /// Longest associated data, in bytes.
    max_aad_len: u64,
    limits: Limits,
}

/// The mode behind each algorithm, one line per mode: an [`Id`], and an
/// [`Inner`] key that dispatches to the mode's [`Aead`] implementation.
macro_rules! modes {
    ($($id:ident => $key:ty,)+) => {
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum Id {
            $($id,)+
        }

        #[allow(
            clippy::large_enum_variant,
            reason = "no_std without alloc: SIV needs two expanded keys inline"
        )]
        enum Inner {
            $($id($key),)+
            /// Fails closed. Only for infallible conversions, which never
            /// build it from a valid algorithm and key length.
            Unusable,
        }

        impl Id {
            /// Whether the mode seals a message split across two buffers,
            /// as `LessSafeKey`'s scatter seals need for a non-empty
            /// `extra_in`.
            const fn splits(self) -> bool {
                match self {
                    $(Self::$id => <$key as Aead>::SPLITS,)+
                }
            }
        }

        impl Inner {
            fn new(id: Id, key: &[u8], tag_len: usize) -> Option<Self> {
                match id {
                    $(Id::$id => <$key as Aead>::new(key, tag_len).map(Self::$id),)+
                }
            }

            fn seal(
                &self,
                nonce: &[u8],
                aad: &[u8],
                in_out: &mut [u8],
                extra: &mut [u8],
            ) -> Option<Block> {
                match self {
                    $(Self::$id(k) => k.seal_split(nonce, aad, in_out, extra),)+
                    Self::Unusable => None,
                }
            }

            fn open(&self, nonce: &[u8], aad: &[u8], in_out: &mut [u8], tag: &[u8]) -> Choice {
                match self {
                    $(Self::$id(k) => k.open(nonce, aad, in_out, tag),)+
                    Self::Unusable => {
                        in_out.fill(0);
                        Choice::from_bit(0)
                    }
                }
            }
        }
    };
}

modes! {
    Gcm => gcm::Key<Aes>,
    XaesGcm => xaes_gcm::Key,
    CamelliaGcm => gcm::Key<Camellia>,
    CamelliaCcm => ccm::Key<Camellia>,
    CamelliaOcb => ocb::Key<Camellia>,
    CamelliaEax => eax::Key<Camellia>,
    TwofishGcm => gcm::Key<Twofish>,
    TwofishOcb => ocb::Key<Twofish>,
    TwofishEax => eax::Key<Twofish>,
    Sm4Gcm => gcm::Key<Sm4>,
    Sm4Ccm => ccm::Key<Sm4>,
    AriaGcm => gcm::Key<Aria>,
    SeedGcm => gcm::Key<Seed>,
    SeedCcm => ccm::Key<Seed>,
    KuznyechikMgm => mgm::Key<Kuznyechik, 16>,
    MagmaMgm => mgm::Key<Magma, 8>,
    GcmSiv => gcm_siv::Key,
    Ccm => ccm::Key<Aes>,
    Ocb => ocb::Key<Aes>,
    Siv => siv::Key<Aes>,
    Eax => eax::Key<Aes>,
    ChaCha20Poly1305 => chacha20_poly1305::Key<12>,
    XChaCha20Poly1305 => chacha20_poly1305::Key<24>,
    Salsa20Poly1305 => salsa20_poly1305::Key<8>,
    XSalsa20Poly1305 => salsa20_poly1305::Key<24>,
    Aegis128L => aegis::Key<16, 1>,
    Aegis128X2 => aegis::Key<16, 2>,
    Aegis128X4 => aegis::Key<16, 4>,
    Aegis256 => aegis::Key<32, 1>,
    Aegis256X2 => aegis::Key<32, 2>,
    Aegis256X4 => aegis::Key<32, 4>,
    AsconAead128 => ascon::aead::Key<16>,
    AsconAead128NonceMasking => ascon::aead::Key<32>,
}

impl Id {
    /// [`scrubbed`] as deep as this mode's kernels go.
    fn scrubbed<R>(self, f: impl FnOnce() -> R) -> R {
        match self {
            Self::XaesGcm | Self::KuznyechikMgm => scrubbed::<{ stack::COMPOSED_OP }, _>(f),
            Self::Gcm | Self::Ccm | Self::Ocb | Self::Siv | Self::Eax => {
                use crate::platform::cpu::{AesTier, ClmulTier};
                // The tiers whose frames fit `AES_NI_OP`.
                let aes_ni = matches!(AesTier::get(), AesTier::AesNi(_) | AesTier::AesNiAvx(_))
                    && matches!(ClmulTier::get(), ClmulTier::Clmul(_));
                stack::scrubbed_either::<{ stack::AES_OP }, { stack::AES_NI_OP }, _>(aes_ni, f)
            }
            Self::CamelliaGcm
            | Self::CamelliaCcm
            | Self::CamelliaOcb
            | Self::CamelliaEax
            | Self::TwofishGcm
            | Self::TwofishOcb
            | Self::TwofishEax
            | Self::Sm4Gcm
            | Self::Sm4Ccm
            | Self::AriaGcm
            | Self::SeedGcm
            | Self::SeedCcm
            | Self::Aegis128X4
            | Self::Aegis256X4 => scrubbed::<{ stack::AES_OP }, _>(f),
            Self::Aegis128L | Self::Aegis256 => scrubbed::<{ stack::AES_NI_OP }, _>(f),
            Self::Aegis128X2 | Self::Aegis256X2 => {
                use crate::platform::cpu::AesTier;
                // The bitsliced tier's frames are deeper.
                let hardware = !matches!(AesTier::get(), AesTier::SoftAes(_));
                stack::scrubbed_either::<{ stack::AES_OP }, { stack::AES_NI_OP }, _>(hardware, f)
            }
            Self::AsconAead128 | Self::AsconAead128NonceMasking => {
                scrubbed::<{ stack::SMALL_OP }, _>(f)
            }
            Self::GcmSiv
            | Self::ChaCha20Poly1305
            | Self::XChaCha20Poly1305
            | Self::Salsa20Poly1305
            | Self::XSalsa20Poly1305
            | Self::MagmaMgm => scrubbed::<{ stack::LARGE_OP }, _>(f),
        }
    }

    /// The longest plaintext, in bytes, with a `nonce_len`-byte nonce.
    fn max_input_len(self, nonce_len: usize) -> u64 {
        match self {
            Self::Gcm
            | Self::XaesGcm
            | Self::CamelliaGcm
            | Self::TwofishGcm
            | Self::Sm4Gcm
            | Self::AriaGcm
            | Self::SeedGcm => GCM_MAX,
            Self::GcmSiv => GCM_SIV_MAX,
            Self::Ccm | Self::CamelliaCcm | Self::Sm4Ccm | Self::SeedCcm => ccm_max(nonce_len),
            Self::Ocb | Self::CamelliaOcb | Self::TwofishOcb => OCB_MAX,
            Self::Siv
            | Self::Eax
            | Self::CamelliaEax
            | Self::TwofishEax
            | Self::Salsa20Poly1305
            | Self::XSalsa20Poly1305 => u64::MAX,
            Self::ChaCha20Poly1305 | Self::XChaCha20Poly1305 => CHACHA_MAX,
            Self::Aegis128L
            | Self::Aegis128X2
            | Self::Aegis128X4
            | Self::Aegis256
            | Self::Aegis256X2
            | Self::Aegis256X4 => AEGIS_MAX,
            Self::AsconAead128 | Self::AsconAead128NonceMasking => ASCON_MAX,
            Self::KuznyechikMgm => KUZNYECHIK_MGM_MAX,
            Self::MagmaMgm => MAGMA_MGM_MAX,
        }
    }

    /// The longest associated data, in bytes.
    const fn max_aad_len(self) -> u64 {
        match self {
            Self::Gcm
            | Self::XaesGcm
            | Self::CamelliaGcm
            | Self::TwofishGcm
            | Self::Sm4Gcm
            | Self::AriaGcm
            | Self::SeedGcm => GCM_AAD_MAX,
            Self::GcmSiv => GCM_SIV_MAX,
            Self::Ocb | Self::CamelliaOcb | Self::TwofishOcb => OCB_MAX,
            Self::Aegis128L
            | Self::Aegis128X2
            | Self::Aegis128X4
            | Self::Aegis256
            | Self::Aegis256X2
            | Self::Aegis256X4 => AEGIS_MAX,
            Self::AsconAead128 | Self::AsconAead128NonceMasking => ASCON_MAX,
            Self::Salsa20Poly1305 | Self::XSalsa20Poly1305 => 0,
            Self::KuznyechikMgm => KUZNYECHIK_MGM_MAX,
            Self::MagmaMgm => MAGMA_MGM_MAX,
            Self::Ccm
            | Self::CamelliaCcm
            | Self::Sm4Ccm
            | Self::SeedCcm
            | Self::Siv
            | Self::Eax
            | Self::CamelliaEax
            | Self::TwofishEax
            | Self::ChaCha20Poly1305
            | Self::XChaCha20Poly1305 => u64::MAX,
        }
    }

    /// The usage bounds with a `tag_len`-byte tag.
    const fn limits(self, tag_len: usize) -> Limits {
        match self {
            // Every per-nonce XAES subkey sees at most the key's total.
            Self::Gcm
            | Self::XaesGcm
            | Self::CamelliaGcm
            | Self::TwofishGcm
            | Self::Sm4Gcm
            | Self::AriaGcm
            | Self::SeedGcm => limits::gcm(tag_len),
            Self::GcmSiv | Self::Siv => limits::misuse_resistant(tag_len),
            Self::Ccm | Self::CamelliaCcm | Self::Sm4Ccm | Self::SeedCcm => limits::ccm(tag_len),
            Self::Ocb | Self::CamelliaOcb | Self::TwofishOcb => limits::ocb(tag_len),
            Self::Eax | Self::CamelliaEax | Self::TwofishEax => limits::eax(tag_len),
            // Poly1305's bound; with no length block it charges one too many.
            Self::ChaCha20Poly1305
            | Self::XChaCha20Poly1305
            | Self::Salsa20Poly1305
            | Self::XSalsa20Poly1305 => limits::chacha20_poly1305(tag_len),
            Self::Aegis128L
            | Self::Aegis128X2
            | Self::Aegis128X4
            | Self::Aegis256
            | Self::Aegis256X2
            | Self::Aegis256X4 => limits::aegis(tag_len),
            Self::AsconAead128 | Self::AsconAead128NonceMasking => limits::ascon(tag_len),
            Self::KuznyechikMgm => limits::mgm(16, tag_len),
            Self::MagmaMgm => limits::mgm(8, tag_len),
        }
    }
}

impl Algorithm {
    /// The key length in bytes.
    #[must_use]
    pub const fn key_len(&self) -> usize {
        self.key_len
    }

    /// The tag length in bytes.
    #[must_use]
    pub const fn tag_len(&self) -> usize {
        self.tag_len
    }

    /// The recommended nonce length in bytes.
    #[must_use]
    pub const fn nonce_len(&self) -> usize {
        self.nonce_len
    }

    /// Every nonce length the algorithm accepts, in bytes.
    #[must_use]
    pub fn nonce_lens(&self) -> RangeInclusive<usize> {
        self.nonce_lens.clone()
    }

    /// The longest associated data the algorithm accepts, in bytes: 0 for
    /// [`XSALSA20_POLY1305`] and [`SALSA20_POLY1305`]. Not in `ring` or
    /// `aws-lc-rs`.
    #[must_use]
    pub const fn max_aad_len(&self) -> u64 {
        self.max_aad_len
    }
}

impl PartialEq for Algorithm {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
    }
}

impl Eq for Algorithm {}

impl fmt::Debug for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name)
    }
}

/// SP 800-38D §5.2.1.1: plaintext at most `2^39 - 256` bits.
const GCM_MAX: u64 = (1 << 36) - 32;
/// SP 800-38D §5.2.1.1: AAD at most `2^64 - 1` bits.
const GCM_AAD_MAX: u64 = (1 << 61) - 1;
/// RFC 8452 §6: `P_MAX` and `A_MAX` are both `2^36` bytes.
const GCM_SIV_MAX: u64 = 1 << 36;
/// Offsets are computed for block indices below `2^ocb::L_COUNT`, in both
/// the plaintext and HASH over the AAD.
const OCB_MAX: u64 = ((1 << ocb::L_COUNT) - 1) * 16;

/// RFC 8439 §2.8: the 32-bit block counter starts at 1, so `2^32 - 1`
/// blocks of 64 bytes.
const CHACHA_MAX: u64 = ((1 << 32) - 1) * 64;

/// draft-irtf-cfrg-aegis-aead-18 §3, §4: `P_MAX` and `A_MAX` are `2^61 - 1`
/// bytes.
const AEGIS_MAX: u64 = (1 << 61) - 1;

/// SP 800-232 R6: `2^54` bytes per key, its 16-byte nonce included.
const ASCON_MAX: u64 = (1 << 54) - 16;

/// RFC 9058 §4.1: the data and associated data are together under `2^(n/2)`
/// bits.
const KUZNYECHIK_MGM_MAX: u64 = (1 << 61) - 1;
const MAGMA_MGM_MAX: u64 = (1 << 29) - 1;

/// CCM's payload length field has `15 - nonce_len` bytes (SP 800-38C §A.2.1);
/// eight of them cover any length.
fn ccm_max(nonce_len: usize) -> u64 {
    let bits = u32::try_from(15usize.wrapping_sub(nonce_len).wrapping_mul(8)).unwrap_or(u32::MAX);
    1u64.checked_shl(bits)
        .map_or(u64::MAX, |n| n.wrapping_sub(1))
}

/// The algorithms, one per line: what a mode fixes (its length limits and
/// usage bounds) comes from its [`Id`]. Each takes only its nonce length
/// unless an `in` range says otherwise.
macro_rules! algorithms {
    (@lens $nonce:literal) => { $nonce..=$nonce };
    (@lens $nonce:literal $lens:expr) => { $lens };
    ($($(#[$doc:meta])* $name:ident: $id:ident, key $key:literal, nonce $nonce:literal $(in $lens:expr)?, tag $tag:literal;)+) => {
        $(
            $(#[$doc])*
            pub static $name: Algorithm = Algorithm {
                id: Id::$id,
                name: stringify!($name),
                key_len: $key,
                nonce_len: $nonce,
                nonce_lens: algorithms!(@lens $nonce $($lens)?),
                tag_len: $tag,
                max_aad_len: Id::$id.max_aad_len(),
                limits: Id::$id.limits($tag),
            };
        )+

        /// Every algorithm, in declaration order. Not in `ring` or `aws-lc-rs`.
        pub static ALL_ALGORITHMS: &[&Algorithm] = &[$(&$name),+];

        // Keys, nonces and tags are copied into buffers of these sizes.
        $(const _: () = assert!(
            $key <= MAX_KEY_LEN
                && $tag <= MAX_TAG_LEN
                && *algorithms!(@lens $nonce $($lens)?).end() <= MAX_NONCE_LEN
        );)+
    };
}

algorithms! {
    /// AES-128 in GCM (SP 800-38D).
    AES_128_GCM: Gcm, key 16, nonce 12, tag 16;
    /// AES-192 in GCM (SP 800-38D).
    AES_192_GCM: Gcm, key 24, nonce 12, tag 16;
    /// AES-256 in GCM (SP 800-38D).
    AES_256_GCM: Gcm, key 32, nonce 12, tag 16;
    /// XAES-256-GCM (C2SP), with 24-byte nonces safe to pick at random.
    /// Not in `ring` or `aws-lc-rs`.
    ///
    /// AES-256-GCM under a subkey derived from the first half of the nonce,
    /// with the second as its IV: `2^80` random nonces collide with
    /// probability about `2^-32`. The key's usage bound is AES-GCM's over all its messages, which
    /// holds for every subkey whatever the nonces.
    XAES_256_GCM: XaesGcm, key 32, nonce 24, tag 16;
    /// Camellia-128 in GCM, as in TLS's `CAMELLIA_128_GCM` suites (RFC
    /// 6367), for legacy protocols only. Not in `ring` or `aws-lc-rs`.
    CAMELLIA_128_GCM: CamelliaGcm, key 16, nonce 12, tag 16;
    /// Camellia-192 in GCM, as `OpenPGP` (RFC 9580 §5.13.5) allows, for
    /// legacy protocols only. Not in `ring` or `aws-lc-rs`.
    CAMELLIA_192_GCM: CamelliaGcm, key 24, nonce 12, tag 16;
    /// Camellia-256 in GCM, as in TLS's `CAMELLIA_256_GCM` suites (RFC
    /// 6367), for legacy protocols only. Not in `ring` or `aws-lc-rs`.
    CAMELLIA_256_GCM: CamelliaGcm, key 32, nonce 12, tag 16;
    /// Camellia-128 in CCM (RFC 5528), as in `IPsec` ESP (RFC 5529), for
    /// legacy protocols only. Not in `ring` or `aws-lc-rs`.
    ///
    /// Nonces of 7 to 13 bytes: ESP's are 11, RFC 5528's 13. Plaintexts up
    /// to `2^24 - 1` bytes with a 12-byte nonce, `2^16 - 1` with 13.
    CAMELLIA_128_CCM: CamelliaCcm, key 16, nonce 12 in 7..=13, tag 16;
    /// [`CAMELLIA_128_CCM`] with ESP's 12-byte tag.
    CAMELLIA_128_CCM_12: CamelliaCcm, key 16, nonce 12 in 7..=13, tag 12;
    /// [`CAMELLIA_128_CCM`] with ESP's 8-byte tag.
    CAMELLIA_128_CCM_8: CamelliaCcm, key 16, nonce 12 in 7..=13, tag 8;
    /// Camellia-192 in CCM: see [`CAMELLIA_128_CCM`].
    CAMELLIA_192_CCM: CamelliaCcm, key 24, nonce 12 in 7..=13, tag 16;
    /// [`CAMELLIA_192_CCM`] with ESP's 12-byte tag.
    CAMELLIA_192_CCM_12: CamelliaCcm, key 24, nonce 12 in 7..=13, tag 12;
    /// [`CAMELLIA_192_CCM`] with ESP's 8-byte tag.
    CAMELLIA_192_CCM_8: CamelliaCcm, key 24, nonce 12 in 7..=13, tag 8;
    /// Camellia-256 in CCM: see [`CAMELLIA_128_CCM`].
    CAMELLIA_256_CCM: CamelliaCcm, key 32, nonce 12 in 7..=13, tag 16;
    /// [`CAMELLIA_256_CCM`] with ESP's 12-byte tag.
    CAMELLIA_256_CCM_12: CamelliaCcm, key 32, nonce 12 in 7..=13, tag 12;
    /// [`CAMELLIA_256_CCM`] with ESP's 8-byte tag.
    CAMELLIA_256_CCM_8: CamelliaCcm, key 32, nonce 12 in 7..=13, tag 8;
    /// Camellia-128 in OCB (RFC 7253), as in `OpenPGP` (RFC 9580 §5.13.4), for
    /// legacy protocols only. Not in `ring` or `aws-lc-rs`.
    CAMELLIA_128_OCB: CamelliaOcb, key 16, nonce 12 in 1..=15, tag 16;
    /// Camellia-192 in OCB (RFC 7253), as in `OpenPGP` (RFC 9580 §5.13.4), for
    /// legacy protocols only. Not in `ring` or `aws-lc-rs`.
    CAMELLIA_192_OCB: CamelliaOcb, key 24, nonce 12 in 1..=15, tag 16;
    /// Camellia-256 in OCB (RFC 7253), as in `OpenPGP` (RFC 9580 §5.13.4), for
    /// legacy protocols only. Not in `ring` or `aws-lc-rs`.
    CAMELLIA_256_OCB: CamelliaOcb, key 32, nonce 12 in 1..=15, tag 16;
    /// Camellia-128 in EAX, as in `OpenPGP` (RFC 9580 §5.13.3), for legacy
    /// protocols only. Not in `ring` or `aws-lc-rs`.
    CAMELLIA_128_EAX: CamelliaEax, key 16, nonce 16 in 1..=MAX_NONCE_LEN, tag 16;
    /// Camellia-192 in EAX, as in `OpenPGP` (RFC 9580 §5.13.3), for legacy
    /// protocols only. Not in `ring` or `aws-lc-rs`.
    CAMELLIA_192_EAX: CamelliaEax, key 24, nonce 16 in 1..=MAX_NONCE_LEN, tag 16;
    /// Camellia-256 in EAX, as in `OpenPGP` (RFC 9580 §5.13.3), for legacy
    /// protocols only. Not in `ring` or `aws-lc-rs`.
    CAMELLIA_256_EAX: CamelliaEax, key 32, nonce 16 in 1..=MAX_NONCE_LEN, tag 16;
    /// Twofish with a 256-bit key in GCM, as `OpenPGP` (RFC 9580 §5.13.5)
    /// allows, for legacy protocols only. Not in `ring` or `aws-lc-rs`.
    TWOFISH_256_GCM: TwofishGcm, key 32, nonce 12, tag 16;
    /// Twofish with a 256-bit key in OCB (RFC 7253), as `OpenPGP` (RFC 9580
    /// §5.13.4) allows, for legacy protocols only. Not in `ring` or
    /// `aws-lc-rs`.
    TWOFISH_256_OCB: TwofishOcb, key 32, nonce 12 in 1..=15, tag 16;
    /// Twofish with a 256-bit key in EAX, as `OpenPGP` (RFC 9580 §5.13.3)
    /// allows, for legacy protocols only. Not in `ring` or `aws-lc-rs`.
    TWOFISH_256_EAX: TwofishEax, key 32, nonce 16 in 1..=MAX_NONCE_LEN, tag 16;
    /// `AEAD_SM4_GCM` (RFC 8998 §2.2.1): SM4 in GCM, as in TLS 1.3's
    /// `TLS_SM4_GCM_SM3`. Not in `ring` or `aws-lc-rs`.
    SM4_GCM: Sm4Gcm, key 16, nonce 12, tag 16;
    /// `AEAD_SM4_CCM` (RFC 8998 §2.2.2): SM4 in CCM with RFC 5116's nonce and
    /// tag sizes, as in TLS 1.3's `TLS_SM4_CCM_SM3`. Plaintexts up to
    /// `2^24 - 1` bytes. Not in `ring` or `aws-lc-rs`.
    SM4_CCM: Sm4Ccm, key 16, nonce 12, tag 16;
    /// ARIA-128 in GCM, as in TLS's `ARIA_128_GCM` suites (RFC 6209) and
    /// SRTP's `AEAD_ARIA_128_GCM` (RFC 8269). Not in `ring` or `aws-lc-rs`.
    ARIA_128_GCM: AriaGcm, key 16, nonce 12, tag 16;
    /// ARIA-256 in GCM, as in TLS's `ARIA_256_GCM` suites (RFC 6209) and
    /// SRTP's `AEAD_ARIA_256_GCM` (RFC 8269). Not in `ring` or `aws-lc-rs`.
    ARIA_256_GCM: AriaGcm, key 32, nonce 12, tag 16;
    /// SEED in GCM (SP 800-38D) with RFC 5116's nonce and tag sizes. RFC
    /// 5669's SRTP `SEED_128_GCM_96` sends the first 12 bytes of this tag.
    /// Not in `ring` or `aws-lc-rs`.
    SEED_GCM: SeedGcm, key 16, nonce 12, tag 16;
    /// SEED in CCM (SP 800-38C) with RFC 5116's nonce and tag sizes, as RFC
    /// 5669 defines SEED-CCM. Plaintexts up to `2^24 - 1` bytes. Not in
    /// `ring` or `aws-lc-rs`.
    SEED_CCM: SeedCcm, key 16, nonce 12, tag 16;
    /// Kuznyechik ([`crate::cipher::KUZNYECHIK`]) in MGM (RFC 9058), as in TLS
    /// 1.3's `TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM` suites (RFC 9367). Not
    /// in `ring` or `aws-lc-rs`.
    ///
    /// Nonces are 127 bits: a set top bit is refused (RFC 9367 clears it),
    /// as are associated data and plaintext that are both empty.
    KUZNYECHIK_MGM: KuznyechikMgm, key 32, nonce 16, tag 16;
    /// [`KUZNYECHIK_MGM`] with the 12-byte tag of `IPsec`'s
    /// `ENCR_KUZNYECHIK_MGM` (RFC 9227 §4.2).
    KUZNYECHIK_MGM_TAGLEN96: KuznyechikMgm, key 32, nonce 16, tag 12;
    /// Magma ([`crate::cipher::MAGMA`]) in MGM (RFC 9058), as in TLS 1.3's
    /// `TLS_GOSTR341112_256_WITH_MAGMA_MGM` suites (RFC 9367) and `IPsec`'s
    /// `ENCR_MAGMA_MGM` (RFC 9227). Not in `ring` or `aws-lc-rs`.
    ///
    /// Nonces are 63 bits, too short to pick at random; see
    /// [`KUZNYECHIK_MGM`] for what it refuses. Its 64-bit blocks allow only
    /// 8 MiB per key, hence those protocols' key trees
    /// ([`crate::gost::TlsTree`]). Prefer [`KUZNYECHIK_MGM`].
    MAGMA_MGM: MagmaMgm, key 32, nonce 8, tag 8;
    /// AES-128-GCM-SIV (RFC 8452), nonce-misuse resistant.
    AES_128_GCM_SIV: GcmSiv, key 16, nonce 12, tag 16;
    /// AES-256-GCM-SIV (RFC 8452), nonce-misuse resistant.
    AES_256_GCM_SIV: GcmSiv, key 32, nonce 12, tag 16;
    /// `AEAD_AES_128_CCM` (RFC 5116 §5.3). Plaintexts up to `2^24 - 1` bytes.
    AES_128_CCM: Ccm, key 16, nonce 12, tag 16;
    /// AES-192 in CCM (SP 800-38C) with RFC 5116's nonce and tag sizes.
    /// Plaintexts up to `2^24 - 1` bytes.
    AES_192_CCM: Ccm, key 24, nonce 12, tag 16;
    /// `AEAD_AES_256_CCM` (RFC 5116 §5.4). Plaintexts up to `2^24 - 1` bytes.
    AES_256_CCM: Ccm, key 32, nonce 12, tag 16;
    /// `AEAD_AES_128_CCM_8` (RFC 6655 §6), as in TLS's `CCM_8` suites.
    AES_128_CCM_8: Ccm, key 16, nonce 12, tag 8;
    /// `AEAD_AES_256_CCM_8` (RFC 6655 §6), as in TLS's `CCM_8` suites.
    AES_256_CCM_8: Ccm, key 32, nonce 12, tag 8;
    /// AES-128 in CCM with a 13-byte nonce and 16-byte tag, as in Matter.
    /// Plaintexts up to 65535 bytes.
    AES_128_CCM_13_16: Ccm, key 16, nonce 13, tag 16;
    /// AES-128 in CCM with a 13-byte nonce and 8-byte tag, as in IEEE
    /// 802.15.4 (`MIC-64`). Plaintexts up to 65535 bytes.
    AES_128_CCM_13_8: Ccm, key 16, nonce 13, tag 8;
    /// AES-128 in CCM with a 13-byte nonce and 4-byte tag, as in
    /// Bluetooth LE link-layer encryption. Plaintexts up to 65535 bytes.
    AES_128_CCM_13_4: Ccm, key 16, nonce 13, tag 4;
    /// `AEAD_AES_128_OCB_TAGLEN128` (RFC 7253 §6).
    AES_128_OCB: Ocb, key 16, nonce 12 in 1..=15, tag 16;
    /// `AEAD_AES_192_OCB_TAGLEN128` (RFC 7253 §6).
    AES_192_OCB: Ocb, key 24, nonce 12 in 1..=15, tag 16;
    /// `AEAD_AES_256_OCB_TAGLEN128` (RFC 7253 §6).
    AES_256_OCB: Ocb, key 32, nonce 12 in 1..=15, tag 16;
    /// `AEAD_AES_128_OCB_TAGLEN96` (RFC 7253 §6).
    AES_128_OCB_TAGLEN96: Ocb, key 16, nonce 12 in 1..=15, tag 12;
    /// `AEAD_AES_192_OCB_TAGLEN96` (RFC 7253 §6).
    AES_192_OCB_TAGLEN96: Ocb, key 24, nonce 12 in 1..=15, tag 12;
    /// `AEAD_AES_256_OCB_TAGLEN96` (RFC 7253 §6).
    AES_256_OCB_TAGLEN96: Ocb, key 32, nonce 12 in 1..=15, tag 12;
    /// `AEAD_AES_128_OCB_TAGLEN64` (RFC 7253 §6).
    AES_128_OCB_TAGLEN64: Ocb, key 16, nonce 12 in 1..=15, tag 8;
    /// `AEAD_AES_192_OCB_TAGLEN64` (RFC 7253 §6).
    AES_192_OCB_TAGLEN64: Ocb, key 24, nonce 12 in 1..=15, tag 8;
    /// `AEAD_AES_256_OCB_TAGLEN64` (RFC 7253 §6).
    AES_256_OCB_TAGLEN64: Ocb, key 32, nonce 12 in 1..=15, tag 8;
    /// `AEAD_AES_SIV_CMAC_256` (RFC 5297 §6.1): AES-128 for both S2V and
    /// CTR, nonce-misuse resistant. The tag is the synthetic IV `V`, which
    /// RFC 5297's wire format places before the ciphertext.
    AES_SIV_CMAC_256: Siv, key 32, nonce 12 in 1..=MAX_NONCE_LEN, tag 16;
    /// `AEAD_AES_SIV_CMAC_384` (RFC 5297 §6.2): AES-192, nonce-misuse resistant.
    AES_SIV_CMAC_384: Siv, key 48, nonce 12 in 1..=MAX_NONCE_LEN, tag 16;
    /// `AEAD_AES_SIV_CMAC_512` (RFC 5297 §6.3): AES-256, nonce-misuse resistant.
    AES_SIV_CMAC_512: Siv, key 64, nonce 12 in 1..=MAX_NONCE_LEN, tag 16;
    /// AES-128 in EAX (Bellare, Rogaway and Wagner, FSE 2004), as in
    /// `OpenPGP` (RFC 9580). A 16-byte nonce is safe to pick at random. Not
    /// in `ring` or `aws-lc-rs`.
    AES_128_EAX: Eax, key 16, nonce 16 in 1..=MAX_NONCE_LEN, tag 16;
    /// AES-192 in EAX. Not in `ring` or `aws-lc-rs`.
    AES_192_EAX: Eax, key 24, nonce 16 in 1..=MAX_NONCE_LEN, tag 16;
    /// AES-256 in EAX, as in `OpenPGP` (RFC 9580). Not in `ring` or
    /// `aws-lc-rs`.
    AES_256_EAX: Eax, key 32, nonce 16 in 1..=MAX_NONCE_LEN, tag 16;
    /// `AEAD_CHACHA20_POLY1305` (RFC 8439 §2.8).
    CHACHA20_POLY1305: ChaCha20Poly1305, key 32, nonce 12, tag 16;
    /// XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha-03 §2), with 24-byte
    /// nonces safe to pick at random. Not in `ring` or `aws-lc-rs`.
    XCHACHA20_POLY1305: XChaCha20Poly1305, key 32, nonce 24, tag 16;
    /// XSalsa20-Poly1305: `NaCl`'s `crypto_secretbox` ("Cryptography in
    /// `NaCl`" §9), as in libsodium and `DNSCrypt`. Not in `ring` or
    /// `aws-lc-rs`.
    ///
    /// 24-byte nonces are safe to pick at random. No associated data: a
    /// non-empty [`Aad`] fails. `NaCl` puts the tag before the ciphertext: seal with
    /// [`LessSafeKey::seal_in_place_separate_tag`].
    XSALSA20_POLY1305: XSalsa20Poly1305, key 32, nonce 24, tag 16;
    /// [`XSALSA20_POLY1305`]'s construction over `Salsa20`. Not in `ring` or
    /// `aws-lc-rs`.
    ///
    /// `crypto_secretbox` under a precomputed `HSalsa20` subkey; no standard
    /// names it. Its 8-byte nonces are too short to pick at random.
    SALSA20_POLY1305: Salsa20Poly1305, key 32, nonce 8, tag 16;
    /// AEGIS-128L (draft-irtf-cfrg-aegis-aead-18 §3) with a 128-bit tag.
    /// Commits to the key, but not fully to the associated data (§10.1.2).
    /// Not in `ring` or `aws-lc-rs`.
    AEGIS_128L: Aegis128L, key 16, nonce 16, tag 16;
    /// AEGIS-256 (draft-irtf-cfrg-aegis-aead-18 §4) with a 128-bit tag, and
    /// a 32-byte nonce safe to pick at random. Not in `ring` or `aws-lc-rs`.
    AEGIS_256: Aegis256, key 32, nonce 32, tag 16;
    /// AEGIS-128X2 (draft-irtf-cfrg-aegis-aead-18 §5.4): two AEGIS-128L
    /// states in parallel, for 256-bit vector units. As [`AEGIS_128L`] for
    /// security. Not in `ring` or `aws-lc-rs`.
    AEGIS_128X2: Aegis128X2, key 16, nonce 16, tag 16;
    /// AEGIS-128X4 (draft-irtf-cfrg-aegis-aead-18 §5.4): four AEGIS-128L
    /// states in parallel, for 512-bit vector units. Not in `ring` or
    /// `aws-lc-rs`.
    AEGIS_128X4: Aegis128X4, key 16, nonce 16, tag 16;
    /// AEGIS-256X2 (draft-irtf-cfrg-aegis-aead-18 §5.5): two AEGIS-256
    /// states in parallel. As [`AEGIS_256`] for security. Not in `ring` or
    /// `aws-lc-rs`.
    AEGIS_256X2: Aegis256X2, key 32, nonce 32, tag 16;
    /// AEGIS-256X4 (draft-irtf-cfrg-aegis-aead-18 §5.5): four AEGIS-256
    /// states in parallel. Not in `ring` or `aws-lc-rs`.
    AEGIS_256X4: Aegis256X4, key 32, nonce 32, tag 16;
    /// Ascon-AEAD128 (NIST SP 800-232 §4) with its full 128-bit tag, for
    /// constrained devices. Not in `ring` or `aws-lc-rs`.
    ASCON_AEAD128: AsconAead128, key 16, nonce 16, tag 16;
    /// [`ASCON_AEAD128`] with its tag cut to 96 bits (§4.2.1). A key takes
    /// `2^38` failed opens.
    ASCON_AEAD128_TAGLEN96: AsconAead128, key 16, nonce 16, tag 12;
    /// [`ASCON_AEAD128`] with its tag cut to 64 bits (§4.2.1). A key takes
    /// 64 failed opens.
    ASCON_AEAD128_TAGLEN64: AsconAead128, key 16, nonce 16, tag 8;
    /// [`ASCON_AEAD128`] with its tag cut to 32 bits (§4.2.1).
    ///
    /// # Security
    ///
    /// One guess forges with probability `2^-32`, so SP 800-232 R4 allows it
    /// only after a risk analysis, and R5 one failed open per key: the
    /// first forgery stops every later open under the key.
    ASCON_AEAD128_TAGLEN32: AsconAead128, key 16, nonce 16, tag 4;
    /// Ascon-AEAD128 with nonce masking (SP 800-232 §4.2.2). Not in `ring`
    /// or `aws-lc-rs`.
    ///
    /// A 32-byte key `K1 || K2` encrypts under `K1` with nonce `N ⊕ K2`,
    /// keeping 128-bit security across many keys (§4.4.2). It gives up
    /// context commitment and related-key security: `(K1 || K2, N)` and
    /// `(K1 || K2', N')` with `N ⊕ K2 = N' ⊕ K2'` encrypt alike.
    ASCON_AEAD128_NONCE_MASKING: AsconAead128NonceMasking, key 32, nonce 16, tag 16;
    /// [`ASCON_AEAD128_NONCE_MASKING`] with its tag cut to 96 bits.
    ASCON_AEAD128_NONCE_MASKING_TAGLEN96: AsconAead128NonceMasking, key 32, nonce 16, tag 12;
    /// [`ASCON_AEAD128_NONCE_MASKING`] with its tag cut to 64 bits.
    ASCON_AEAD128_NONCE_MASKING_TAGLEN64: AsconAead128NonceMasking, key 32, nonce 16, tag 8;
    /// [`ASCON_AEAD128_NONCE_MASKING`] with its tag cut to 32 bits: see
    /// [`ASCON_AEAD128_TAGLEN32`]'s warning.
    ASCON_AEAD128_NONCE_MASKING_TAGLEN32: AsconAead128NonceMasking, key 32, nonce 16, tag 4;
}

/// A nonce for a single seal or open, of up to [`MAX_NONCE_LEN`] bytes.
pub struct Nonce(ArrayBuf<MAX_NONCE_LEN>);

impl Nonce {
    /// A nonce from bytes the caller promises are unique for the key. Its
    /// length is checked against the algorithm when used.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `value` is empty or longer than [`MAX_NONCE_LEN`].
    pub fn try_assume_unique_for_key(value: &[u8]) -> Result<Self, Unspecified> {
        if value.is_empty() {
            return Err(Unspecified);
        }
        ArrayBuf::from_slice(value).map(Self).ok_or(Unspecified)
    }

    /// A [`NONCE_LEN`]-byte nonce the caller promises is unique for the key.
    #[must_use]
    pub fn assume_unique_for_key(value: [u8; NONCE_LEN]) -> Self {
        Self(ArrayBuf::from_array(value))
    }

    /// The bytes, using the nonce up: it is for one seal or open. Passed on
    /// borrowed, as a 136-byte move per call costs ~5% of a small seal.
    pub(crate) const fn into_inner(self) -> ArrayBuf<MAX_NONCE_LEN> {
        self.0
    }
}

impl From<&[u8; NONCE_LEN]> for Nonce {
    fn from(bytes: &[u8; NONCE_LEN]) -> Self {
        Self::assume_unique_for_key(*bytes)
    }
}

/// All 16 bytes. `aws-lc-rs` keeps the first 12 and drops the rest, so a
/// counter there repeats GCM's nonce; here a 12-byte-only algorithm such as
/// GCM refuses the nonce instead.
impl From<&[u8; 16]> for Nonce {
    fn from(iv: &[u8; 16]) -> Self {
        Self(ArrayBuf::from_array(*iv))
    }
}

/// Little-endian words, as in `aws-lc-rs`.
impl From<&[u32; 3]> for Nonce {
    fn from(words: &[u32; 3]) -> Self {
        let mut bytes = [0; NONCE_LEN];
        let (chunks, _) = bytes.as_chunks_mut::<4>();
        chunks
            .iter_mut()
            .zip(words)
            .for_each(|(b, w)| *b = w.to_le_bytes());
        Self::assume_unique_for_key(bytes)
    }
}

impl AsRef<[u8]> for Nonce {
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

impl fmt::Debug for Nonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Nonce")
            .field(&crate::platform::hex::Hex(self.as_ref()))
            .finish()
    }
}

/// Supplies a nonce per operation for [`SealingKey`] and [`OpeningKey`].
pub trait NonceSequence {
    /// The next nonce. Once this fails, it must keep failing.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] when the sequence is exhausted.
    fn advance(&mut self) -> Result<Nonce, Unspecified>;
}

/// Associated data: authenticated, not encrypted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Aad<A>(A);

impl<A: AsRef<[u8]>> Aad<A> {
    /// Wraps `aad`.
    pub const fn from(aad: A) -> Self {
        Self(aad)
    }
}

impl Aad<[u8; 0]> {
    /// Empty associated data.
    #[must_use]
    pub const fn empty() -> Self {
        Self([])
    }
}

impl<A> Aad<A> {
    fn into_inner(self) -> A {
        self.0
    }
}

impl<A: AsRef<[u8]>> AsRef<[u8]> for Aad<A> {
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

/// An authentication tag of up to [`MAX_TAG_LEN`] bytes.
#[derive(Clone, Copy)]
pub struct Tag(ArrayBuf<MAX_TAG_LEN>);

impl AsRef<[u8]> for Tag {
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

impl From<[u8; MAX_TAG_LEN]> for Tag {
    fn from(value: [u8; MAX_TAG_LEN]) -> Self {
        Self(ArrayBuf::from_array(value))
    }
}

impl TryFrom<&[u8]> for Tag {
    type Error = Unspecified;

    /// Its length is checked against the algorithm when used.
    fn try_from(value: &[u8]) -> Result<Self, Unspecified> {
        if value.is_empty() {
            return Err(Unspecified);
        }
        ArrayBuf::from_slice(value).map(Self).ok_or(Unspecified)
    }
}

impl fmt::Debug for Tag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Tag")
            .field(&crate::platform::hex::Hex(self.as_ref()))
            .finish()
    }
}

/// A key not yet bound to a nonce strategy. Wiped on drop (best effort).
pub struct UnboundKey {
    algorithm: &'static Algorithm,
    inner: Inner,
    usage: Usage,
}

impl UnboundKey {
    /// A key for `algorithm`.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `key_bytes` is not `algorithm.key_len()` bytes.
    pub fn new(algorithm: &'static Algorithm, key_bytes: &[u8]) -> Result<Self, Unspecified> {
        scrubbed::<{ stack::KEY }, _>(|| {
            if key_bytes.len() != algorithm.key_len {
                return Err(Unspecified);
            }
            let inner =
                Inner::new(algorithm.id, key_bytes, algorithm.tag_len).ok_or(Unspecified)?;
            Ok(Self {
                algorithm,
                inner,
                usage: Usage::new(),
            })
        })
    }

    /// The algorithm of this key.
    #[must_use]
    pub const fn algorithm(&self) -> &'static Algorithm {
        self.algorithm
    }

    /// Whether the nonce, associated data and `input_len` bytes of plaintext
    /// suit the algorithm.
    fn check(&self, nonce: &[u8], aad: &[u8], input_len: usize) -> Result<(), Unspecified> {
        let a = &self.algorithm;
        let len = |x: usize| u64::try_from(x).map_err(|_| Unspecified);
        if a.nonce_lens.contains(&nonce.len())
            && len(aad.len())? <= a.max_aad_len
            && len(input_len)? <= a.id.max_input_len(nonce.len())
        {
            Ok(())
        } else {
            Err(Unspecified)
        }
    }

    pub(crate) fn seal(
        &self,
        nonce: &[u8],
        aad: &[u8],
        in_out: &mut [u8],
    ) -> Result<Tag, Unspecified> {
        self.seal_split(nonce, aad, in_out, &mut [])
    }

    /// Seals `in_out || extra` as one message, each part in place.
    fn seal_split(
        &self,
        nonce: &[u8],
        aad: &[u8],
        in_out: &mut [u8],
        extra: &mut [u8],
    ) -> Result<Tag, Unspecified> {
        self.algorithm.id.scrubbed(|| {
            let total = in_out.len().checked_add(extra.len()).ok_or(Unspecified)?;
            self.check(nonce, aad, total)?;
            if !(extra.is_empty() || self.algorithm.id.splits())
                || !self.usage.seal(&self.algorithm.limits, aad.len(), total)
            {
                return Err(Unspecified);
            }
            let full = self
                .inner
                .seal(nonce, aad, in_out, extra)
                .ok_or(Unspecified)?;
            let tag = full.get(..self.algorithm.tag_len).ok_or(Unspecified)?;
            Tag::try_from(tag)
        })
    }

    /// Seals `in_out || extra_in` as one message: `in_out` in place, and
    /// `extra_in`'s ciphertext and then the tag into `extra_out_and_tag`.
    /// A length mismatch leaves `extra_out_and_tag` untouched; a failed seal
    /// zeroes it.
    pub(crate) fn seal_scatter(
        &self,
        nonce: &[u8],
        aad: &[u8],
        in_out: &mut [u8],
        extra_in: &[u8],
        extra_out_and_tag: &mut [u8],
    ) -> Result<(), Unspecified> {
        let expected = extra_in
            .len()
            .checked_add(self.algorithm.tag_len)
            .ok_or(Unspecified)?;
        if extra_out_and_tag.len() != expected {
            return Err(Unspecified);
        }
        let (extra_out, tag_out) = extra_out_and_tag.split_at_mut(extra_in.len());
        copy(extra_out, extra_in);
        match self.seal_split(nonce, aad, in_out, extra_out) {
            Ok(tag) => {
                copy(tag_out, tag.as_ref());
                Ok(())
            }
            Err(err) => {
                extra_out_and_tag.fill(0);
                Err(err)
            }
        }
    }

    /// Whether scatter buffers fit: `out` as long as `input`, and
    /// `extra_out_and_tag` as long as `extra_in` and the tag.
    fn scatter_fits(&self, input: usize, out: usize, extra_in: usize, extra_out: usize) -> bool {
        input == out && extra_in.checked_add(self.algorithm.tag_len) == Some(extra_out)
    }

    /// [`Self::seal_scatter`] from `in_plaintext` into `out_ciphertext`. A
    /// length mismatch leaves both outputs untouched; a failed seal zeroes
    /// them.
    pub(crate) fn seal_out_of_place_scatter(
        &self,
        nonce: &[u8],
        aad: &[u8],
        in_plaintext: &[u8],
        out_ciphertext: &mut [u8],
        extra_in: &[u8],
        extra_out_and_tag: &mut [u8],
    ) -> Result<(), Unspecified> {
        if !self.scatter_fits(
            in_plaintext.len(),
            out_ciphertext.len(),
            extra_in.len(),
            extra_out_and_tag.len(),
        ) {
            return Err(Unspecified);
        }
        copy(out_ciphertext, in_plaintext);
        self.seal_scatter(nonce, aad, out_ciphertext, extra_in, extra_out_and_tag)
            .inspect_err(|_| out_ciphertext.fill(0))
    }

    /// Decrypts `in_out` in place if `tag` is valid; zeroes it if not.
    fn open(
        &self,
        nonce: &[u8],
        aad: &[u8],
        in_out: &mut [u8],
        tag: &Tag,
    ) -> Result<(), Unspecified> {
        if self.open_choice(nonce, aad, in_out, tag).declassify() {
            // The verdict is public now; the counters never see it secret.
            self.usage
                .opened(&self.algorithm.limits, aad.len(), in_out.len());
            Ok(())
        } else {
            Err(Unspecified)
        }
    }

    /// The open, with the verdict still secret; `in_out` is already zeroed
    /// if authentication failed, and untouched if refused before it. Its
    /// cost stays charged as a failure's until [`limits::Usage::opened`]
    /// gives it back.
    pub(crate) fn open_choice(
        &self,
        nonce: &[u8],
        aad: &[u8],
        in_out: &mut [u8],
        tag: &Tag,
    ) -> Choice {
        self.algorithm.id.scrubbed(|| {
            let tag = tag.as_ref();
            let limits = &self.algorithm.limits;
            if self.check(nonce, aad, in_out.len()).is_err()
                || tag.len() != self.algorithm.tag_len
                || !self.usage.reserve_open(limits, aad.len(), in_out.len())
            {
                return Choice::from_bit(0);
            }
            self.inner.open(nonce, aad, in_out, tag)
        })
    }

    fn seal_append<InOut>(
        &self,
        nonce: &[u8],
        aad: &[u8],
        in_out: &mut InOut,
    ) -> Result<(), Unspecified>
    where
        InOut: AsMut<[u8]> + for<'in_out> Extend<&'in_out u8>,
    {
        let tag = self.seal(nonce, aad, in_out.as_mut())?;
        in_out.extend(tag.as_ref());
        Ok(())
    }

    fn open_in_place<'in_out>(
        &self,
        nonce: &[u8],
        aad: &[u8],
        in_out: &'in_out mut [u8],
    ) -> Result<&'in_out mut [u8], Unspecified> {
        self.open_within(nonce, aad, in_out, 0..)
    }

    fn open_within<'in_out>(
        &self,
        nonce: &[u8],
        aad: &[u8],
        in_out: &'in_out mut [u8],
        ciphertext_and_tag: RangeFrom<usize>,
    ) -> Result<&'in_out mut [u8], Unspecified> {
        let tag_start = in_out
            .len()
            .checked_sub(self.algorithm.tag_len)
            .ok_or(Unspecified)?;
        let (rest, tag) = in_out.split_at_mut_checked(tag_start).ok_or(Unspecified)?;
        let tag = Tag::try_from(&*tag)?;
        self.open_separate_within(nonce, aad, &tag, rest, ciphertext_and_tag)
    }

    /// Authenticates and decrypts `in_out[ciphertext]`, writing the
    /// plaintext to the start of `in_out`.
    fn open_separate_within<'in_out>(
        &self,
        nonce: &[u8],
        aad: &[u8],
        tag: &Tag,
        in_out: &'in_out mut [u8],
        ciphertext: RangeFrom<usize>,
    ) -> Result<&'in_out mut [u8], Unspecified> {
        let start = ciphertext.start;
        let len = in_out.len().checked_sub(start).ok_or(Unspecified)?;
        // Refused before anything moves, however long `in_out` is.
        self.check(nonce, aad, len)?;
        in_out.copy_within(start.., 0);
        let plaintext = in_out.get_mut(..len).ok_or(Unspecified)?;
        self.open(nonce, aad, plaintext, tag)?;
        Ok(plaintext)
    }
}

/// Derives a key for the algorithm with HKDF, as in `ring`.
impl hkdf::KeyType for &'static Algorithm {
    fn len(&self) -> usize {
        self.key_len
    }
}

impl From<hkdf::Okm<'_, &'static Algorithm>> for UnboundKey {
    fn from(okm: hkdf::Okm<'_, &'static Algorithm>) -> Self {
        scrubbed::<{ stack::KEY }, _>(|| {
            let algorithm = *okm.len();
            let mut bytes = [0; MAX_KEY_LEN];
            let key = bytes.get_mut(..algorithm.key_len).unwrap_or_default();
            okm.fill_exact(key);
            let inner = Inner::new(algorithm.id, key, algorithm.tag_len).unwrap_or(Inner::Unusable);
            bytes.zeroize();
            Self {
                algorithm,
                inner,
                usage: Usage::new(),
            }
        })
    }
}

impl fmt::Debug for UnboundKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnboundKey")
            .field("algorithm", self.algorithm)
            .finish_non_exhaustive()
    }
}

/// A key with the nonce supplied per call. Prefer [`SealingKey`] and
/// [`OpeningKey`], which take nonces from a [`NonceSequence`].
pub struct LessSafeKey {
    key: UnboundKey,
}

impl LessSafeKey {
    /// Wraps `key`.
    #[must_use]
    pub const fn new(key: UnboundKey) -> Self {
        Self { key }
    }

    /// The algorithm of this key.
    #[must_use]
    pub const fn algorithm(&self) -> &'static Algorithm {
        self.key.algorithm
    }

    /// Encrypts `in_out` in place and appends the tag.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `in_out` is longer than the algorithm allows.
    pub fn seal_in_place_append_tag<A, InOut>(
        &self,
        nonce: Nonce,
        aad: Aad<A>,
        in_out: &mut InOut,
    ) -> Result<(), Unspecified>
    where
        A: AsRef<[u8]>,
        InOut: AsMut<[u8]> + for<'in_out> Extend<&'in_out u8>,
    {
        self.key.seal_append(
            nonce.into_inner().as_ref(),
            aad.into_inner().as_ref(),
            in_out,
        )
    }

    /// Renamed to [`Self::seal_in_place_append_tag`].
    ///
    /// # Errors
    ///
    /// As [`Self::seal_in_place_append_tag`].
    #[deprecated(since = "0.1.0", note = "renamed to `seal_in_place_append_tag`")]
    pub fn seal_in_place<A, InOut>(
        &self,
        nonce: Nonce,
        aad: Aad<A>,
        in_out: &mut InOut,
    ) -> Result<(), Unspecified>
    where
        A: AsRef<[u8]>,
        InOut: AsMut<[u8]> + for<'in_out> Extend<&'in_out u8>,
    {
        self.seal_in_place_append_tag(nonce, aad, in_out)
    }

    /// Encrypts `in_out` in place and returns the tag.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `in_out` is longer than the algorithm allows.
    pub fn seal_in_place_separate_tag<A: AsRef<[u8]>>(
        &self,
        nonce: Nonce,
        aad: Aad<A>,
        in_out: &mut [u8],
    ) -> Result<Tag, Unspecified> {
        self.key.seal(
            nonce.into_inner().as_ref(),
            aad.into_inner().as_ref(),
            in_out,
        )
    }

    /// Authenticates and decrypts `in_out` (ciphertext then tag) in place,
    /// returning the plaintext.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if authentication fails; `in_out` but the tag is
    /// then zeroed.
    pub fn open_in_place<'in_out, A: AsRef<[u8]>>(
        &self,
        nonce: Nonce,
        aad: Aad<A>,
        in_out: &'in_out mut [u8],
    ) -> Result<&'in_out mut [u8], Unspecified> {
        self.key.open_in_place(
            nonce.into_inner().as_ref(),
            aad.into_inner().as_ref(),
            in_out,
        )
    }

    /// As [`Self::open_within`], with the tag passed separately:
    /// authenticates and decrypts `in_out[ciphertext]`, writing the
    /// plaintext to the start of `in_out`. Same signature as `ring`.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the range is out of bounds or authentication
    /// fails, which zeroes the plaintext area.
    pub fn open_in_place_separate_tag<'in_out, A: AsRef<[u8]>>(
        &self,
        nonce: Nonce,
        aad: Aad<A>,
        tag: Tag,
        in_out: &'in_out mut [u8],
        ciphertext: RangeFrom<usize>,
    ) -> Result<&'in_out mut [u8], Unspecified> {
        self.key.open_separate_within(
            nonce.into_inner().as_ref(),
            aad.into_inner().as_ref(),
            &tag,
            in_out,
            ciphertext,
        )
    }

    /// Authenticates and decrypts `in_out[ciphertext_and_tag]`, writing the
    /// plaintext to the start of `in_out`.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the range is too short or authentication fails,
    /// which zeroes the plaintext area.
    pub fn open_within<'in_out, A: AsRef<[u8]>>(
        &self,
        nonce: Nonce,
        aad: Aad<A>,
        in_out: &'in_out mut [u8],
        ciphertext_and_tag: RangeFrom<usize>,
    ) -> Result<&'in_out mut [u8], Unspecified> {
        self.key.open_within(
            nonce.into_inner().as_ref(),
            aad.into_inner().as_ref(),
            in_out,
            ciphertext_and_tag,
        )
    }

    /// Authenticates and decrypts `in_ciphertext` into `out_plaintext`, of
    /// the same length, with the tag passed separately. As in `aws-lc-rs`.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the lengths differ or authentication fails,
    /// which zeroes `out_plaintext`.
    pub fn open_separate_gather<A: AsRef<[u8]>>(
        &self,
        nonce: Nonce,
        aad: Aad<A>,
        in_ciphertext: &[u8],
        in_tag: &[u8],
        out_plaintext: &mut [u8],
    ) -> Result<(), Unspecified> {
        if in_ciphertext.len() != out_plaintext.len() {
            return Err(Unspecified);
        }
        let tag = Tag::try_from(in_tag)?;
        let aad = aad.into_inner();
        let nonce = nonce.into_inner();
        self.key
            .check(nonce.as_ref(), aad.as_ref(), in_ciphertext.len())?;
        copy(out_plaintext, in_ciphertext);
        self.key
            .open(nonce.as_ref(), aad.as_ref(), out_plaintext, &tag)
    }

    /// Seals `in_out || extra_in` as one message, as in `aws-lc-rs`: `in_out`
    /// in place, and `extra_in`'s ciphertext and then the tag into
    /// `extra_out_and_tag`. `extra_in` is extra plaintext such as TLS 1.3's
    /// inner content type; it must be empty except for GCM, XAES-256-GCM,
    /// (X)ChaCha20-Poly1305 and (X)Salsa20-Poly1305, as in `aws-lc-rs` for
    /// GCM-SIV.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `extra_out_and_tag` is not `extra_in.len()` plus
    /// the tag's length, which leaves it untouched; or if `extra_in` is not
    /// empty for another algorithm, or as
    /// [`Self::seal_in_place_separate_tag`], which zeroes it.
    pub fn seal_in_place_scatter<A: AsRef<[u8]>>(
        &self,
        nonce: Nonce,
        aad: Aad<A>,
        in_out: &mut [u8],
        extra_in: &[u8],
        extra_out_and_tag: &mut [u8],
    ) -> Result<(), Unspecified> {
        self.key.seal_scatter(
            nonce.into_inner().as_ref(),
            aad.into_inner().as_ref(),
            in_out,
            extra_in,
            extra_out_and_tag,
        )
    }

    /// As [`Self::seal_in_place_scatter`], encrypting `in_plaintext` into
    /// `out_ciphertext`, of the same length.
    ///
    /// # Errors
    ///
    /// As [`Self::seal_in_place_scatter`], or if the lengths differ; a
    /// length mismatch leaves both outputs untouched, and a failed seal
    /// leaves `out_ciphertext` zeroed.
    pub fn seal_out_of_place_scatter<A: AsRef<[u8]>>(
        &self,
        nonce: Nonce,
        aad: Aad<A>,
        in_plaintext: &[u8],
        out_ciphertext: &mut [u8],
        extra_in: &[u8],
        extra_out_and_tag: &mut [u8],
    ) -> Result<(), Unspecified> {
        self.key.seal_out_of_place_scatter(
            nonce.into_inner().as_ref(),
            aad.into_inner().as_ref(),
            in_plaintext,
            out_ciphertext,
            extra_in,
            extra_out_and_tag,
        )
    }
}

impl fmt::Debug for LessSafeKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LessSafeKey")
            .field("algorithm", self.key.algorithm)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
