//! Unauthenticated block cipher modes. The API follows `aws-lc-rs::cipher`.
//!
//! AES-128/192/256 in CTR, CFB128, CFB8, CFB1, OFB, CBC and ECB (SP
//! 800-38A), CBC and ECB with PKCS#7 padding, and XTS-AES-128/256 (IEEE 1619,
//! SP 800-38E). [`SM4`] (GB/T 32907-2016), [`ARIA_128`] and its larger keys
//! (RFC 5794), [`SEED`] (RFC 4269), [`KUZNYECHIK`] (GOST R 34.12-2015, RFC
//! 7801), and Camellia (RFC 3713) and
//! Twofish for legacy protocols only (see the warnings on [`CAMELLIA_128`]
//! and [`TWOFISH_256`]), run in the same modes. XTS takes AES, and
//! [`SM4_XTS`], [`CAMELLIA_128_XTS`], [`CAMELLIA_256_XTS`],
//! [`TWOFISH_128_XTS`] and [`TWOFISH_256_XTS`] as disk encryption uses them.
//!
//! [`MAGMA`], GOST R 34.12-2015's 64-bit block cipher (RFC 8891), takes CFB64
//! where the others take CFB128, 8-byte IVs ([`EncryptionContext::Iv64`]) and
//! 8-byte PKCS#7 blocks, and no XTS or streaming.
//!
//! The other 64-bit block ciphers, DES and Triple DES
//! ([`DES_EDE3_FOR_LEGACY_USE_ONLY`] and the rest),
//! [`CAST5_128_FOR_LEGACY_USE_ONLY`], [`IDEA_128_FOR_LEGACY_USE_ONLY`] and
//! [`BLOWFISH_128_FOR_LEGACY_USE_ONLY`], are for reading and writing legacy
//! data only, in the same modes as Magma. Their small blocks wear out quickly (Sweet32), hence the
//! suffix on all of them: see [`CAST5_128_FOR_LEGACY_USE_ONLY`].
//!
//! CFB8 and CFB1 run the cipher once per byte and once per bit: they exist
//! for interoperability, and are 16 and 128 times slower than CFB128.
//!
//! None of these modes detect tampering; prefer [`crate::aead`]. ECB leaks
//! which plaintext blocks are equal. A CBC-PKCS#7 decryption error must not
//! be observable to an attacker (a padding oracle): authenticate first.
//!
//! # Example
//!
//! ```
//! use glomar::cipher::{self, DecryptingKey, EncryptingKey, UnboundCipherKey};
//!
//! let key = EncryptingKey::ctr(UnboundCipherKey::new(&cipher::AES_128, &[0x42; 16])?)?;
//! let mut data = b"hello, world".to_vec();
//! let context = key.encrypt(&mut data)?; // a random IV
//!
//! let key = DecryptingKey::ctr(UnboundCipherKey::new(&cipher::AES_128, &[0x42; 16])?)?;
//! assert_eq!(key.decrypt(&mut data, context)?, b"hello, world");
//! # Ok::<(), glomar::error::Unspecified>(())
//! ```

use crate::aes::Aes;
use crate::aria::Aria;
use crate::block::{BLOCK_LEN, BlockCipher, BlockCipher64, Direction};
use crate::blowfish::Blowfish;
use crate::camellia::Camellia;
use crate::cast5::Cast5;
use crate::des::{Des, TripleDes};
use crate::error::Unspecified;
use crate::gost::{Kuznyechik, Magma};
use crate::hkdf;
use crate::idea::Idea;
use crate::iv::{FixedLength, IV_LEN_64_BIT, IV_LEN_128_BIT};
use crate::modes::sp800_38a::{self as modes, Blocks};
use crate::modes::{pkcs7, xts};
use crate::platform::array::copy;
use crate::platform::stack::{self, scrubbed};
use crate::platform::zeroize::Zeroize;
use crate::seed::Seed;
use crate::sm4::Sm4;
use crate::twofish::Twofish;
use core::fmt;

mod streaming;

pub use streaming::{BufferUpdate, StreamingDecryptingKey, StreamingEncryptingKey};

/// AES-128 key length in bytes.
pub const AES_128_KEY_LEN: usize = 16;
/// AES-192 key length in bytes.
pub const AES_192_KEY_LEN: usize = 24;
/// AES-256 key length in bytes.
pub const AES_256_KEY_LEN: usize = 32;
/// CBC IV length in bytes.
pub const AES_CBC_IV_LEN: usize = 16;
/// CTR IV (initial counter block) length in bytes.
pub const AES_CTR_IV_LEN: usize = 16;
/// CFB IV length in bytes.
pub const AES_CFB_IV_LEN: usize = 16;
/// OFB IV length in bytes.
pub const AES_OFB_IV_LEN: usize = 16;
/// XTS tweak length in bytes.
pub const AES_XTS_TWEAK_LEN: usize = 16;
/// Single DES key length in bytes.
pub const DES_KEY_LEN: usize = 8;
/// 2TDEA (`DES-EDE`) key length in bytes.
pub const DES_EDE_KEY_LEN: usize = 16;
/// 3TDEA (`DES-EDE3`) key length in bytes.
pub const DES_EDE3_KEY_LEN: usize = 24;
/// DES and Triple DES CBC IV length in bytes.
pub const DES_CBC_IV_LEN: usize = 8;

/// A block cipher mode.
#[non_exhaustive]
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum OperatingMode {
    /// Cipher block chaining.
    CBC,
    /// Counter mode, with the whole IV block as a 128-bit big-endian counter.
    CTR,
    /// Cipher feedback with 128-bit segments.
    CFB128,
    /// Cipher feedback with 64-bit segments, the 64-bit ciphers' full
    /// block (OpenPGP's CFB). Not in `aws-lc-rs`.
    CFB64,
    /// Cipher feedback with 8-bit segments.
    CFB8,
    /// Cipher feedback with 1-bit segments.
    CFB1,
    /// Output feedback.
    OFB,
    /// Electronic codebook.
    ECB,
    /// XEX tweaked codebook with ciphertext stealing.
    XTS,
}

macro_rules! cipher_context {
    ($(#[$doc:meta])* $name:ident, $other:ident) => {
        $(#[$doc])*
        #[non_exhaustive]
        pub enum $name {
            /// A 128-bit IV, or the XTS tweak.
            Iv128(FixedLength<IV_LEN_128_BIT>),
            /// A 64-bit IV, for the 64-bit block ciphers. Not in `aws-lc-rs`.
            Iv64(FixedLength<IV_LEN_64_BIT>),
            /// No context (ECB).
            None,
        }

        impl<'a> TryFrom<&'a $name> for &'a [u8] {
            type Error = Unspecified;

            fn try_from(value: &'a $name) -> Result<Self, Unspecified> {
                match value {
                    $name::Iv128(iv) => Ok(iv.as_ref()),
                    $name::Iv64(iv) => Ok(iv.as_ref()),
                    $name::None => Err(Unspecified),
                }
            }
        }

        impl From<$other> for $name {
            fn from(value: $other) -> Self {
                match value {
                    $other::Iv128(iv) => Self::Iv128(iv),
                    $other::Iv64(iv) => Self::Iv64(iv),
                    $other::None => Self::None,
                }
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self {
                    Self::Iv128(_) => f.write_str("Iv128"),
                    Self::Iv64(_) => f.write_str("Iv64"),
                    Self::None => f.write_str("None"),
                }
            }
        }
    };
}

cipher_context!(
    /// The IV or tweak to encrypt with.
    EncryptionContext,
    DecryptionContext
);
cipher_context!(
    /// The IV or tweak to decrypt with, as returned by encryption.
    DecryptionContext,
    EncryptionContext
);

/// A cipher algorithm identifier.
#[non_exhaustive]
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum AlgorithmId {
    /// AES-128.
    Aes128,
    /// AES-192.
    Aes192,
    /// AES-256.
    Aes256,
    /// XTS-AES-128: two AES-128 keys.
    Aes128Xts,
    /// XTS-AES-256: two AES-256 keys.
    Aes256Xts,
    /// Camellia-128.
    Camellia128,
    /// Camellia-192.
    Camellia192,
    /// Camellia-256.
    Camellia256,
    /// Twofish with a 128-bit key.
    Twofish128,
    /// Twofish with a 192-bit key.
    Twofish192,
    /// Twofish with a 256-bit key.
    Twofish256,
    /// SM4. Not in `aws-lc-rs`.
    Sm4,
    /// XTS-SM4: two SM4 keys. Not in `aws-lc-rs`.
    Sm4Xts,
    /// XTS with two Camellia-128 keys. Not in `aws-lc-rs`.
    Camellia128Xts,
    /// XTS with two Camellia-256 keys. Not in `aws-lc-rs`.
    Camellia256Xts,
    /// XTS with two 128-bit Twofish keys. Not in `aws-lc-rs`.
    Twofish128Xts,
    /// XTS with two 256-bit Twofish keys. Not in `aws-lc-rs`.
    Twofish256Xts,
    /// ARIA-128. Not in `aws-lc-rs`.
    Aria128,
    /// ARIA-192. Not in `aws-lc-rs`.
    Aria192,
    /// ARIA-256. Not in `aws-lc-rs`.
    Aria256,
    /// SEED. Not in `aws-lc-rs`.
    Seed,
    /// Kuznyechik. Not in `aws-lc-rs`.
    Kuznyechik,
    /// Magma. Not in `aws-lc-rs`.
    Magma,
    /// Single DES.
    DesForLegacyUseOnly,
    /// Triple DES with two keys (2TDEA, `DES-EDE`).
    DesEdeForLegacyUseOnly,
    /// Triple DES with three keys (3TDEA, `DES-EDE3`).
    DesEde3ForLegacyUseOnly,
    /// CAST5 with a 128-bit key. Not in `aws-lc-rs`.
    Cast5,
    /// IDEA. Not in `aws-lc-rs`.
    Idea,
    /// Blowfish with a 128-bit key. Not in `aws-lc-rs`.
    Blowfish128,
    /// Blowfish with a 256-bit key. Not in `aws-lc-rs`.
    Blowfish256,
}

/// A cipher algorithm.
#[derive(Debug, PartialEq, Eq)]
pub struct Algorithm {
    id: AlgorithmId,
    key_len: usize,
    block_len: usize,
}

impl Algorithm {
    /// The algorithm identifier.
    #[must_use]
    pub const fn id(&self) -> &AlgorithmId {
        &self.id
    }

    /// The key length in bytes.
    #[must_use]
    pub const fn key_len(&self) -> usize {
        self.key_len
    }

    /// The block length in bytes: 16, or 8 for the 64-bit ciphers.
    #[must_use]
    pub const fn block_len(&self) -> usize {
        self.block_len
    }
}

/// SM4 (GB/T 32907-2016, ISO/IEC 18033-3:2010/Amd 1:2021), China's national
/// block cipher, as in GM/T 0002-2012 and RFC 8998's TLS 1.3 suites. A
/// 16-byte key. Not in `ring` or `aws-lc-rs`.
pub const SM4: Algorithm = Algorithm {
    id: AlgorithmId::Sm4,
    key_len: 16,
    block_len: BLOCK_LEN,
};

/// XTS-SM4: a 32-byte key, `Key1 || Key2`, whose halves must differ. Not
/// in `ring` or `aws-lc-rs`.
///
/// XTS as IEEE 1619 defines it, as in Linux and Intel IPP; not GB/T
/// 17964-2021's variant (OpenSSL's `xts_standard = GB`), which doubles the
/// tweak bit-reflected.
pub const SM4_XTS: Algorithm = Algorithm {
    id: AlgorithmId::Sm4Xts,
    key_len: 32,
    block_len: BLOCK_LEN,
};

/// ARIA-128 (RFC 5794, KS X 1213-1), Korea's national block cipher, as in
/// TLS 1.2's ARIA suites (RFC 6209). Not in `ring` or `aws-lc-rs`.
pub const ARIA_128: Algorithm = Algorithm {
    id: AlgorithmId::Aria128,
    key_len: 16,
    block_len: BLOCK_LEN,
};

/// ARIA-192 (RFC 5794). Not in `ring` or `aws-lc-rs`.
pub const ARIA_192: Algorithm = Algorithm {
    id: AlgorithmId::Aria192,
    key_len: 24,
    block_len: BLOCK_LEN,
};

/// ARIA-256 (RFC 5794). Not in `ring` or `aws-lc-rs`.
pub const ARIA_256: Algorithm = Algorithm {
    id: AlgorithmId::Aria256,
    key_len: 32,
    block_len: BLOCK_LEN,
};

/// SEED (RFC 4269, ISO/IEC 18033-3), Korea's 1998 block cipher, as in TLS's
/// `SEED_CBC_SHA` suites (RFC 4162) and S/MIME (RFC 4010). A 16-byte key.
/// Not in `ring` or `aws-lc-rs`.
pub const SEED: Algorithm = Algorithm {
    id: AlgorithmId::Seed,
    key_len: 16,
    block_len: BLOCK_LEN,
};

/// Kuznyechik (GOST R 34.12-2015, ISO/IEC 18033-3:2010/Amd 1, RFC 7801),
/// Russia's 128-bit block cipher. A 32-byte key. Not in `ring` or
/// `aws-lc-rs`.
///
/// The modes are GOST R 34.13-2015's as well, with these IVs: for CTR, an
/// 8-byte IV followed by 8 zero bytes; for CBC, CFB and OFB, one block
/// (the standard also allows longer registers, which are not offered).
pub const KUZNYECHIK: Algorithm = Algorithm {
    id: AlgorithmId::Kuznyechik,
    key_len: 32,
    block_len: BLOCK_LEN,
};

/// Magma (GOST R 34.12-2015, RFC 8891), Russia's 64-bit block cipher: GOST
/// 28147-89 with its S-boxes fixed (`id-tc26-gost-28147-param-Z`) and
/// big-endian blocks. A 32-byte key. Not in `ring` or `aws-lc-rs`.
///
/// For GOST R 34.13-2015's CTR, the IV is 4 bytes followed by 4 zero bytes.
///
/// # Security
///
/// Its 64-bit block leaks plaintext after about `2^32` blocks (32 GiB) under
/// one key (Sweet32): re-key far sooner, or prefer [`KUZNYECHIK`].
pub const MAGMA: Algorithm = Algorithm {
    id: AlgorithmId::Magma,
    key_len: 32,
    block_len: 8,
};

/// The warning shared by the legacy ciphers' docs.
macro_rules! legacy_cipher {
    ($(#[$doc:meta])* $name:ident, $id:ident, $len:expr) => {
        $(#[$doc])*
        ///
        /// # Security
        ///
        /// **Legacy.** Not broken, but for reading and writing what older
        /// protocols (OpenPGP, TLS 1.2 suites) require only. It has had far
        /// less analysis than AES and no hardware support, so glomar computes
        /// its S-boxes in constant time rather than looking them up, several
        /// times slower than AES. Prefer [`AES_256`], and prefer
        /// [`crate::aead`] to any unauthenticated mode. Not in `ring` or
        /// `aws-lc-rs`.
        pub const $name: Algorithm = Algorithm {
            id: AlgorithmId::$id,
            key_len: $len,
            block_len: BLOCK_LEN,
        };
    };
}

/// The warning shared by the 64-bit block ciphers' docs.
macro_rules! legacy_cipher64 {
    ($(#[$doc:meta])* $name:ident, $id:ident, $len:expr) => {
        $(#[$doc])*
        ///
        /// # Security
        ///
        /// **Legacy**, for reading and writing what older protocols
        /// (OpenPGP, SSH, TLS 1.2, PKCS#12) require only. Its 64-bit block
        /// leaks plaintext after about `2^32` blocks (32 GiB) under one key
        /// (Sweet32): re-key far sooner. glomar computes its S-boxes in
        /// constant time rather than looking them up, so it is slow. Prefer
        /// [`AES_256`], and prefer [`crate::aead`] to any unauthenticated
        /// mode.
        pub const $name: Algorithm = Algorithm {
            id: AlgorithmId::$id,
            key_len: $len,
            block_len: 8,
        };
    };
}

legacy_cipher!(
    /// Camellia-128 (RFC 3713).
    CAMELLIA_128,
    Camellia128,
    16
);
legacy_cipher!(
    /// Camellia-192 (RFC 3713).
    CAMELLIA_192,
    Camellia192,
    24
);
legacy_cipher!(
    /// Camellia-256 (RFC 3713).
    CAMELLIA_256,
    Camellia256,
    32
);
legacy_cipher!(
    /// Twofish with a 128-bit key (Schneier et al., 1998).
    TWOFISH_128,
    Twofish128,
    16
);
legacy_cipher!(
    /// Twofish with a 192-bit key.
    TWOFISH_192,
    Twofish192,
    24
);
legacy_cipher!(
    /// Twofish with a 256-bit key, OpenPGP's (RFC 9580 §9.3).
    TWOFISH_256,
    Twofish256,
    32
);

/// The warning shared by the legacy ciphers' XTS docs.
macro_rules! legacy_xts {
    ($(#[$doc:meta])* $name:ident, $id:ident, $len:expr, $cipher:ident) => {
        $(#[$doc])*
        ///
        /// IEEE 1619's construction, as Linux `dm-crypt` and, with 256-bit
        /// keys, `VeraCrypt` use it; no standard names it. A key of two
        /// halves, `Key1 || Key2`, which must differ.
        ///
        /// # Security
        ///
        #[doc = concat!("**Legacy**: see [`", stringify!($cipher), "`]. Not in `ring` or `aws-lc-rs`.")]
        pub const $name: Algorithm = Algorithm {
            id: AlgorithmId::$id,
            key_len: $len,
            block_len: BLOCK_LEN,
        };
    };
}

legacy_xts!(
    /// XTS with Camellia-128.
    CAMELLIA_128_XTS,
    Camellia128Xts,
    32,
    CAMELLIA_128
);
legacy_xts!(
    /// XTS with Camellia-256.
    CAMELLIA_256_XTS,
    Camellia256Xts,
    64,
    CAMELLIA_256
);
legacy_xts!(
    /// XTS with Twofish with 128-bit keys.
    TWOFISH_128_XTS,
    Twofish128Xts,
    32,
    TWOFISH_128
);
legacy_xts!(
    /// XTS with Twofish with 256-bit keys.
    TWOFISH_256_XTS,
    Twofish256Xts,
    64,
    TWOFISH_256
);

legacy_cipher64!(
    /// Single DES (FIPS 46-3, withdrawn in 2005).
    ///
    /// An 8-byte key, parity bits ignored; the 4 weak and 12 semi-weak keys
    /// (SP 800-67 Rev. 2 §3.3.2) are refused. **Broken**: its 56-bit key
    /// fell to exhaustive search in 1998. For decrypting old data only.
    DES_FOR_LEGACY_USE_ONLY,
    DesForLegacyUseOnly,
    DES_KEY_LEN
);
legacy_cipher64!(
    /// Two-key Triple DES, 2TDEA or `DES-EDE` (SP 800-67 Rev. 2), which SP
    /// 800-131A Rev. 2 disallows for encryption since 2016.
    ///
    /// A 16-byte key `K1 || K2`, run as `K1 || K2 || K1`, parity bits
    /// ignored. A weak or semi-weak `Ki`, or `K1 = K2` (single DES), is
    /// refused.
    DES_EDE_FOR_LEGACY_USE_ONLY,
    DesEdeForLegacyUseOnly,
    DES_EDE_KEY_LEN
);
legacy_cipher64!(
    /// Three-key Triple DES, 3TDEA or `DES-EDE3` (SP 800-67 Rev. 2,
    /// withdrawn in 2024).
    ///
    /// A 24-byte key `K1 || K2 || K3`, parity bits ignored. A weak or
    /// semi-weak `Ki`, or two equal ones, which leave single DES or 2TDEA,
    /// are refused: 2TDEA is [`DES_EDE_FOR_LEGACY_USE_ONLY`].
    DES_EDE3_FOR_LEGACY_USE_ONLY,
    DesEde3ForLegacyUseOnly,
    DES_EDE3_KEY_LEN
);
legacy_cipher64!(
    /// CAST5 (RFC 2144) with a 128-bit key, as in OpenPGP and SSH. Not in
    /// `ring` or `aws-lc-rs`.
    CAST5_128_FOR_LEGACY_USE_ONLY,
    Cast5,
    16
);
legacy_cipher64!(
    /// IDEA (ISO/IEC 18033-3), as in OpenPGP. Not in `ring` or `aws-lc-rs`.
    IDEA_128_FOR_LEGACY_USE_ONLY,
    Idea,
    16
);
legacy_cipher64!(
    /// Blowfish with a 128-bit key, as in OpenPGP and SSH. Not in `ring` or
    /// `aws-lc-rs`.
    BLOWFISH_128_FOR_LEGACY_USE_ONLY,
    Blowfish128,
    16
);
legacy_cipher64!(
    /// Blowfish with a 256-bit key, as SSH's `blowfish-ctr` (RFC 4344
    /// §4) takes it. Not in `ring` or `aws-lc-rs`.
    BLOWFISH_256_FOR_LEGACY_USE_ONLY,
    Blowfish256,
    32
);

/// AES-128.
pub const AES_128: Algorithm = Algorithm {
    id: AlgorithmId::Aes128,
    key_len: AES_128_KEY_LEN,
    block_len: BLOCK_LEN,
};

/// AES-192.
pub const AES_192: Algorithm = Algorithm {
    id: AlgorithmId::Aes192,
    key_len: AES_192_KEY_LEN,
    block_len: BLOCK_LEN,
};

/// AES-256.
pub const AES_256: Algorithm = Algorithm {
    id: AlgorithmId::Aes256,
    key_len: AES_256_KEY_LEN,
    block_len: BLOCK_LEN,
};

/// XTS-AES-128 (IEEE 1619): a 32-byte key, `Key1 || Key2`, whose halves
/// must differ (SP 800-38E, FIPS 140-3 IG C.I).
pub const AES_128_XTS: Algorithm = Algorithm {
    id: AlgorithmId::Aes128Xts,
    key_len: 32,
    block_len: BLOCK_LEN,
};

/// XTS-AES-256 (IEEE 1619): a 64-byte key, `Key1 || Key2`, whose halves
/// must differ.
pub const AES_256_XTS: Algorithm = Algorithm {
    id: AlgorithmId::Aes256Xts,
    key_len: 64,
    block_len: BLOCK_LEN,
};

#[allow(
    clippy::large_enum_variant,
    reason = "no_std without alloc: XTS needs two expanded keys inline"
)]
enum Key {
    Aes(Aes),
    Camellia(Camellia),
    Twofish(Twofish),
    Sm4(Sm4),
    Aria(Aria),
    Seed(Seed),
    Kuznyechik(Kuznyechik),
    Magma(Magma),
    Des(Des),
    TripleDes(TripleDes),
    Cast5(Cast5),
    Idea(Idea),
    Blowfish(Blowfish),
    Xts(Xts),
    /// Binds to no mode. Only for the infallible HKDF conversion, which
    /// builds it from an XTS key with equal halves.
    Unusable,
}

/// Two keys of one cipher for XTS.
#[allow(
    clippy::large_enum_variant,
    reason = "no_std without alloc: XTS needs two expanded keys inline"
)]
enum Xts {
    Aes(xts::Key<Aes>),
    Sm4(xts::Key<Sm4>),
    Camellia(xts::Key<Camellia>),
    Twofish(xts::Key<Twofish>),
}

impl Xts {
    fn crypt(
        &self,
        tweak: &[u8; 16],
        data: &mut [u8],
        direction: Direction,
    ) -> Result<(), Unspecified> {
        match self {
            Self::Aes(key) => key.crypt(tweak, data, direction),
            Self::Sm4(key) => key.crypt(tweak, data, direction),
            Self::Camellia(key) => key.crypt(tweak, data, direction),
            Self::Twofish(key) => key.crypt(tweak, data, direction),
        }
    }
}

/// A key not yet bound to a mode. Wiped on drop (best effort).
pub struct UnboundCipherKey {
    algorithm: &'static Algorithm,
    key: Key,
}

impl UnboundCipherKey {
    /// A key for `algorithm`.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `key_bytes` is not `algorithm.key_len()` bytes; for
    /// XTS, if its two halves are equal; for DES and Triple DES, if a key is
    /// weak or semi-weak or two are equal. `aws-lc-rs` makes the DES checks
    /// when the key is bound to a mode instead.
    pub fn new(algorithm: &'static Algorithm, key_bytes: &[u8]) -> Result<Self, Unspecified> {
        let new = || {
            if key_bytes.len() != algorithm.key_len {
                return Err(Unspecified);
            }
            let key = Self::key(algorithm, key_bytes).ok_or(Unspecified)?;
            Ok(Self { algorithm, key })
        };
        // AES's schedule peaks well under the S-box ciphers': a kernel's
        // stack has room for its wipe, not theirs.
        if matches!(
            algorithm.id,
            AlgorithmId::Aes128 | AlgorithmId::Aes192 | AlgorithmId::Aes256
        ) {
            scrubbed::<{ stack::KEY }, _>(new)
        } else {
            scrubbed::<{ stack::CIPHER_KEY }, _>(new)
        }
    }

    /// The algorithm of this key.
    #[must_use]
    pub const fn algorithm(&self) -> &'static Algorithm {
        self.algorithm
    }

    fn key(algorithm: &'static Algorithm, key_bytes: &[u8]) -> Option<Key> {
        match algorithm.id {
            AlgorithmId::Aes128Xts | AlgorithmId::Aes256Xts => {
                xts::Key::new(key_bytes).map(|k| Key::Xts(Xts::Aes(k)))
            }
            AlgorithmId::Sm4Xts => xts::Key::new(key_bytes).map(|k| Key::Xts(Xts::Sm4(k))),
            AlgorithmId::Camellia128Xts | AlgorithmId::Camellia256Xts => {
                xts::Key::new(key_bytes).map(|k| Key::Xts(Xts::Camellia(k)))
            }
            AlgorithmId::Twofish128Xts | AlgorithmId::Twofish256Xts => {
                xts::Key::new(key_bytes).map(|k| Key::Xts(Xts::Twofish(k)))
            }
            AlgorithmId::Aes128 | AlgorithmId::Aes192 | AlgorithmId::Aes256 => {
                Aes::new(key_bytes).map(Key::Aes)
            }
            AlgorithmId::Camellia128 | AlgorithmId::Camellia192 | AlgorithmId::Camellia256 => {
                Camellia::new(key_bytes).map(Key::Camellia)
            }
            AlgorithmId::Twofish128 | AlgorithmId::Twofish192 | AlgorithmId::Twofish256 => {
                Twofish::new(key_bytes).map(Key::Twofish)
            }
            AlgorithmId::Sm4 => Sm4::new(key_bytes).map(Key::Sm4),
            AlgorithmId::Aria128 | AlgorithmId::Aria192 | AlgorithmId::Aria256 => {
                Aria::new(key_bytes).map(Key::Aria)
            }
            AlgorithmId::Seed => Seed::new(key_bytes).map(Key::Seed),
            AlgorithmId::Kuznyechik => Kuznyechik::new(key_bytes).map(Key::Kuznyechik),
            AlgorithmId::Magma => Magma::new(key_bytes).map(Key::Magma),
            AlgorithmId::DesForLegacyUseOnly => Des::new(key_bytes).map(Key::Des),
            AlgorithmId::DesEdeForLegacyUseOnly | AlgorithmId::DesEde3ForLegacyUseOnly => {
                TripleDes::new(key_bytes).map(Key::TripleDes)
            }
            AlgorithmId::Cast5 => Cast5::new(key_bytes).map(Key::Cast5),
            AlgorithmId::Idea => Idea::new(key_bytes).map(Key::Idea),
            AlgorithmId::Blowfish128 | AlgorithmId::Blowfish256 => {
                Blowfish::new(key_bytes).map(Key::Blowfish)
            }
        }
    }

    /// The key, if `mode` suits its algorithm.
    fn bind(self, mode: OperatingMode) -> Result<Bound, Unspecified> {
        let full_block_cfb = if self.algorithm.block_len == BLOCK_LEN {
            OperatingMode::CFB128
        } else {
            OperatingMode::CFB64
        };
        match (&self.key, mode) {
            (Key::Xts(_), OperatingMode::XTS) => Ok(Bound { key: self, mode }),
            (Key::Xts(_) | Key::Unusable, _) | (_, OperatingMode::XTS) => Err(Unspecified),
            (_, OperatingMode::CFB128 | OperatingMode::CFB64) if mode != full_block_cfb => {
                Err(Unspecified)
            }
            _ => Ok(Bound { key: self, mode }),
        }
    }
}

/// Derives a key for the algorithm with HKDF.
impl hkdf::KeyType for &'static Algorithm {
    fn len(&self) -> usize {
        self.key_len
    }
}

impl From<hkdf::Okm<'_, &'static Algorithm>> for UnboundCipherKey {
    fn from(okm: hkdf::Okm<'_, &'static Algorithm>) -> Self {
        scrubbed::<{ stack::CIPHER_KEY }, _>(|| {
            let algorithm = *okm.len();
            let mut bytes = [0; AES_256_XTS.key_len];
            let key_bytes = bytes.get_mut(..algorithm.key_len).unwrap_or_default();
            okm.fill_exact(key_bytes);
            let key = Self::key(algorithm, key_bytes).unwrap_or(Key::Unusable);
            bytes.zeroize();
            Self { algorithm, key }
        })
    }
}

impl fmt::Debug for UnboundCipherKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnboundCipherKey")
            .field("algorithm", self.algorithm)
            .finish_non_exhaustive()
    }
}

struct Bound {
    key: UnboundCipherKey,
    mode: OperatingMode,
}

impl Bound {
    /// [`scrubbed`] as deep as the cipher's kernels go.
    fn scrubbed<R>(&self, f: impl FnOnce() -> R) -> R {
        match self.key.key {
            Key::Aes(_) => scrubbed::<{ stack::AES_OP }, _>(f),
            // 32 blocks at a time with AVX2.
            Key::Kuznyechik(_) => scrubbed::<{ stack::COMPOSED_OP }, _>(f),
            _ => scrubbed::<{ stack::OP }, _>(f),
        }
    }

    fn new_context(&self) -> Result<EncryptionContext, Unspecified> {
        Ok(match self.mode {
            OperatingMode::ECB => EncryptionContext::None,
            _ if self.key.algorithm.block_len == IV_LEN_64_BIT => {
                EncryptionContext::Iv64(FixedLength::new()?)
            }
            _ => EncryptionContext::Iv128(FixedLength::new()?),
        })
    }

    /// The IV, a block long; none for ECB.
    fn iv<'c>(&self, context: &'c EncryptionContext) -> Result<Option<&'c [u8]>, Unspecified> {
        match (self.mode, context) {
            (OperatingMode::ECB, EncryptionContext::None) => Ok(None),
            (OperatingMode::ECB, _) | (_, EncryptionContext::None) => Err(Unspecified),
            (_, context) => {
                let iv = <&[u8]>::try_from(context)?;
                if iv.len() == self.key.algorithm.block_len {
                    Ok(Some(iv))
                } else {
                    Err(Unspecified)
                }
            }
        }
    }

    fn encrypt(
        &self,
        in_out: &mut [u8],
        context: EncryptionContext,
    ) -> Result<DecryptionContext, Unspecified> {
        self.scrubbed(|| {
            let iv = self.iv(&context)?;
            self.run(Direction::Encrypt, iv, in_out)?;
            Ok(context.into())
        })
    }

    fn decrypt<'a>(
        &self,
        in_out: &'a mut [u8],
        context: DecryptionContext,
    ) -> Result<&'a mut [u8], Unspecified> {
        self.scrubbed(|| {
            let context = context.into();
            let iv = self.iv(&context)?;
            self.run(Direction::Decrypt, iv, in_out)?;
            Ok(in_out)
        })
    }

    fn run(
        &self,
        direction: Direction,
        iv: Option<&[u8]>,
        in_out: &mut [u8],
    ) -> Result<(), Unspecified> {
        let mode = self.mode;
        match &self.key.key {
            Key::Aes(aes) => run_mode(aes, mode, direction, fixed(iv)?, in_out),
            Key::Camellia(camellia) => run_mode(camellia, mode, direction, fixed(iv)?, in_out),
            Key::Twofish(twofish) => run_mode(twofish, mode, direction, fixed(iv)?, in_out),
            Key::Sm4(sm4) => run_mode(sm4, mode, direction, fixed(iv)?, in_out),
            Key::Aria(aria) => run_mode(aria, mode, direction, fixed(iv)?, in_out),
            Key::Seed(seed) => run_mode(seed, mode, direction, fixed(iv)?, in_out),
            Key::Kuznyechik(kuznyechik) => {
                run_mode(kuznyechik, mode, direction, fixed(iv)?, in_out)
            }
            Key::Magma(magma) => run_mode(magma, mode, direction, fixed(iv)?, in_out),
            Key::Des(des) => run_mode(des, mode, direction, fixed(iv)?, in_out),
            Key::TripleDes(des) => run_mode(des, mode, direction, fixed(iv)?, in_out),
            Key::Cast5(cast5) => run_mode(cast5, mode, direction, fixed(iv)?, in_out),
            Key::Idea(idea) => run_mode(idea, mode, direction, fixed(iv)?, in_out),
            Key::Blowfish(blowfish) => run_mode(blowfish, mode, direction, fixed(iv)?, in_out),
            Key::Xts(key) => match (self.mode, fixed::<16>(iv)?) {
                (OperatingMode::XTS, Some(tweak)) => key.crypt(&tweak, in_out, direction),
                _ => Err(Unspecified),
            },
            Key::Unusable => Err(Unspecified),
        }
    }
}

/// The IV as an array, if it has one.
fn fixed<const N: usize>(iv: Option<&[u8]>) -> Result<Option<[u8; N]>, Unspecified> {
    iv.map(|iv| iv.try_into().map_err(|_| Unspecified))
        .transpose()
}

/// One of SP 800-38A's modes with `cipher`, whose blocks are `N` bytes.
/// `iv` is `None` for ECB only.
fn run_mode<const N: usize, C: Blocks<N>>(
    cipher: &C,
    mode: OperatingMode,
    direction: Direction,
    iv: Option<[u8; N]>,
    in_out: &mut [u8],
) -> Result<(), Unspecified> {
    let encrypt = direction == Direction::Encrypt;
    let cfb = |mode| matches!(mode, OperatingMode::CFB128 | OperatingMode::CFB64);
    match (mode, iv) {
        (OperatingMode::ECB, None) if encrypt => modes::ecb_encrypt::<N, C>(cipher, in_out)?,
        (OperatingMode::ECB, None) => modes::ecb_decrypt::<N, C>(cipher, in_out)?,
        (OperatingMode::CBC, Some(iv)) if encrypt => modes::cbc_encrypt(cipher, iv, in_out)?,
        (OperatingMode::CBC, Some(iv)) => modes::cbc_decrypt(cipher, iv, in_out)?,
        (OperatingMode::CTR, Some(iv)) => modes::ctr(cipher, iv, in_out),
        (mode, Some(iv)) if cfb(mode) && encrypt => modes::cfb_encrypt(cipher, iv, in_out),
        (mode, Some(iv)) if cfb(mode) => modes::cfb_decrypt(cipher, iv, in_out),
        (OperatingMode::CFB8, Some(mut iv)) => modes::cfb8(cipher, &mut iv, in_out, direction),
        (OperatingMode::CFB1, Some(mut iv)) => modes::cfb1(cipher, &mut iv, in_out, direction),
        (OperatingMode::OFB, Some(mut iv)) => modes::ofb(cipher, &mut iv, in_out),
        _ => return Err(Unspecified),
    }
    Ok(())
}

macro_rules! constructors {
    ($($(#[$doc:meta])* $name:ident => $mode:ident $({ $($field:ident: $value:expr),+ })?,)+) => {
        $(
            $(#[$doc])*
            ///
            /// # Errors
            ///
            /// [`Unspecified`] if the key's algorithm does not suit the mode.
            pub fn $name(key: UnboundCipherKey) -> Result<Self, Unspecified> {
                key.bind(OperatingMode::$mode)
                    .map(|inner| Self { inner $($(, $field: $value)+)? })
            }
        )+
    };
}

/// A key for encrypting in one mode.
pub struct EncryptingKey {
    inner: Bound,
}

impl EncryptingKey {
    constructors! {
        /// CTR (SP 800-38A §6.5).
        ctr => CTR,
        /// CFB128 (SP 800-38A §6.3).
        cfb128 => CFB128,
        /// CFB64 (SP 800-38A §6.3), for the 64-bit block ciphers. Not in
        /// `aws-lc-rs`.
        cfb64 => CFB64,
        /// CFB8 (SP 800-38A §6.3).
        cfb8 => CFB8,
        /// CFB1 (SP 800-38A §6.3), on whole bytes.
        cfb1 => CFB1,
        /// OFB (SP 800-38A §6.4). Its IV must never repeat under the key.
        ofb => OFB,
        /// CBC without padding (SP 800-38A §6.2): input must be whole blocks.
        cbc => CBC,
        /// ECB (SP 800-38A §6.1): input must be whole blocks.
        ecb => ECB,
        /// XTS (IEEE 1619 §5): one data unit of 16 bytes to `2^20` blocks per
        /// call, with the context as its tweak.
        xts => XTS,
    }

    /// The key's algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> &Algorithm {
        self.inner.key.algorithm
    }

    /// The key's mode.
    #[must_use]
    pub const fn mode(&self) -> OperatingMode {
        self.inner.mode
    }

    /// Encrypts in place with a random IV (none for ECB), and returns it.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the random number generator fails or the length
    /// does not suit the mode.
    pub fn encrypt(&self, in_out: &mut [u8]) -> Result<DecryptionContext, Unspecified> {
        let context = self.inner.new_context()?;
        self.inner.encrypt(in_out, context)
    }

    /// Encrypts in place with the caller's IV or tweak, which for CBC and
    /// CFB must be unpredictable, for OFB must never repeat, and for CTR must
    /// never repeat a counter.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the context or length does not suit the mode.
    pub fn less_safe_encrypt(
        &self,
        in_out: &mut [u8],
        context: EncryptionContext,
    ) -> Result<DecryptionContext, Unspecified> {
        self.inner.encrypt(in_out, context)
    }
}

impl fmt::Debug for EncryptingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptingKey")
            .field("algorithm", self.inner.key.algorithm)
            .field("mode", &self.inner.mode)
            .finish_non_exhaustive()
    }
}

/// A key for decrypting in one mode.
pub struct DecryptingKey {
    inner: Bound,
}

impl DecryptingKey {
    constructors! {
        /// CTR (SP 800-38A §6.5).
        ctr => CTR,
        /// CFB128 (SP 800-38A §6.3).
        cfb128 => CFB128,
        /// CFB64 (SP 800-38A §6.3), for the 64-bit block ciphers. Not in
        /// `aws-lc-rs`.
        cfb64 => CFB64,
        /// CFB8 (SP 800-38A §6.3).
        cfb8 => CFB8,
        /// CFB1 (SP 800-38A §6.3), on whole bytes.
        cfb1 => CFB1,
        /// OFB (SP 800-38A §6.4).
        ofb => OFB,
        /// CBC without padding (SP 800-38A §6.2).
        cbc => CBC,
        /// ECB (SP 800-38A §6.1).
        ecb => ECB,
        /// XTS (IEEE 1619 §5).
        xts => XTS,
    }

    /// The key's algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> &Algorithm {
        self.inner.key.algorithm
    }

    /// The key's mode.
    #[must_use]
    pub const fn mode(&self) -> OperatingMode {
        self.inner.mode
    }

    /// Decrypts in place.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the context or length does not suit the mode.
    pub fn decrypt<'in_out>(
        &self,
        in_out: &'in_out mut [u8],
        context: DecryptionContext,
    ) -> Result<&'in_out mut [u8], Unspecified> {
        self.inner.decrypt(in_out, context)
    }
}

impl fmt::Debug for DecryptingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecryptingKey")
            .field("algorithm", self.inner.key.algorithm)
            .field("mode", &self.inner.mode)
            .finish_non_exhaustive()
    }
}

/// A key for CBC or ECB encryption with PKCS#7 padding (RFC 5652 §6.3).
pub struct PaddedBlockEncryptingKey {
    inner: Bound,
}

impl PaddedBlockEncryptingKey {
    constructors! {
        /// CBC with PKCS#7 padding.
        cbc_pkcs7 => CBC,
        /// ECB with PKCS#7 padding.
        ecb_pkcs7 => ECB,
    }

    /// The key's algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> &Algorithm {
        self.inner.key.algorithm
    }

    /// The key's mode.
    #[must_use]
    pub const fn mode(&self) -> OperatingMode {
        self.inner.mode
    }

    /// Pads and encrypts in place with a random IV (none for ECB).
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the random number generator fails.
    pub fn encrypt<InOut>(&self, in_out: &mut InOut) -> Result<DecryptionContext, Unspecified>
    where
        InOut: AsMut<[u8]> + for<'in_out> Extend<&'in_out u8>,
    {
        let context = self.inner.new_context()?;
        self.less_safe_encrypt(in_out, context)
    }

    /// Pads and encrypts in place with the caller's IV.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the context does not suit the mode.
    pub fn less_safe_encrypt<InOut>(
        &self,
        in_out: &mut InOut,
        context: EncryptionContext,
    ) -> Result<DecryptionContext, Unspecified>
    where
        InOut: AsMut<[u8]> + for<'in_out> Extend<&'in_out u8>,
    {
        // The whole blocks are encrypted in place and the padded last block
        // aside before `in_out` grows, so a reallocation copies and frees
        // only ciphertext.
        let block_len = self.inner.key.algorithm.block_len;
        let mut iv = [0; BLOCK_LEN];
        let has_iv = self.inner.iv(&context)?.map(|v| copy(&mut iv, v)).is_some();
        let (decryption, last, kept) = {
            let data = in_out.as_mut();
            let (blocks, tail) = data.split_at_mut(data.len() & !block_len.wrapping_sub(1));
            let mut last = [0; BLOCK_LEN];
            copy(&mut last, tail);
            copy(
                last.get_mut(tail.len()..).unwrap_or_default(),
                pkcs7::padding(tail.len(), block_len).as_ref(),
            );
            let last = last.get_mut(..block_len).ok_or(Unspecified)?;
            let decryption = self.inner.encrypt(blocks, context)?;
            // CBC chains from the last whole ciphertext block, or the IV.
            let chain = if !has_iv {
                EncryptionContext::None
            } else if let Some(previous) = blocks.get(blocks.len().wrapping_sub(block_len)..) {
                iv_context(previous)?
            } else {
                iv_context(iv.get(..block_len).unwrap_or_default())?
            };
            self.inner.encrypt(last, chain)?;
            copy(tail, last);
            let mut out = [0; BLOCK_LEN];
            copy(&mut out, last);
            last.zeroize();
            (decryption, out, tail.len())
        };
        in_out.extend(last.get(kept..block_len).unwrap_or_default());
        Ok(decryption)
    }
}

impl fmt::Debug for PaddedBlockEncryptingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PaddedBlockEncryptingKey")
            .field("algorithm", self.inner.key.algorithm)
            .field("mode", &self.inner.mode)
            .finish_non_exhaustive()
    }
}

/// An IV of `iv.len()` bytes, 16 or 8.
fn iv_context(iv: &[u8]) -> Result<EncryptionContext, Unspecified> {
    Ok(if iv.len() == IV_LEN_64_BIT {
        EncryptionContext::Iv64(FixedLength::try_from(iv)?)
    } else {
        EncryptionContext::Iv128(FixedLength::try_from(iv)?)
    })
}

/// A key for CBC or ECB decryption with PKCS#7 padding, or CBC with
/// ISO/IEC 10126-2 padding.
pub struct PaddedBlockDecryptingKey {
    inner: Bound,
    iso10126: bool,
}

impl PaddedBlockDecryptingKey {
    constructors! {
        /// CBC with PKCS#7 padding.
        cbc_pkcs7 => CBC { iso10126: false },
        /// ECB with PKCS#7 padding.
        ecb_pkcs7 => ECB { iso10126: false },
        /// CBC with ISO/IEC 10126-2 padding (withdrawn), for legacy data
        /// only. Its padding bytes are random, so only the length byte is
        /// checked; it accepts PKCS#7 padding too.
        cbc_iso10126 => CBC { iso10126: true },
    }

    /// The key's algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> &Algorithm {
        self.inner.key.algorithm
    }

    /// The key's mode.
    #[must_use]
    pub const fn mode(&self) -> OperatingMode {
        self.inner.mode
    }

    /// Decrypts in place and returns the unpadded plaintext. The padding is
    /// checked in constant time.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the context or length does not suit the mode or the
    /// padding is invalid; on invalid padding `in_out` is zeroed.
    pub fn decrypt<'in_out>(
        &self,
        in_out: &'in_out mut [u8],
        context: DecryptionContext,
    ) -> Result<&'in_out mut [u8], Unspecified> {
        let _dit = crate::platform::dit::enable();
        let plaintext = self.inner.decrypt(in_out, context)?;
        // A branch, not a function pointer, which asm-audit can't follow.
        let block_len = self.inner.key.algorithm.block_len;
        let (valid, len) = if self.iso10126 {
            pkcs7::unpad_iso10126(plaintext, block_len)
        } else {
            pkcs7::unpad(plaintext, block_len)
        };
        crate::platform::ct::keep_or_wipe(plaintext, valid);
        if valid.declassify() {
            plaintext.get_mut(..len).ok_or(Unspecified)
        } else {
            Err(Unspecified)
        }
    }
}

impl fmt::Debug for PaddedBlockDecryptingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PaddedBlockDecryptingKey")
            .field("algorithm", self.inner.key.algorithm)
            .field("mode", &self.inner.mode)
            .finish_non_exhaustive()
    }
}

/// XTS both ways with each of its ciphers, without the key check (which
/// branches on its result), and PKCS#7 unpadding, for `tools/ct-audit`.
#[cfg(glomar_audit)]
pub(crate) fn audit_xts_and_unpad(
    key: &[u8],
    tweak: &[u8; 16],
    data: &mut [u8],
) -> (crate::platform::ct::Choice, usize) {
    fn both_ways<C: BlockCipher>(key: &[u8], tweak: &[u8; 16], data: &mut [u8]) {
        if let Some(key) = xts::Key::<C>::from_halves(key) {
            let _ = key.crypt(tweak, data, Direction::Encrypt);
            let _ = key.crypt(tweak, data, Direction::Decrypt);
        }
    }
    both_ways::<Aes>(key, tweak, data);
    both_ways::<Sm4>(key, tweak, data);
    both_ways::<Camellia>(key, tweak, data);
    both_ways::<Twofish>(key, tweak, data);
    pkcs7::unpad(data, BLOCK_LEN)
}

#[cfg(test)]
mod tests;
