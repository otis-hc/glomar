//! Unauthenticated block cipher modes. The API follows `aws-lc-rs::cipher`.
//!
//! AES-128/192/256 in CTR, CFB128, CFB8, CFB1, OFB, CBC and ECB (SP
//! 800-38A), CBC and ECB with PKCS#7 padding, and XTS-AES-128/256 (IEEE 1619,
//! SP 800-38E). Camellia (RFC 3713) and Twofish run in the same modes, but
//! XTS, for legacy protocols only: see the warnings on [`CAMELLIA_128`] and
//! [`TWOFISH_256`].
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
use crate::block::{BLOCK_LEN, BlockCipher, Direction};
use crate::camellia::Camellia;
use crate::error::Unspecified;
use crate::hkdf;
use crate::iv::{FixedLength, IV_LEN_128_BIT};
use crate::modes::sp800_38a as modes;
use crate::modes::{pkcs7, xts};
use crate::platform::array::copy;
use crate::platform::stack::{self, scrubbed};
use crate::platform::zeroize::Zeroize;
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
            /// No context (ECB).
            None,
        }

        impl<'a> TryFrom<&'a $name> for &'a [u8] {
            type Error = Unspecified;

            fn try_from(value: &'a $name) -> Result<Self, Unspecified> {
                match value {
                    $name::Iv128(iv) => Ok(iv.as_ref()),
                    $name::None => Err(Unspecified),
                }
            }
        }

        impl From<$other> for $name {
            fn from(value: $other) -> Self {
                match value {
                    $other::Iv128(iv) => Self::Iv128(iv),
                    $other::None => Self::None,
                }
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self {
                    Self::Iv128(_) => f.write_str("Iv128"),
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
}

/// A cipher algorithm.
#[derive(Debug, PartialEq, Eq)]
pub struct Algorithm {
    id: AlgorithmId,
    key_len: usize,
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

    /// The block length in bytes.
    #[must_use]
    pub const fn block_len(&self) -> usize {
        BLOCK_LEN
    }
}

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

/// AES-128.
pub const AES_128: Algorithm = Algorithm {
    id: AlgorithmId::Aes128,
    key_len: AES_128_KEY_LEN,
};

/// AES-192.
pub const AES_192: Algorithm = Algorithm {
    id: AlgorithmId::Aes192,
    key_len: AES_192_KEY_LEN,
};

/// AES-256.
pub const AES_256: Algorithm = Algorithm {
    id: AlgorithmId::Aes256,
    key_len: AES_256_KEY_LEN,
};

/// XTS-AES-128 (IEEE 1619): a 32-byte key, `Key1 || Key2`, whose halves
/// must differ (SP 800-38E, FIPS 140-3 IG C.I).
pub const AES_128_XTS: Algorithm = Algorithm {
    id: AlgorithmId::Aes128Xts,
    key_len: 32,
};

/// XTS-AES-256 (IEEE 1619): a 64-byte key, `Key1 || Key2`, whose halves
/// must differ.
pub const AES_256_XTS: Algorithm = Algorithm {
    id: AlgorithmId::Aes256Xts,
    key_len: 64,
};

#[allow(
    clippy::large_enum_variant,
    reason = "no_std without alloc: XTS needs two expanded keys inline"
)]
enum Key {
    Aes(Aes),
    Camellia(Camellia),
    Twofish(Twofish),
    Xts(xts::Key<Aes>),
    /// Binds to no mode. Only for the infallible HKDF conversion, which
    /// builds it from an XTS key with equal halves.
    Unusable,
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
    /// [`Unspecified`] if `key_bytes` is not `algorithm.key_len()` bytes, or
    /// for XTS, if its two halves are equal.
    pub fn new(algorithm: &'static Algorithm, key_bytes: &[u8]) -> Result<Self, Unspecified> {
        scrubbed::<{ stack::KEY }, _>(|| {
            let _dit = crate::platform::dit::enable();
            if key_bytes.len() != algorithm.key_len {
                return Err(Unspecified);
            }
            let key = Self::key(algorithm, key_bytes).ok_or(Unspecified)?;
            Ok(Self { algorithm, key })
        })
    }

    /// The algorithm of this key.
    #[must_use]
    pub const fn algorithm(&self) -> &'static Algorithm {
        self.algorithm
    }

    fn key(algorithm: &'static Algorithm, key_bytes: &[u8]) -> Option<Key> {
        match algorithm.id {
            AlgorithmId::Aes128Xts | AlgorithmId::Aes256Xts => {
                xts::Key::new(key_bytes).map(Key::Xts)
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
        }
    }

    /// The key, if `mode` suits its algorithm.
    fn bind(self, mode: OperatingMode) -> Result<Bound, Unspecified> {
        match (&self.key, mode) {
            (Key::Xts(_), OperatingMode::XTS)
            | (
                Key::Aes(_) | Key::Camellia(_) | Key::Twofish(_),
                OperatingMode::CBC
                | OperatingMode::CTR
                | OperatingMode::CFB128
                | OperatingMode::CFB8
                | OperatingMode::CFB1
                | OperatingMode::OFB
                | OperatingMode::ECB,
            ) => Ok(Bound { key: self, mode }),
            _ => Err(Unspecified),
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
        scrubbed::<{ stack::KEY }, _>(|| {
            let _dit = crate::platform::dit::enable();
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
    /// [`scrubbed`] as deep as the mode's kernels go: AES's are shallower.
    fn scrubbed<R>(&self, f: impl FnOnce() -> R) -> R {
        if matches!(self.key.key, Key::Aes(_)) {
            scrubbed::<{ stack::AES_OP }, _>(f)
        } else {
            scrubbed::<{ stack::OP }, _>(f)
        }
    }

    fn new_context(&self) -> Result<EncryptionContext, Unspecified> {
        Ok(match self.mode {
            OperatingMode::ECB => EncryptionContext::None,
            _ => EncryptionContext::Iv128(FixedLength::new()?),
        })
    }

    fn iv(&self, context: &EncryptionContext) -> Result<Option<[u8; 16]>, Unspecified> {
        match (self.mode, context) {
            (OperatingMode::ECB, EncryptionContext::None) => Ok(None),
            (OperatingMode::ECB, _) | (_, EncryptionContext::None) => Err(Unspecified),
            (_, EncryptionContext::Iv128(iv)) => Ok(Some(*iv.as_ref())),
        }
    }

    fn encrypt(
        &self,
        in_out: &mut [u8],
        context: EncryptionContext,
    ) -> Result<DecryptionContext, Unspecified> {
        self.scrubbed(|| {
            let _dit = crate::platform::dit::enable();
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
            let _dit = crate::platform::dit::enable();
            let iv = self.iv(&context.into())?;
            self.run(Direction::Decrypt, iv, in_out)?;
            Ok(in_out)
        })
    }

    fn run(
        &self,
        direction: Direction,
        iv: Option<[u8; 16]>,
        in_out: &mut [u8],
    ) -> Result<(), Unspecified> {
        match &self.key.key {
            Key::Aes(aes) => run_mode(aes, self.mode, direction, iv, in_out),
            Key::Camellia(camellia) => run_mode(camellia, self.mode, direction, iv, in_out),
            Key::Twofish(twofish) => run_mode(twofish, self.mode, direction, iv, in_out),
            Key::Xts(key) => match (self.mode, iv, direction) {
                (OperatingMode::XTS, Some(tweak), Direction::Encrypt) => {
                    key.encrypt(&tweak, in_out)
                }
                (OperatingMode::XTS, Some(tweak), Direction::Decrypt) => {
                    key.decrypt(&tweak, in_out)
                }
                _ => Err(Unspecified),
            },
            Key::Unusable => Err(Unspecified),
        }
    }
}

/// One of SP 800-38A's modes with `cipher`. `iv` is `None` for ECB only.
fn run_mode<C: BlockCipher>(
    cipher: &C,
    mode: OperatingMode,
    direction: Direction,
    iv: Option<[u8; 16]>,
    in_out: &mut [u8],
) -> Result<(), Unspecified> {
    let encrypt = direction == Direction::Encrypt;
    match (mode, iv) {
        (OperatingMode::ECB, None) if encrypt => modes::ecb_encrypt(cipher, in_out)?,
        (OperatingMode::ECB, None) => modes::ecb_decrypt(cipher, in_out)?,
        (OperatingMode::CBC, Some(iv)) if encrypt => modes::cbc_encrypt(cipher, iv, in_out)?,
        (OperatingMode::CBC, Some(iv)) => modes::cbc_decrypt(cipher, iv, in_out)?,
        (OperatingMode::CTR, Some(iv)) => modes::ctr(cipher, iv, in_out),
        (OperatingMode::CFB128, Some(iv)) if encrypt => modes::cfb_encrypt(cipher, iv, in_out),
        (OperatingMode::CFB128, Some(iv)) => modes::cfb_decrypt(cipher, iv, in_out),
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
        let iv = self.inner.iv(&context)?;
        let (decryption, last, kept) = {
            let (blocks, tail) = in_out.as_mut().as_chunks_mut::<BLOCK_LEN>();
            let mut last = [0; BLOCK_LEN];
            copy(&mut last, tail);
            copy(
                last.get_mut(tail.len()..).unwrap_or_default(),
                pkcs7::padding(tail.len()).as_ref(),
            );
            let decryption = self.inner.encrypt(blocks.as_flattened_mut(), context)?;
            let chain = iv.map_or(EncryptionContext::None, |iv| {
                EncryptionContext::Iv128(FixedLength::from(blocks.last().copied().unwrap_or(iv)))
            });
            self.inner.encrypt(&mut last, chain)?;
            copy(tail, &last);
            (decryption, last, tail.len())
        };
        in_out.extend(last.get(kept..).unwrap_or_default());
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

/// A key for CBC or ECB decryption with PKCS#7 padding, or CBC with
/// ISO/IEC 10126-2 padding.
pub struct PaddedBlockDecryptingKey {
    inner: Bound,
    unpad: fn(&[u8]) -> (crate::platform::ct::Choice, usize),
}

impl PaddedBlockDecryptingKey {
    constructors! {
        /// CBC with PKCS#7 padding.
        cbc_pkcs7 => CBC { unpad: pkcs7::unpad },
        /// ECB with PKCS#7 padding.
        ecb_pkcs7 => ECB { unpad: pkcs7::unpad },
        /// CBC with ISO/IEC 10126-2 padding (withdrawn), for legacy data
        /// only. Its padding bytes are random, so only the length byte is
        /// checked; it accepts PKCS#7 padding too.
        cbc_iso10126 => CBC { unpad: pkcs7::unpad_iso10126 },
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
        let (valid, len) = (self.unpad)(plaintext);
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

/// XTS both ways, without the key check (which branches on its result),
/// and PKCS#7 unpadding, for `tools/ct-audit`.
#[cfg(glomar_audit)]
pub(crate) fn audit_xts_and_unpad(
    key: &[u8],
    tweak: &[u8; 16],
    data: &mut [u8],
) -> (crate::platform::ct::Choice, usize) {
    if let Some(key) = xts::Key::<Aes>::from_halves(key) {
        let _ = key.encrypt(tweak, data);
        let _ = key.decrypt(tweak, data);
    }
    pkcs7::unpad(data)
}

#[cfg(test)]
mod tests;
