//! CMAC (SP 800-38B) with AES (RFC 4493) or, for legacy protocols, 3TDEA.
//! The API follows `aws-lc-rs::cmac`.
//!
//! The other 128-bit block ciphers of [`crate::cipher`] take it too: SM4,
//! ARIA, SEED, Camellia and Twofish, which SP 800-38B does not approve.
//!
//! With Kuznyechik and Magma it is GOST R 34.13-2015's MAC, OMAC1.
//!
//! # Example
//!
//! ```
//! use glomar::cmac;
//!
//! let key = cmac::Key::new(cmac::AES_128, &[0x42; 16])?;
//! let tag = cmac::sign(&key, b"message")?;
//! cmac::verify(&key, b"message", tag.as_ref())?;
//! # Ok::<(), glomar::error::Unspecified>(())
//! ```

use crate::aes::Aes;
use crate::aria::Aria;
use crate::block::{BLOCK_LEN, BlockCipher, BlockCipher64};
use crate::camellia::Camellia;
use crate::des::TripleDes;
use crate::error::Unspecified;
use crate::gost::{Kuznyechik, Magma};
use crate::modes::cmac::{Cmac, CmacKey};
use crate::platform::array::copy;
use crate::platform::ct;
use crate::platform::stack::{self, scrubbed};
use crate::rand;
use crate::seed::Seed;
use crate::sm4::Sm4;
use crate::twofish::Twofish;
use core::fmt;

/// The longest tag: the full AES block.
const MAX_TAG_LEN: usize = BLOCK_LEN;

/// A CMAC algorithm: a block cipher with one key size.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Algorithm {
    name: &'static str,
    cipher: Cipher,
    key_len: usize,
    tag_len: usize,
}

impl Algorithm {
    /// The key length in bytes.
    #[must_use]
    pub const fn key_len(&self) -> usize {
        self.key_len
    }

    /// The tag length in bytes: the cipher's block, 16 or 8.
    #[must_use]
    pub const fn tag_len(&self) -> usize {
        self.tag_len
    }

    /// Whether the cipher is AES or 3TDEA, whose kernels and key schedules
    /// stay shallower than the others'.
    const fn shallow(self) -> bool {
        matches!(self.cipher, Cipher::Aes | Cipher::Tdea)
    }

    /// [`scrubbed`] for a key.
    fn scrubbed_key<R>(self, f: impl FnOnce() -> R) -> R {
        stack::scrubbed_either::<{ stack::KEY }, { stack::SMALL_KEY }, _>(self.shallow(), f)
    }

    /// [`scrubbed`] for one step of a [`Context`].
    fn scrubbed_step<R>(self, f: impl FnOnce() -> R) -> R {
        stack::scrubbed_either::<{ stack::OP }, { stack::SMALL_OP }, _>(self.shallow(), f)
    }

    /// [`scrubbed`] for a one-shot [`sign`] or [`verify`].
    fn scrubbed_message<R>(self, f: impl FnOnce() -> R) -> R {
        stack::scrubbed_either::<{ stack::OP }, { stack::AES_OP }, _>(self.shallow(), f)
    }
}

impl fmt::Debug for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name)
    }
}

/// CMAC with AES-128.
pub const AES_128: Algorithm = Algorithm {
    name: "AES_128",
    cipher: Cipher::Aes,
    key_len: 16,
    tag_len: BLOCK_LEN,
};

/// CMAC with AES-192.
pub const AES_192: Algorithm = Algorithm {
    name: "AES_192",
    cipher: Cipher::Aes,
    key_len: 24,
    tag_len: BLOCK_LEN,
};

/// CMAC with AES-256.
pub const AES_256: Algorithm = Algorithm {
    name: "AES_256",
    cipher: Cipher::Aes,
    key_len: 32,
    tag_len: BLOCK_LEN,
};

/// CMAC with three-key Triple DES (3TDEA, `DES-EDE3`): a 24-byte key, as
/// [`crate::cipher::DES_EDE3_FOR_LEGACY_USE_ONLY`] takes it, and 8-byte
/// tags.
///
/// # Security
///
/// **Legacy**, for what older protocols require only. A forgery is a 1 in
/// `2^64` guess, and SP 800-38B App. B allows only `2^21` messages per
/// key. Prefer [`AES_256`].
pub const DES_EDE3_FOR_LEGACY_USE_ONLY: Algorithm = Algorithm {
    name: "DES_EDE3_FOR_LEGACY_USE_ONLY",
    cipher: Cipher::Tdea,
    key_len: 24,
    tag_len: 8,
};

/// A CMAC [`Algorithm`] over another cipher, with a tag of its whole block.
macro_rules! cmac_algorithm {
    ($(#[$doc:meta])* $name:ident, $cipher:ident, $len:expr, $tag:expr) => {
        $(#[$doc])*
        /// Not in `ring` or `aws-lc-rs`.
        pub const $name: Algorithm = Algorithm {
            name: stringify!($name),
            cipher: Cipher::$cipher,
            key_len: $len,
            tag_len: $tag,
        };
    };
    ($(#[$doc:meta])* $name:ident, $cipher:ident, $len:expr) => {
        cmac_algorithm!($(#[$doc])* $name, $cipher, $len, BLOCK_LEN);
    };
}

cmac_algorithm!(
    /// CMAC with SM4 ([`crate::cipher::SM4`]).
    SM4,
    Sm4,
    16
);
cmac_algorithm!(
    /// CMAC with ARIA-128 ([`crate::cipher::ARIA_128`]).
    ARIA_128,
    Aria,
    16
);
cmac_algorithm!(
    /// CMAC with ARIA-192.
    ARIA_192,
    Aria,
    24
);
cmac_algorithm!(
    /// CMAC with ARIA-256.
    ARIA_256,
    Aria,
    32
);
cmac_algorithm!(
    /// CMAC with SEED ([`crate::cipher::SEED`]).
    SEED,
    Seed,
    16
);
cmac_algorithm!(
    /// CMAC with Kuznyechik ([`crate::cipher::KUZNYECHIK`]): GOST R
    /// 34.13-2015 §5.6.
    KUZNYECHIK,
    Kuznyechik,
    32
);
cmac_algorithm!(
    /// CMAC with Magma ([`crate::cipher::MAGMA`]) and 8-byte tags: GOST R
    /// 34.13-2015 §5.6.
    MAGMA,
    Magma,
    32,
    8
);
cmac_algorithm!(
    /// CMAC with Camellia-128: **legacy**, see
    /// [`crate::cipher::CAMELLIA_128`].
    CAMELLIA_128,
    Camellia,
    16
);
cmac_algorithm!(
    /// CMAC with Camellia-192: **legacy**, see
    /// [`crate::cipher::CAMELLIA_128`].
    CAMELLIA_192,
    Camellia,
    24
);
cmac_algorithm!(
    /// CMAC with Camellia-256: **legacy**, see
    /// [`crate::cipher::CAMELLIA_128`].
    CAMELLIA_256,
    Camellia,
    32
);
cmac_algorithm!(
    /// CMAC with Twofish with a 128-bit key: **legacy**, see
    /// [`crate::cipher::TWOFISH_256`].
    TWOFISH_128,
    Twofish,
    16
);
cmac_algorithm!(
    /// CMAC with Twofish with a 192-bit key: **legacy**, see
    /// [`crate::cipher::TWOFISH_256`].
    TWOFISH_192,
    Twofish,
    24
);
cmac_algorithm!(
    /// CMAC with Twofish with a 256-bit key: **legacy**, see
    /// [`crate::cipher::TWOFISH_256`].
    TWOFISH_256,
    Twofish,
    32
);

/// [`DES_EDE3_FOR_LEGACY_USE_ONLY`], under its older `aws-lc-rs` name.
#[deprecated(note = "Use `DES_EDE3_FOR_LEGACY_USE_ONLY`; the two are the same.")]
pub const TDES_FOR_LEGACY_USE_ONLY: Algorithm = DES_EDE3_FOR_LEGACY_USE_ONLY;

/// Each cipher with its block length: the cipher behind an [`Algorithm`],
/// its expanded key and subkeys, and a running CMAC.
macro_rules! ciphers {
    ($($id:ident($cipher:ty, $block:literal),)+) => {
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum Cipher {
            $($id,)+
        }

        #[derive(Clone)]
        enum Subkeys {
            $($id(CmacKey<$cipher, $block>),)+
        }

        #[derive(Clone)]
        enum State {
            $($id(Cmac<CmacKey<$cipher, $block>, $block>),)+
        }

        impl Subkeys {
            fn new(cipher: Cipher, key: &[u8]) -> Option<Self> {
                match cipher {
                    $(Cipher::$id => <$cipher>::new(key).map(|c| Self::$id(CmacKey::new(c))),)+
                }
            }
        }

        impl State {
            fn new(subkeys: &Subkeys) -> Self {
                match subkeys {
                    $(Subkeys::$id(key) => Self::$id(Cmac::new(key.clone())),)+
                }
            }

            fn update(&mut self, data: &[u8]) {
                match self {
                    $(Self::$id(state) => state.update(data),)+
                }
            }

            /// By reference: moved out, the key would stay where it was.
            fn finish(&mut self) -> Tag {
                match self {
                    $(Self::$id(state) => Tag::new(&state.finish()),)+
                }
            }
        }
    };
}

ciphers! {
    Aes(Aes, 16),
    Tdea(TripleDes, 8),
    Sm4(Sm4, 16),
    Aria(Aria, 16),
    Seed(Seed, 16),
    Kuznyechik(Kuznyechik, 16),
    Magma(Magma, 8),
    Camellia(Camellia, 16),
    Twofish(Twofish, 16),
}

/// A CMAC key. Wiped on drop (best effort).
#[derive(Clone)]
pub struct Key {
    algorithm: Algorithm,
    inner: Subkeys,
}

impl Key {
    /// Generates a random key for `algorithm`.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the system random number generator fails, or for
    /// [`DES_EDE3_FOR_LEGACY_USE_ONLY`], with probability about `2^-50`, if
    /// it draws a key [`Key::new`] refuses.
    pub fn generate(algorithm: Algorithm) -> Result<Self, Unspecified> {
        scrubbed::<{ stack::SMALL_KEY }, _>(|| {
            let mut bytes = [0; 32];
            let key = bytes.get_mut(..algorithm.key_len).ok_or(Unspecified)?;
            rand::fill(key)?;
            let result = Self::new(algorithm, key);
            crate::platform::zeroize::Zeroize::zeroize(&mut bytes);
            result
        })
    }

    /// A key from its bytes.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `key_value` is not `algorithm.key_len()` bytes, or
    /// for [`DES_EDE3_FOR_LEGACY_USE_ONLY`], if a `Ki` is weak or semi-weak or
    /// two are equal, as in [`crate::cipher`].
    pub fn new(algorithm: Algorithm, key_value: &[u8]) -> Result<Self, Unspecified> {
        algorithm.scrubbed_key(|| {
            if key_value.len() != algorithm.key_len {
                return Err(Unspecified);
            }
            let inner = Subkeys::new(algorithm.cipher, key_value).ok_or(Unspecified)?;
            Ok(Self { algorithm, inner })
        })
    }

    /// The algorithm of this key.
    #[must_use]
    pub const fn algorithm(&self) -> Algorithm {
        self.algorithm
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Key")
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

/// A computed CMAC tag.
#[derive(Clone, Copy)]
pub struct Tag {
    bytes: [u8; MAX_TAG_LEN],
    len: usize,
}

impl Tag {
    fn new(tag: &[u8]) -> Self {
        let mut bytes = [0; MAX_TAG_LEN];
        copy(&mut bytes, tag);
        Self {
            bytes,
            len: tag.len(),
        }
    }
}

impl AsRef<[u8]> for Tag {
    fn as_ref(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or_default()
    }
}

impl fmt::Debug for Tag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Tag")
            .field(&crate::platform::hex::Hex(self.as_ref()))
            .finish()
    }
}

/// An in-progress CMAC computation.
#[derive(Clone)]
pub struct Context {
    algorithm: Algorithm,
    state: State,
}

impl Context {
    /// Starts a computation with `key`.
    #[must_use]
    pub fn with_key(key: &Key) -> Self {
        scrubbed::<{ stack::SMALL_OP }, _>(|| Self {
            algorithm: key.algorithm,
            state: State::new(&key.inner),
        })
    }

    /// Appends `data` to the message.
    ///
    /// # Errors
    ///
    /// Never fails; the `Result` matches `aws-lc-rs`.
    pub fn update(&mut self, data: &[u8]) -> Result<(), Unspecified> {
        let algorithm = self.algorithm;
        algorithm.scrubbed_step(|| {
            self.state.update(data);
        });
        Ok(())
    }

    /// Finishes and returns the tag.
    ///
    /// # Errors
    ///
    /// Never fails; the `Result` matches `aws-lc-rs`.
    pub fn sign(mut self) -> Result<Tag, Unspecified> {
        let algorithm = self.algorithm;
        algorithm.scrubbed_step(|| Ok(self.state.finish()))
    }

    /// Finishes and checks `tag` in constant time.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `tag` is not the full, correct tag.
    pub fn verify(mut self, tag: &[u8]) -> Result<(), Unspecified> {
        let algorithm = self.algorithm;
        algorithm.scrubbed_step(|| check(&mut self.state, tag))
    }
}

impl fmt::Debug for Context {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Context")
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

/// The CMAC of `data` under `key`.
///
/// # Errors
///
/// Never fails; the `Result` matches `aws-lc-rs`.
pub fn sign(key: &Key, data: &[u8]) -> Result<Tag, Unspecified> {
    key.algorithm.scrubbed_message(|| {
        let mut state = State::new(&key.inner);
        state.update(data);
        Ok(state.finish())
    })
}

/// Writes the CMAC of `data` under `key` to the start of `output`,
/// returning that prefix.
///
/// # Errors
///
/// [`Unspecified`] if `output` is shorter than the tag.
pub fn sign_to_buffer<'out>(
    key: &Key,
    data: &[u8],
    output: &'out mut [u8],
) -> Result<&'out mut [u8], Unspecified> {
    let out = output.get_mut(..key.algorithm.tag_len).ok_or(Unspecified)?;
    copy(out, sign(key, data)?.as_ref());
    Ok(out)
}

/// Checks the CMAC of `data` under `key` in constant time.
///
/// # Errors
///
/// [`Unspecified`] if `tag` is not the full, correct tag.
pub fn verify(key: &Key, data: &[u8], tag: &[u8]) -> Result<(), Unspecified> {
    key.algorithm.scrubbed_message(|| {
        let mut state = State::new(&key.inner);
        state.update(data);
        check(&mut state, tag)
    })
}

/// Finishes `state` and checks `tag` in constant time.
fn check(state: &mut State, tag: &[u8]) -> Result<(), Unspecified> {
    let mut expected = state.finish();
    let ok = ct::bytes_equal(expected.as_ref(), tag);
    crate::platform::zeroize::overwrite(&mut expected.bytes, [0; MAX_TAG_LEN]);
    if ok.declassify() {
        Ok(())
    } else {
        Err(Unspecified)
    }
}

#[cfg(test)]
mod tests;
