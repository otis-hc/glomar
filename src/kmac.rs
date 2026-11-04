//! KMAC128 and KMAC256 (SP 800-185 §4): a MAC, and with
//! [`Context::finish_xof`] a keyed XOF (KMACXOF), on cSHAKE. Neither
//! `ring` nor `aws-lc-rs` has it.
//!
//! The output length is part of the input, so tags of different lengths
//! are unrelated. Tags are at least 4 bytes (§8.4.2: never under 32 bits),
//! and should be at least 8.
//!
//! # Example
//!
//! ```
//! use glomar::kmac;
//!
//! let key = kmac::Key::new(&kmac::KMAC256, &[0x42; 32], b"my protocol");
//! let mut tag = [0; 32];
//! kmac::sign(&key, b"message", &mut tag)?;
//! kmac::verify(&key, b"message", &tag)?;
//! # Ok::<(), glomar::error::Unspecified>(())
//! ```

use crate::digest::{SHAKE128, SHAKE256, XofReader};
use crate::error::Unspecified;
use crate::keccak::sp800_185::{CSHAKE_SUFFIX, bytepad_strings, cshake, right_encode};
use crate::keccak::sponge::{RATE_128, RATE_256, Sponge};
use crate::platform::ct::Choice;
use crate::platform::stack::{self, scrubbed};
use crate::platform::zeroize::Zeroize;
use crate::rand::SecureRandom;
use core::fmt;

/// The shortest tag: 32 bits (§8.4.2).
const MIN_TAG_LEN: usize = 4;

/// KMAC with one strength.
pub struct Algorithm {
    name: &'static str,
    key_len: usize,
    wide: bool,
}

impl Algorithm {
    /// The length of a [`Key::generate`]d key, twice the security strength.
    #[must_use]
    pub const fn key_len(&self) -> usize {
        self.key_len
    }
}

impl PartialEq for Algorithm {
    fn eq(&self, other: &Self) -> bool {
        self.wide == other.wide
    }
}

impl Eq for Algorithm {}

impl fmt::Debug for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name)
    }
}

/// KMAC128: 128-bit security, on cSHAKE128.
pub static KMAC128: Algorithm = Algorithm {
    name: "KMAC128",
    key_len: 32,
    wide: false,
};

/// KMAC256: 256-bit security, on cSHAKE256.
pub static KMAC256: Algorithm = Algorithm {
    name: "KMAC256",
    key_len: 64,
    wide: true,
};

/// `Kmac256` is filled to `Kmac128`'s size, as in `digest::State`.
#[derive(Clone)]
#[repr(u64)]
enum State {
    Kmac128(Sponge<RATE_128>),
    Kmac256 {
        sponge: Sponge<RATE_256>,
        _fill: [u8; RATE_128 - RATE_256],
    },
}

const _: () = assert!(size_of::<State>() == size_of::<u64>() + size_of::<Sponge<RATE_128>>());

impl State {
    fn update(&mut self, data: &[u8]) {
        match self {
            Self::Kmac128(s) => s.update(data),
            Self::Kmac256 { sponge, .. } => sponge.update(data),
        }
    }

    /// `right_encode(L)` in bits, then the output stream.
    fn finish(self, out_bits: u128) -> XofReader {
        match self {
            Self::Kmac128(mut s) => {
                right_encode(&mut s, out_bits);
                XofReader::shake128(&SHAKE128, s.finish(CSHAKE_SUFFIX)).keyed()
            }
            Self::Kmac256 { sponge: mut s, .. } => {
                right_encode(&mut s, out_bits);
                XofReader::shake256(&SHAKE256, s.finish(CSHAKE_SUFFIX)).keyed()
            }
        }
    }
}

/// `cSHAKE(bytepad(encode_string(K), R) || ...`, with function name
/// `"KMAC"` and customization `s` (§4.3).
fn keyed<const R: usize>(key: &[u8], s: &[u8]) -> Sponge<R> {
    let mut sponge = cshake(b"KMAC", s).unwrap_or_else(Sponge::new);
    bytepad_strings(&mut sponge, &[key]);
    sponge
}

/// A KMAC key with its customization string, held as the sponge state
/// after absorbing both. Wiped on drop (best effort).
#[derive(Clone)]
pub struct Key {
    algorithm: &'static Algorithm,
    state: State,
}

impl Key {
    /// A key for `algorithm` from `key_value`, with customization string
    /// `customization` (empty if unused) to separate otherwise identical
    /// uses. Keys shorter than the security strength (16 or 32 bytes)
    /// weaken the MAC (§8.4.1).
    #[must_use]
    pub fn new(algorithm: &'static Algorithm, key_value: &[u8], customization: &[u8]) -> Self {
        scrubbed::<{ stack::KEY }, _>(|| {
            let _dit = crate::platform::dit::enable();
            let state = if algorithm.wide {
                State::Kmac256 {
                    sponge: keyed(key_value, customization),
                    _fill: [0; _],
                }
            } else {
                State::Kmac128(keyed(key_value, customization))
            };
            Self { algorithm, state }
        })
    }

    /// A random key of [`Algorithm::key_len`] bytes.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `rng` fails.
    pub fn generate(
        algorithm: &'static Algorithm,
        customization: &[u8],
        rng: &dyn SecureRandom,
    ) -> Result<Self, Unspecified> {
        scrubbed::<{ stack::KEY }, _>(|| {
            let mut bytes = [0; 64];
            let bytes = bytes.get_mut(..algorithm.key_len).ok_or(Unspecified)?;
            let key = rng
                .fill(bytes)
                .map(|()| Self::new(algorithm, bytes, customization));
            bytes.zeroize();
            key
        })
    }

    /// The algorithm of this key.
    #[must_use]
    pub const fn algorithm(&self) -> &'static Algorithm {
        self.algorithm
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Key")
            .field("algorithm", self.algorithm)
            .finish_non_exhaustive()
    }
}

/// An in-progress KMAC computation.
#[derive(Clone)]
pub struct Context {
    algorithm: &'static Algorithm,
    state: State,
}

impl Context {
    /// Starts a computation with `key`.
    #[must_use]
    pub fn with_key(key: &Key) -> Self {
        scrubbed::<{ stack::SMALL_OP }, _>(|| Self {
            algorithm: key.algorithm,
            state: key.state.clone(),
        })
    }

    /// Appends `data` to the message.
    pub fn update(&mut self, data: &[u8]) {
        scrubbed::<{ stack::SMALL_OP }, _>(|| {
            let _dit = crate::platform::dit::enable();
            self.state.update(data);
        });
    }

    /// Writes the tag, `tag.len()` bytes long, to `tag`.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `tag` is shorter than 4 bytes.
    pub fn sign(self, tag: &mut [u8]) -> Result<(), Unspecified> {
        scrubbed::<{ stack::OP }, _>(|| self.sign_unscrubbed(tag))
    }

    fn sign_unscrubbed(self, tag: &mut [u8]) -> Result<(), Unspecified> {
        let _dit = crate::platform::dit::enable();
        self.reader(tag.len())?.squeeze_unscrubbed(tag);
        Ok(())
    }

    /// Checks `tag` in constant time against the tag of its length.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `tag` is wrong or shorter than 4 bytes.
    pub fn verify(self, tag: &[u8]) -> Result<(), Unspecified> {
        scrubbed::<{ stack::OP }, _>(|| self.verify_unscrubbed(tag))
    }

    fn verify_unscrubbed(self, tag: &[u8]) -> Result<(), Unspecified> {
        let _dit = crate::platform::dit::enable();
        let mut reader = self.reader(tag.len())?;
        let mut expected = [0; 64];
        let mut diff = 0u8;
        for chunk in tag.chunks(expected.len()) {
            let expected = expected.get_mut(..chunk.len()).ok_or(Unspecified)?;
            reader.squeeze_unscrubbed(expected);
            diff = expected
                .iter()
                .zip(chunk)
                .fold(diff, |d, (x, y)| d | (x ^ y));
        }
        expected.zeroize();
        if Choice::is_zero(u64::from(diff)).declassify() {
            Ok(())
        } else {
            Err(Unspecified)
        }
    }

    /// KMACXOF (§4.3.1): output of any length, read on demand. The
    /// reader reports SHAKE128 or SHAKE256, the strength, as its algorithm.
    #[must_use]
    pub fn finish_xof(self) -> XofReader {
        scrubbed::<{ stack::OP }, _>(|| {
            let _dit = crate::platform::dit::enable();
            self.state.finish(0)
        })
    }

    /// A context that has absorbed `data`, for callers already scrubbed.
    fn unscrubbed(key: &Key, data: &[u8]) -> Self {
        let _dit = crate::platform::dit::enable();
        let mut state = key.state.clone();
        state.update(data);
        Self {
            algorithm: key.algorithm,
            state,
        }
    }

    fn reader(self, tag_len: usize) -> Result<XofReader, Unspecified> {
        if tag_len < MIN_TAG_LEN {
            return Err(Unspecified);
        }
        let bits = u128::try_from(tag_len)
            .map_err(|_| Unspecified)?
            .wrapping_mul(8);
        Ok(self.state.finish(bits))
    }
}

impl fmt::Debug for Context {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Context")
            .field("algorithm", self.algorithm)
            .finish_non_exhaustive()
    }
}

/// Writes the tag of `data` under `key` to `tag`, `tag.len()` bytes long.
///
/// # Errors
///
/// [`Unspecified`] if `tag` is shorter than 4 bytes.
pub fn sign(key: &Key, data: &[u8], tag: &mut [u8]) -> Result<(), Unspecified> {
    scrubbed::<{ stack::OP }, _>(|| Context::unscrubbed(key, data).sign_unscrubbed(tag))
}

/// Checks `tag` against the tag of `data` under `key`, in constant time.
///
/// # Errors
///
/// [`Unspecified`] if `tag` is wrong or shorter than 4 bytes.
pub fn verify(key: &Key, data: &[u8], tag: &[u8]) -> Result<(), Unspecified> {
    scrubbed::<{ stack::OP }, _>(|| Context::unscrubbed(key, data).verify_unscrubbed(tag))
}

#[cfg(test)]
mod tests;
