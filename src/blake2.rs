//! `BLAKE2b` and `BLAKE2s` (RFC 7693) with a key and a chosen output length.
//!
//! A MAC, or a hash of any length up to the state size. Neither `ring` nor
//! `aws-lc-rs` has it. The common unkeyed lengths are also
//! [`digest::BLAKE2B_256`](crate::digest::BLAKE2B_256),
//! [`digest::BLAKE2B_512`](crate::digest::BLAKE2B_512) and
//! [`digest::BLAKE2S_256`](crate::digest::BLAKE2S_256).
//!
//! The output length is part of the parameter block, so outputs of
//! different lengths are unrelated. Salt, personalization and the tree
//! modes (`BLAKE2bp`, `BLAKE2Xb`) are not here.
//!
//! # Example
//!
//! ```
//! use glomar::blake2;
//!
//! let key = blake2::Key::new(&blake2::BLAKE2B, &[0x42; 32], 32)?;
//! let tag = blake2::sign(&key, b"message");
//! blake2::verify(&key, b"message", tag.as_ref())?;
//!
//! let mut ctx = blake2::Context::new(&blake2::BLAKE2S, 20)?;
//! ctx.update(b"message");
//! assert_eq!(ctx.finish().as_ref().len(), 20);
//! # Ok::<(), glomar::error::Unspecified>(())
//! ```

pub(crate) mod engine;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub(crate) mod x86;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub(crate) mod xmm;

use crate::error::Unspecified;
use crate::platform::ct::{self, Choice};
use crate::platform::stack::{self, scrubbed};
use crate::platform::zeroize::Zeroize;
use core::fmt;
use engine::{Blake2b, Blake2s};

/// BLAKE2 with one word size.
pub struct Algorithm {
    name: &'static str,
    wide: bool,
}

impl Algorithm {
    /// The longest output, and the longest key, in bytes: 64 for `BLAKE2b`,
    /// 32 for `BLAKE2s`.
    #[must_use]
    pub const fn max_len(&self) -> usize {
        if self.wide {
            Blake2b::MAX_LEN
        } else {
            Blake2s::MAX_LEN
        }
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

/// `BLAKE2b`: 64-bit words, outputs and keys up to 64 bytes.
pub static BLAKE2B: Algorithm = Algorithm {
    name: "BLAKE2B",
    wide: true,
};

/// `BLAKE2s`: 32-bit words, outputs and keys up to 32 bytes.
pub static BLAKE2S: Algorithm = Algorithm {
    name: "BLAKE2S",
    wide: false,
};

/// `Blake2s` is filled to `Blake2b`'s size, as in `digest::State`.
#[derive(Clone)]
#[repr(u64)]
enum State {
    Blake2b(Blake2b),
    Blake2s {
        hash: Blake2s,
        _fill: [u8; size_of::<Blake2b>() - size_of::<Blake2s>()],
    },
}

impl State {
    fn new(algorithm: &Algorithm, out_len: usize, key: &[u8]) -> Result<Self, Unspecified> {
        if algorithm.wide {
            Blake2b::new(out_len, key).map(Self::Blake2b)
        } else {
            Blake2s::new(out_len, key).map(|hash| Self::Blake2s {
                hash,
                _fill: [0; _],
            })
        }
        .ok_or(Unspecified)
    }

    fn update(&mut self, data: &[u8]) {
        match self {
            Self::Blake2b(s) => s.update(data),
            Self::Blake2s { hash: s, .. } => s.update(data),
        }
    }

    fn finish(self) -> Output {
        let mut value = [0; Blake2b::MAX_LEN];
        let len = match self {
            Self::Blake2b(s) => {
                let len = s.out_len();
                value = s.finish();
                len
            }
            Self::Blake2s { hash: s, .. } => {
                let len = s.out_len();
                crate::platform::array::copy(&mut value, &s.finish());
                len
            }
        };
        Output { value, len }
    }
}

/// A BLAKE2 key with its output length. Wiped on drop (best effort).
#[derive(Clone)]
pub struct Key {
    algorithm: &'static Algorithm,
    state: State,
}

impl Key {
    /// A key for `algorithm` from `key_value`, for outputs of `output_len`
    /// bytes.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `key_value` is empty, or it or `output_len` is
    /// zero or past [`Algorithm::max_len`].
    pub fn new(
        algorithm: &'static Algorithm,
        key_value: &[u8],
        output_len: usize,
    ) -> Result<Self, Unspecified> {
        scrubbed::<{ stack::KEY }, _>(|| {
            let _dit = crate::platform::dit::enable();
            if key_value.is_empty() {
                return Err(Unspecified);
            }
            let state = State::new(algorithm, output_len, key_value)?;
            Ok(Self { algorithm, state })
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

/// An in-progress BLAKE2 computation, keyed or not.
#[derive(Clone)]
pub struct Context {
    algorithm: &'static Algorithm,
    state: State,
}

impl Context {
    /// Starts an unkeyed hash with `output_len`-byte output.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `output_len` is zero or past
    /// [`Algorithm::max_len`].
    pub fn new(algorithm: &'static Algorithm, output_len: usize) -> Result<Self, Unspecified> {
        let state = State::new(algorithm, output_len, &[])?;
        Ok(Self { algorithm, state })
    }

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

    /// Finishes the computation.
    #[must_use]
    pub fn finish(self) -> Output {
        scrubbed::<{ stack::SMALL_OP }, _>(|| {
            let _dit = crate::platform::dit::enable();
            self.state.finish()
        })
    }

    /// Checks `tag` in constant time against the output.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `tag` is wrong, or not of the output's length.
    pub fn verify(self, tag: &[u8]) -> Result<(), Unspecified> {
        scrubbed::<{ stack::SMALL_OP }, _>(|| self.verify_unscrubbed(tag))
    }

    fn verify_unscrubbed(self, tag: &[u8]) -> Result<(), Unspecified> {
        let _dit = crate::platform::dit::enable();
        let mut expected = self.state.finish();
        let ok = if expected.len == tag.len() {
            ct::bytes_equal(expected.as_ref(), tag)
        } else {
            Choice::from_bit(0)
        };
        expected.value.zeroize();
        if ok.declassify() {
            Ok(())
        } else {
            Err(Unspecified)
        }
    }

    /// The algorithm in use.
    #[must_use]
    pub const fn algorithm(&self) -> &'static Algorithm {
        self.algorithm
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
}

impl fmt::Debug for Context {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Context")
            .field("algorithm", self.algorithm)
            .finish_non_exhaustive()
    }
}

/// A BLAKE2 output: a hash, or a tag.
#[derive(Clone, Copy)]
pub struct Output {
    value: [u8; Blake2b::MAX_LEN],
    len: usize,
}

impl AsRef<[u8]> for Output {
    fn as_ref(&self) -> &[u8] {
        self.value.get(..self.len).unwrap_or_default()
    }
}

impl fmt::Debug for Output {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Output")
            .field(&crate::platform::hex::Hex(self.as_ref()))
            .finish()
    }
}

/// The tag of `data` under `key`.
#[must_use]
pub fn sign(key: &Key, data: &[u8]) -> Output {
    scrubbed::<{ stack::OP }, _>(|| Context::unscrubbed(key, data).state.finish())
}

/// Checks `tag` against the tag of `data` under `key`, in constant time.
///
/// # Errors
///
/// [`Unspecified`] if `tag` is wrong, or not of the key's output length.
pub fn verify(key: &Key, data: &[u8], tag: &[u8]) -> Result<(), Unspecified> {
    scrubbed::<{ stack::OP }, _>(|| Context::unscrubbed(key, data).verify_unscrubbed(tag))
}

#[cfg(test)]
mod tests;
