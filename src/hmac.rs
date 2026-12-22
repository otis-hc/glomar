//! HMAC (RFC 2104, FIPS 198-1), including over SHA-3.
//!
//! # Example
//!
//! ```
//! use glomar::{hmac, rand};
//!
//! let rng = rand::SystemRandom::new();
//! let key = hmac::Key::generate(hmac::HMAC_SHA256, &rng)?;
//! let tag = hmac::sign(&key, b"hello");
//! hmac::verify(&key, b"hello", tag.as_ref())?;
//! # Ok::<(), glomar::error::Unspecified>(())
//! ```

use crate::digest::{self, Digest};
use crate::error::Unspecified;
use crate::hkdf;
use crate::platform::stack::{self, scrubbed};
use crate::platform::{ct, zeroize::Zeroize};
use crate::rand::SecureRandom;
use core::fmt;

/// An HMAC algorithm: HMAC over one hash function.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Algorithm(&'static digest::Algorithm);

impl Algorithm {
    pub(crate) const fn new(digest: &'static digest::Algorithm) -> Self {
        Self(digest)
    }

    /// The underlying hash function.
    #[must_use]
    pub const fn digest_algorithm(&self) -> &'static digest::Algorithm {
        self.0
    }

    /// The tag length in bytes: the hash's output length.
    #[must_use]
    pub const fn tag_len(&self) -> usize {
        self.0.output_len()
    }
}

impl fmt::Debug for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Algorithm").field(self.0).finish()
    }
}

/// HMAC-MD5 (RFC 2104), for legacy protocols only. Not in `ring` or
/// `aws-lc-rs`.
///
/// # Security
///
/// **Legacy.** RFC 6151 found no practical attack on HMAC-MD5, which
/// needs no collision resistance, but MD5 itself is broken and no new
/// protocol should use it. Prefer [`HMAC_SHA256`].
pub static HMAC_MD5_FOR_LEGACY_USE_ONLY: Algorithm = Algorithm(&digest::MD5_FOR_LEGACY_USE_ONLY);
/// HMAC-RIPEMD-160 (RFC 2286), for legacy protocols only. Not in `ring` or
/// `aws-lc-rs`.
///
/// # Security
///
/// **Legacy.** See [`digest::RIPEMD160`]; prefer [`HMAC_SHA256`].
pub static HMAC_RIPEMD160: Algorithm = Algorithm(&digest::RIPEMD160);
/// HMAC-SHA-1, for legacy protocols only. HMAC does not need collision
/// resistance, so it is not broken the way SHA-1 is.
pub static HMAC_SHA1_FOR_LEGACY_USE_ONLY: Algorithm = Algorithm(&digest::SHA1_FOR_LEGACY_USE_ONLY);
/// HMAC-SHA-224.
pub static HMAC_SHA224: Algorithm = Algorithm(&digest::SHA224);
/// HMAC-SHA-256.
pub static HMAC_SHA256: Algorithm = Algorithm(&digest::SHA256);
/// HMAC-SHA-384.
pub static HMAC_SHA384: Algorithm = Algorithm(&digest::SHA384);
/// HMAC-SHA-512.
pub static HMAC_SHA512: Algorithm = Algorithm(&digest::SHA512);
/// HMAC-SHA-512/224 (FIPS 198-1). Not in `ring` or `aws-lc-rs`.
pub static HMAC_SHA512_224: Algorithm = Algorithm(&digest::SHA512_224);
/// HMAC-SHA-512/256 (FIPS 198-1). Not in `ring` or `aws-lc-rs`.
pub static HMAC_SHA512_256: Algorithm = Algorithm(&digest::SHA512_256);
/// HMAC-SHA3-224, with the hash's rate as its block (FIPS 202 §7, SP
/// 800-107). Not in `ring` or `aws-lc-rs`.
pub static HMAC_SHA3_224: Algorithm = Algorithm(&digest::SHA3_224);
/// HMAC-SHA3-256. Not in `ring` or `aws-lc-rs`.
pub static HMAC_SHA3_256: Algorithm = Algorithm(&digest::SHA3_256);
/// HMAC-SHA3-384. Not in `ring` or `aws-lc-rs`.
pub static HMAC_SHA3_384: Algorithm = Algorithm(&digest::SHA3_384);
/// HMAC-SHA3-512. Not in `ring` or `aws-lc-rs`.
pub static HMAC_SHA3_512: Algorithm = Algorithm(&digest::SHA3_512);
/// HMAC-SM3 (GB/T 32905-2016's hash in RFC 2104), as RFC 8998's TLS 1.3
/// suites use it. Not in `ring` or `aws-lc-rs`.
pub static HMAC_SM3: Algorithm = Algorithm(&digest::SM3);
/// HMAC-Streebog-256, `HMAC_GOSTR3411_2012_256` (R 50.1.113-2016, RFC 7836
/// §4.1.1). Not in `ring` or `aws-lc-rs`.
pub static HMAC_STREEBOG_256: Algorithm = Algorithm(&digest::STREEBOG_256);
/// HMAC-Streebog-512, `HMAC_GOSTR3411_2012_512` (R 50.1.113-2016, RFC 7836
/// §4.1.2). Not in `ring` or `aws-lc-rs`.
pub static HMAC_STREEBOG_512: Algorithm = Algorithm(&digest::STREEBOG_512);
/// HMAC over Ascon-Hash256 (SP 800-232). Not in `ring` or `aws-lc-rs`.
///
/// Its block is the 8-byte rate, as in `RustCrypto`'s `SimpleHmac`, so keys
/// longer than 8 bytes are hashed first. It serves the `ASCONHASH256` TLS
/// suites, but no standard fixes the block, so no other implementation is
/// known to agree.
pub static HMAC_ASCON_HASH256: Algorithm = Algorithm(&digest::ASCON_HASH256);

/// Renamed to [`Tag`].
#[deprecated(since = "0.1.0", note = "renamed to `Tag`")]
pub type Signature = Tag;
/// Renamed to [`Context`].
#[deprecated(since = "0.1.0", note = "renamed to `Context`")]
pub type SigningContext = Context;
/// Renamed to [`Key`].
#[deprecated(since = "0.1.0", note = "renamed to `Key`")]
pub type SigningKey = Key;
/// Merged into [`Key`].
#[deprecated(since = "0.1.0", note = "merged into `Key`")]
pub type VerificationKey = Key;

/// An HMAC tag. Its `Debug` omits the value, which callers may use as a
/// key (a PRF output).
#[derive(Clone, Copy)]
pub struct Tag(Digest);

impl fmt::Debug for Tag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tag")
            .field("algorithm", self.0.algorithm())
            .finish_non_exhaustive()
    }
}

impl Zeroize for Tag {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl AsRef<[u8]> for Tag {
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

/// A key, held as the hash states after absorbing `K ^ ipad` and
/// `K ^ opad`. Wiped on drop (best effort), as those states are.
#[derive(Clone)]
pub struct Key {
    inner: digest::Context,
    outer: digest::Context,
}

impl Key {
    /// A key for `algorithm` from `key_value`, of any length. Keys longer
    /// than the hash's block are hashed first (RFC 2104 §2); keys shorter
    /// than its output weaken the MAC (§3).
    #[must_use]
    pub fn new(algorithm: Algorithm, key_value: &[u8]) -> Self {
        scrubbed::<{ stack::SMALL_KEY }, _>(|| Self::unscrubbed(algorithm, key_value))
    }

    /// [`Self::new`], for callers already in [`scrubbed`].
    pub(crate) fn unscrubbed(algorithm: Algorithm, key_value: &[u8]) -> Self {
        let _dit = crate::platform::dit::enable();
        let digest = algorithm.0;
        let mut hashed =
            (key_value.len() > digest.block_len()).then(|| digest::digest(digest, key_value));
        let key = hashed.as_ref().map_or(key_value, AsRef::as_ref);
        let mut padded = [0; digest::MAX_BLOCK_LEN];
        let padded = padded.get_mut(..digest.block_len()).unwrap_or_default();
        padded.iter_mut().zip(key).for_each(|(p, &k)| *p = k);

        for p in padded.iter_mut() {
            *p ^= 0x36;
        }
        let mut inner = digest::Context::new(digest);
        inner.update(padded);
        for p in padded.iter_mut() {
            *p ^= 0x36 ^ 0x5c;
        }
        let mut outer = digest::Context::new(digest);
        outer.update(padded);

        padded.zeroize();
        if let Some(h) = &mut hashed {
            h.zeroize();
        }
        Self { inner, outer }
    }

    /// A random key as long as `algorithm`'s output.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `rng` fails.
    pub fn generate(algorithm: Algorithm, rng: &dyn SecureRandom) -> Result<Self, Unspecified> {
        scrubbed::<{ stack::SMALL_KEY }, _>(|| {
            let mut bytes = [0; digest::MAX_OUTPUT_LEN];
            let bytes = bytes
                .get_mut(..algorithm.0.output_len())
                .unwrap_or_default();
            let key = rng.fill(bytes).map(|()| Self::unscrubbed(algorithm, bytes));
            bytes.zeroize();
            key
        })
    }

    /// The algorithm of this key.
    #[must_use]
    pub const fn algorithm(&self) -> Algorithm {
        Algorithm(self.inner.algorithm())
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Key")
            .field("algorithm", self.inner.algorithm())
            .finish_non_exhaustive()
    }
}

impl hkdf::KeyType for Algorithm {
    fn len(&self) -> usize {
        self.0.output_len()
    }
}

impl From<hkdf::Okm<'_, Algorithm>> for Key {
    fn from(okm: hkdf::Okm<'_, Algorithm>) -> Self {
        scrubbed::<{ stack::KEY }, _>(|| {
            let algorithm = *okm.len();
            let mut bytes = [0; digest::MAX_OUTPUT_LEN];
            let bytes = bytes
                .get_mut(..algorithm.0.output_len())
                .unwrap_or_default();
            okm.fill_exact(bytes);
            let key = Self::unscrubbed(algorithm, bytes);
            bytes.zeroize();
            key
        })
    }
}

/// An in-progress HMAC computation.
#[derive(Clone)]
pub struct Context {
    inner: digest::Context,
    outer: digest::Context,
}

impl Context {
    /// Starts an HMAC computation with `signing_key`.
    #[must_use]
    pub fn with_key(signing_key: &Key) -> Self {
        scrubbed::<{ stack::SMALL_OP }, _>(|| Self::start(signing_key))
    }

    /// Appends `data` to the message.
    pub fn update(&mut self, data: &[u8]) {
        scrubbed::<{ stack::SMALL_OP }, _>(|| self.absorb(data));
    }

    /// Finishes the computation: `H(K ^ opad || H(K ^ ipad || message))`.
    #[must_use]
    pub fn sign(self) -> Tag {
        scrubbed::<{ stack::OP }, _>(|| self.finish())
    }

    /// [`Self::with_key`], for callers already in [`scrubbed`]; so are
    /// [`Self::absorb`] and [`Self::finish`].
    pub(crate) fn start(signing_key: &Key) -> Self {
        Self {
            inner: signing_key.inner.clone(),
            outer: signing_key.outer.clone(),
        }
    }

    pub(crate) fn absorb(&mut self, data: &[u8]) {
        let _dit = crate::platform::dit::enable();
        self.inner.update(data);
    }

    pub(crate) fn finish(self) -> Tag {
        let _dit = crate::platform::dit::enable();
        let mut inner = self.inner.digest_with(&[]);
        let tag = Tag(self.outer.digest_with(inner.as_ref()));
        inner.zeroize();
        tag
    }
}

impl fmt::Debug for Context {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Context")
            .field("algorithm", self.inner.algorithm())
            .finish_non_exhaustive()
    }
}

/// The tag of `data` under `key`.
#[must_use]
pub fn sign(key: &Key, data: &[u8]) -> Tag {
    scrubbed::<{ stack::OP }, _>(|| tag(key, data))
}

/// [`sign`], for callers already in [`scrubbed`].
pub(crate) fn tag(key: &Key, data: &[u8]) -> Tag {
    let _dit = crate::platform::dit::enable();
    let mut inner = key.inner.digest_with(data);
    let tag = Tag(key.outer.digest_with(inner.as_ref()));
    inner.zeroize();
    tag
}

/// Writes the tag of `data` under `key` to the start of `output`, returning
/// that prefix.
///
/// # Errors
///
/// [`Unspecified`] if `output` is shorter than the tag.
pub fn sign_to_buffer<'out>(
    key: &Key,
    data: &[u8],
    output: &'out mut [u8],
) -> Result<&'out mut [u8], Unspecified> {
    let out = output
        .get_mut(..key.algorithm().tag_len())
        .ok_or(Unspecified)?;
    scrubbed::<{ stack::OP }, _>(|| {
        let mut tag = tag(key, data);
        out.iter_mut().zip(tag.as_ref()).for_each(|(o, &t)| *o = t);
        tag.zeroize();
    });
    Ok(out)
}

/// Checks `tag` against the tag of `data` under `key`, in constant time.
///
/// # Errors
///
/// [`Unspecified`] if `tag` is not the full, correct tag.
pub fn verify(key: &Key, data: &[u8], tag: &[u8]) -> Result<(), Unspecified> {
    scrubbed::<{ stack::OP }, _>(|| {
        let mut expected = self::tag(key, data);
        let ok = ct::bytes_equal(expected.as_ref(), tag);
        expected.zeroize();
        if ok.declassify() {
            Ok(())
        } else {
            Err(Unspecified)
        }
    })
}

#[cfg(test)]
mod tests;
