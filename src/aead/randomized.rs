//! [`RandomizedNonceKey`]: the key draws every nonce itself, so a caller
//! cannot repeat one. API-compatible with `aws_lc_rs::aead::RandomizedNonceKey`.

use super::limits::RandomNonces;
use super::{Aad, Algorithm, MAX_NONCE_LEN, Nonce, Tag, UnboundKey};
use crate::error::Unspecified;
use crate::platform::stack::{self, scrubbed};
use core::fmt;
use core::ops::RangeFrom;

/// An AEAD key that seals under fresh random nonces, returning each for
/// the opener.
///
/// Nonces are [`Algorithm::nonce_len`] bytes. Under 16 bytes, at most
/// `2^32` seals per key (SP 800-38D §8.3), on top of the algorithm's own
/// usage limits.
///
/// # Example
///
/// ```
/// use glomar::aead::{self, Aad, RandomizedNonceKey};
///
/// let key = RandomizedNonceKey::new(&aead::AES_256_GCM, &[0x42; 32])?;
/// let mut in_out = b"hello, world".to_vec();
/// let nonce = key.seal_in_place_append_tag(Aad::empty(), &mut in_out)?;
/// assert_eq!(key.open_in_place(nonce, Aad::empty(), &mut in_out)?, b"hello, world");
/// # Ok::<(), glomar::error::Unspecified>(())
/// ```
pub struct RandomizedNonceKey {
    key: UnboundKey,
    nonces: RandomNonces,
}

impl RandomizedNonceKey {
    /// A key for `algorithm`.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `key_bytes` is not `algorithm.key_len()` bytes,
    /// or `algorithm`'s nonces are under 96 bits, too short to pick at
    /// random (SP 800-38D §8.2.2).
    pub fn new(algorithm: &'static Algorithm, key_bytes: &[u8]) -> Result<Self, Unspecified> {
        if algorithm.nonce_len < super::NONCE_LEN {
            return Err(Unspecified);
        }
        scrubbed::<{ stack::SMALL_KEY }, _>(|| {
            Ok(Self {
                key: UnboundKey::new(algorithm, key_bytes)?,
                nonces: RandomNonces::new(),
            })
        })
    }

    /// The algorithm of this key.
    #[must_use]
    pub const fn algorithm(&self) -> &'static Algorithm {
        self.key.algorithm
    }

    fn nonce(&self) -> Result<Nonce, Unspecified> {
        let len = self.key.algorithm.nonce_len;
        if !self.nonces.take(len) {
            return Err(Unspecified);
        }
        let mut bytes = [0; MAX_NONCE_LEN];
        let random = bytes.get_mut(..len).ok_or(Unspecified)?;
        crate::rand::fill_public(random)?;
        // MGM's nonces are a bit short of a block.
        if let (super::Id::KuznyechikMgm, [first, ..]) = (self.key.algorithm.id, &mut *random) {
            *first &= 0x7f;
        }
        Nonce::try_assume_unique_for_key(random)
    }

    /// Encrypts `in_out` in place under a fresh nonce, appends the tag, and
    /// returns the nonce.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the random number generator fails, `in_out` is
    /// too long, or the key's limits are spent.
    pub fn seal_in_place_append_tag<A, InOut>(
        &self,
        aad: Aad<A>,
        in_out: &mut InOut,
    ) -> Result<Nonce, Unspecified>
    where
        A: AsRef<[u8]>,
        InOut: AsMut<[u8]> + for<'in_out> Extend<&'in_out u8>,
    {
        let nonce = self.nonce()?;
        self.key
            .seal_append(nonce.as_ref(), aad.into_inner().as_ref(), in_out)?;
        Ok(nonce)
    }

    /// As [`Self::seal_in_place_append_tag`], returning the tag separately.
    ///
    /// # Errors
    ///
    /// As [`Self::seal_in_place_append_tag`].
    pub fn seal_in_place_separate_tag<A: AsRef<[u8]>>(
        &self,
        aad: Aad<A>,
        in_out: &mut [u8],
    ) -> Result<(Nonce, Tag), Unspecified> {
        let nonce = self.nonce()?;
        let tag = self
            .key
            .seal(nonce.as_ref(), aad.into_inner().as_ref(), in_out)?;
        Ok((nonce, tag))
    }

    /// Authenticates and decrypts `in_out` (ciphertext then tag) in place.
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

    /// As [`super::LessSafeKey::open_within`].
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if authentication fails or the range is too short.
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
}

impl fmt::Debug for RandomizedNonceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RandomizedNonceKey")
            .field("algorithm", self.key.algorithm)
            .finish_non_exhaustive()
    }
}
