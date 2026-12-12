//! Keys bound to a [`NonceSequence`].

use super::{Aad, Algorithm, Nonce, NonceSequence, Tag, UnboundKey};
use crate::error::Unspecified;
use crate::platform::stack::{self, scrubbed};
use core::fmt;
use core::ops::RangeFrom;

/// A key bound to a [`NonceSequence`].
pub trait BoundKey<N: NonceSequence>: fmt::Debug {
    /// Binds `key` to `nonce_sequence`.
    fn new(key: UnboundKey, nonce_sequence: N) -> Self;

    /// The algorithm of this key.
    fn algorithm(&self) -> &'static Algorithm;
}

/// A key for sealing, with nonces from a [`NonceSequence`].
pub struct SealingKey<N: NonceSequence> {
    key: UnboundKey,
    nonce_sequence: N,
}

impl<N: NonceSequence> BoundKey<N> for SealingKey<N> {
    fn new(key: UnboundKey, nonce_sequence: N) -> Self {
        scrubbed::<{ stack::SMALL_KEY }, _>(|| Self {
            key,
            nonce_sequence,
        })
    }

    fn algorithm(&self) -> &'static Algorithm {
        self.key.algorithm
    }
}

impl<N: NonceSequence> SealingKey<N> {
    /// Encrypts `in_out` in place and appends the tag.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the nonce sequence fails or `in_out` is too long.
    pub fn seal_in_place_append_tag<A, InOut>(
        &mut self,
        aad: Aad<A>,
        in_out: &mut InOut,
    ) -> Result<(), Unspecified>
    where
        A: AsRef<[u8]>,
        InOut: AsMut<[u8]> + for<'in_out> Extend<&'in_out u8>,
    {
        self.prepare_nonce()?.seal_in_place_append_tag(aad, in_out)
    }

    /// Renamed to [`Self::seal_in_place_append_tag`].
    ///
    /// # Errors
    ///
    /// As [`Self::seal_in_place_append_tag`].
    #[deprecated(since = "0.1.0", note = "renamed to `seal_in_place_append_tag`")]
    pub fn seal_in_place<A, InOut>(
        &mut self,
        aad: Aad<A>,
        in_out: &mut InOut,
    ) -> Result<(), Unspecified>
    where
        A: AsRef<[u8]>,
        InOut: AsMut<[u8]> + for<'in_out> Extend<&'in_out u8>,
    {
        self.seal_in_place_append_tag(aad, in_out)
    }

    /// Encrypts `in_out` in place and returns the tag.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the nonce sequence fails or `in_out` is too long.
    pub fn seal_in_place_separate_tag<A: AsRef<[u8]>>(
        &mut self,
        aad: Aad<A>,
        in_out: &mut [u8],
    ) -> Result<Tag, Unspecified> {
        self.prepare_nonce()?
            .seal_in_place_separate_tag(aad, in_out)
    }

    /// Takes the next nonce from the sequence now, for a seal through the
    /// result. The nonce is used up even if no seal follows. As in
    /// `aws-lc-rs`.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the nonce sequence fails.
    pub fn prepare_nonce(&mut self) -> Result<SealingKeyPreparedNonce<'_, N>, Unspecified> {
        let nonce = self.nonce_sequence.advance()?;
        Ok(SealingKeyPreparedNonce { key: self, nonce })
    }
}

impl<N: NonceSequence> fmt::Debug for SealingKey<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealingKey")
            .field("algorithm", self.key.algorithm)
            .finish_non_exhaustive()
    }
}

/// A key for opening, with nonces from a [`NonceSequence`].
pub struct OpeningKey<N: NonceSequence> {
    key: UnboundKey,
    nonce_sequence: N,
}

impl<N: NonceSequence> BoundKey<N> for OpeningKey<N> {
    fn new(key: UnboundKey, nonce_sequence: N) -> Self {
        scrubbed::<{ stack::SMALL_KEY }, _>(|| Self {
            key,
            nonce_sequence,
        })
    }

    fn algorithm(&self) -> &'static Algorithm {
        self.key.algorithm
    }
}

impl<N: NonceSequence> OpeningKey<N> {
    /// Authenticates and decrypts `in_out` (ciphertext then tag) in place.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the nonce sequence or authentication fails.
    pub fn open_in_place<'in_out, A: AsRef<[u8]>>(
        &mut self,
        aad: Aad<A>,
        in_out: &'in_out mut [u8],
    ) -> Result<&'in_out mut [u8], Unspecified> {
        self.prepare_nonce()?.open_in_place(aad, in_out)
    }

    /// As [`LessSafeKey::open_within`](super::LessSafeKey::open_within).
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the nonce sequence or authentication fails.
    pub fn open_within<'in_out, A: AsRef<[u8]>>(
        &mut self,
        aad: Aad<A>,
        in_out: &'in_out mut [u8],
        ciphertext_and_tag: RangeFrom<usize>,
    ) -> Result<&'in_out mut [u8], Unspecified> {
        self.prepare_nonce()?
            .open_within(aad, in_out, ciphertext_and_tag)
    }

    /// As [`SealingKey::prepare_nonce`], for an open.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the nonce sequence fails.
    pub fn prepare_nonce(&mut self) -> Result<OpeningKeyPreparedNonce<'_, N>, Unspecified> {
        let nonce = self.nonce_sequence.advance()?;
        Ok(OpeningKeyPreparedNonce { key: self, nonce })
    }
}

impl<N: NonceSequence> fmt::Debug for OpeningKey<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpeningKey")
            .field("algorithm", self.key.algorithm)
            .finish_non_exhaustive()
    }
}

/// A [`SealingKey`] with its next nonce already taken, so the nonce is
/// known before sealing. As in `aws-lc-rs`.
pub struct SealingKeyPreparedNonce<'a, N: NonceSequence> {
    key: &'a mut SealingKey<N>,
    nonce: Nonce,
}

impl<N: NonceSequence> SealingKeyPreparedNonce<'_, N> {
    /// The nonce the seal will use.
    #[must_use]
    pub const fn nonce(&self) -> &Nonce {
        &self.nonce
    }

    /// As [`SealingKey::seal_in_place_append_tag`].
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `in_out` is too long.
    pub fn seal_in_place_append_tag<A, InOut>(
        self,
        aad: Aad<A>,
        in_out: &mut InOut,
    ) -> Result<(), Unspecified>
    where
        A: AsRef<[u8]>,
        InOut: AsMut<[u8]> + for<'in_out> Extend<&'in_out u8>,
    {
        self.key
            .key
            .seal_append(self.nonce.as_ref(), aad.into_inner().as_ref(), in_out)
    }

    /// As [`SealingKey::seal_in_place_separate_tag`].
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `in_out` is too long.
    pub fn seal_in_place_separate_tag<A: AsRef<[u8]>>(
        self,
        aad: Aad<A>,
        in_out: &mut [u8],
    ) -> Result<Tag, Unspecified> {
        self.key
            .key
            .seal(self.nonce.as_ref(), aad.into_inner().as_ref(), in_out)
    }
}

impl<N: NonceSequence> fmt::Debug for SealingKeyPreparedNonce<'_, N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealingKeyPreparedNonce")
            .finish_non_exhaustive()
    }
}

/// An [`OpeningKey`] with its next nonce already taken. As in `aws-lc-rs`.
pub struct OpeningKeyPreparedNonce<'a, N: NonceSequence> {
    key: &'a mut OpeningKey<N>,
    nonce: Nonce,
}

impl<N: NonceSequence> OpeningKeyPreparedNonce<'_, N> {
    /// The nonce the open will use.
    #[must_use]
    pub const fn nonce(&self) -> &Nonce {
        &self.nonce
    }

    /// As [`OpeningKey::open_in_place`].
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if authentication fails; `in_out` is then zeroed.
    pub fn open_in_place<A: AsRef<[u8]>>(
        self,
        aad: Aad<A>,
        in_out: &mut [u8],
    ) -> Result<&mut [u8], Unspecified> {
        self.open_within(aad, in_out, 0..)
    }

    /// As [`OpeningKey::open_within`].
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the range is too short or authentication fails,
    /// which zeroes the plaintext area.
    pub fn open_within<A: AsRef<[u8]>>(
        self,
        aad: Aad<A>,
        in_out: &mut [u8],
        ciphertext_and_tag: RangeFrom<usize>,
    ) -> Result<&mut [u8], Unspecified> {
        self.key.key.open_within(
            self.nonce.as_ref(),
            aad.into_inner().as_ref(),
            in_out,
            ciphertext_and_tag,
        )
    }
}

impl<N: NonceSequence> fmt::Debug for OpeningKeyPreparedNonce<'_, N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpeningKeyPreparedNonce")
            .finish_non_exhaustive()
    }
}
