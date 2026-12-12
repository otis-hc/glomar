//! AES-GCM keys for TLS records, as in `aws-lc-rs`: sealing refuses a nonce
//! whose record sequence number does not increase, so a nonce can never
//! repeat under the key.
//!
//! TLS 1.2 nonces end in the sequence number, the explicit nonce (RFC 5288
//! §3). TLS 1.3 nonces are `IV ^ sequence number` (RFC 8446 §5.3); the first
//! seal, at sequence number 0, reveals the IV's low eight bytes.

use super::{AES_128_GCM, AES_256_GCM, Aad, Algorithm, NONCE_LEN, Nonce, Tag, UnboundKey};
use crate::error::Unspecified;
use crate::platform::stack::{self, scrubbed};
use core::fmt;
use core::ops::RangeFrom;

/// The TLS version of a record key.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum TlsProtocolId {
    /// TLS 1.2 (RFC 5246).
    TLS12,
    /// TLS 1.3 (RFC 8446).
    TLS13,
}

/// An AES-128-GCM or AES-256-GCM key for `algorithm`.
fn record_key(algorithm: &'static Algorithm, key_bytes: &[u8]) -> Result<UnboundKey, Unspecified> {
    if algorithm != &AES_128_GCM && algorithm != &AES_256_GCM {
        return Err(Unspecified);
    }
    UnboundKey::new(algorithm, key_bytes)
}

/// A key for sealing TLS records with AES-128-GCM or AES-256-GCM. Each
/// nonce's sequence number must exceed the last one's.
pub struct TlsRecordSealingKey {
    key: UnboundKey,
    protocol: TlsProtocolId,
    /// The lowest sequence number the next seal may use.
    next: u64,
    /// TLS 1.3's IV, low eight bytes, once the first seal reveals it.
    mask: Option<u64>,
}

impl TlsRecordSealingKey {
    /// A key for `algorithm`, which must be [`AES_128_GCM`] or
    /// [`AES_256_GCM`].
    ///
    /// # Errors
    ///
    /// [`Unspecified`] for another algorithm or a wrong key length.
    pub fn new(
        algorithm: &'static Algorithm,
        protocol: TlsProtocolId,
        key_bytes: &[u8],
    ) -> Result<Self, Unspecified> {
        scrubbed::<{ stack::SMALL_KEY }, _>(|| {
            Ok(Self {
                key: record_key(algorithm, key_bytes)?,
                protocol,
                next: 0,
                mask: None,
            })
        })
    }

    /// Takes `nonce`'s sequence number if it is above every one before;
    /// a failed seal still uses it up.
    fn advance(&mut self, nonce: &Nonce) -> Result<(), Unspecified> {
        let nonce: &[u8; NONCE_LEN] = nonce.as_ref().try_into().map_err(|_| Unspecified)?;
        let (_, low) = nonce.split_last_chunk::<8>().ok_or(Unspecified)?;
        let low = u64::from_be_bytes(*low);
        let sequence = match self.protocol {
            TlsProtocolId::TLS12 => low,
            TlsProtocolId::TLS13 => low ^ *self.mask.get_or_insert(low),
        };
        if sequence == u64::MAX || sequence < self.next {
            return Err(Unspecified);
        }
        self.next = sequence.wrapping_add(1);
        Ok(())
    }

    /// Encrypts `in_out` in place and appends the tag.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the sequence number does not increase or `in_out`
    /// is too long.
    pub fn seal_in_place_append_tag<A, InOut>(
        &mut self,
        nonce: Nonce,
        aad: Aad<A>,
        in_out: &mut InOut,
    ) -> Result<(), Unspecified>
    where
        A: AsRef<[u8]>,
        InOut: AsMut<[u8]> + for<'in_out> Extend<&'in_out u8>,
    {
        self.advance(&nonce)?;
        self.key.seal_append(
            nonce.into_inner().as_ref(),
            aad.into_inner().as_ref(),
            in_out,
        )
    }

    /// Encrypts `in_out` in place and returns the tag.
    ///
    /// # Errors
    ///
    /// As [`Self::seal_in_place_append_tag`].
    pub fn seal_in_place_separate_tag<A: AsRef<[u8]>>(
        &mut self,
        nonce: Nonce,
        aad: Aad<A>,
        in_out: &mut [u8],
    ) -> Result<Tag, Unspecified> {
        self.advance(&nonce)?;
        self.key.seal(
            nonce.into_inner().as_ref(),
            aad.into_inner().as_ref(),
            in_out,
        )
    }

    /// As [`LessSafeKey::seal_out_of_place_scatter`]: `extra_in` is TLS
    /// 1.3's inner content type, for example. Mislengthed buffers fail
    /// before the sequence number is taken.
    ///
    /// [`LessSafeKey::seal_out_of_place_scatter`]: super::LessSafeKey::seal_out_of_place_scatter
    ///
    /// # Errors
    ///
    /// As [`Self::seal_in_place_append_tag`], or if the buffer lengths do not
    /// fit.
    pub fn seal_out_of_place_scatter<A: AsRef<[u8]>>(
        &mut self,
        nonce: Nonce,
        aad: Aad<A>,
        in_plaintext: &[u8],
        out_ciphertext: &mut [u8],
        extra_in: &[u8],
        extra_out_and_tag: &mut [u8],
    ) -> Result<(), Unspecified> {
        if !self.key.scatter_fits(
            in_plaintext.len(),
            out_ciphertext.len(),
            extra_in.len(),
            extra_out_and_tag.len(),
        ) {
            return Err(Unspecified);
        }
        self.advance(&nonce)?;
        self.key.seal_out_of_place_scatter(
            nonce.into_inner().as_ref(),
            aad.into_inner().as_ref(),
            in_plaintext,
            out_ciphertext,
            extra_in,
            extra_out_and_tag,
        )
    }

    /// The key's algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> &'static Algorithm {
        self.key.algorithm
    }

    /// The key's TLS version.
    #[must_use]
    pub const fn tls_protocol_id(&self) -> TlsProtocolId {
        self.protocol
    }
}

impl fmt::Debug for TlsRecordSealingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsRecordSealingKey")
            .field("algorithm", self.key.algorithm)
            .field("protocol", &self.protocol)
            .finish_non_exhaustive()
    }
}

/// A key for opening TLS records with AES-128-GCM or AES-256-GCM.
pub struct TlsRecordOpeningKey {
    key: UnboundKey,
    protocol: TlsProtocolId,
}

impl TlsRecordOpeningKey {
    /// As [`TlsRecordSealingKey::new`].
    ///
    /// # Errors
    ///
    /// [`Unspecified`] for another algorithm or a wrong key length.
    pub fn new(
        algorithm: &'static Algorithm,
        protocol: TlsProtocolId,
        key_bytes: &[u8],
    ) -> Result<Self, Unspecified> {
        scrubbed::<{ stack::SMALL_KEY }, _>(|| {
            Ok(Self {
                key: record_key(algorithm, key_bytes)?,
                protocol,
            })
        })
    }

    /// Authenticates and decrypts `in_out` (ciphertext then tag) in place.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if authentication fails; `in_out` is then zeroed.
    pub fn open_in_place<'in_out, A: AsRef<[u8]>>(
        &self,
        nonce: Nonce,
        aad: Aad<A>,
        in_out: &'in_out mut [u8],
    ) -> Result<&'in_out mut [u8], Unspecified> {
        self.open_within(nonce, aad, in_out, 0..)
    }

    /// As [`LessSafeKey::open_within`](super::LessSafeKey::open_within).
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

    /// The key's algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> &'static Algorithm {
        self.key.algorithm
    }

    /// The key's TLS version.
    #[must_use]
    pub const fn tls_protocol_id(&self) -> TlsProtocolId {
        self.protocol
    }
}

impl fmt::Debug for TlsRecordOpeningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsRecordOpeningKey")
            .field("algorithm", self.key.algorithm)
            .field("protocol", &self.protocol)
            .finish_non_exhaustive()
    }
}
