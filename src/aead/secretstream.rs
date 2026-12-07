//! libsodium's `crypto_secretstream_xchacha20poly1305`, for data too large
//! to hold at once, such as a file.
//!
//! A stream of chunks under one key, each an AEAD message that also
//! authenticates its place in the stream, with no nonces to manage.
//!
//! The sender draws a random [`HEADER_LEN`]-byte header, sends it first and
//! then each chunk, [`OVERHEAD`] bytes longer than its message. Chunks open
//! only in the order they were sealed; each carries a [`MessageTag`], and
//! the last must be [`MessageTag::Final`], or the stream was cut short.
//! Both ends refuse further chunks after it.
//!
//! The wire format matches libsodium's, including its padding before the
//! lengths, which is `mlen mod 16` zero bytes rather than up to the next
//! block.
//!
//! # Example
//!
//! ```
//! use glomar::aead::Aad;
//! use glomar::aead::secretstream::{MessageTag, OpeningStream, SealingStream};
//!
//! let key = [0x42; 32];
//! let (mut sealing, header) = SealingStream::new(&key)?;
//! let mut first = b"hello, ".to_vec();
//! let mut last = b"world".to_vec();
//! sealing.seal_in_place_append_tag(MessageTag::Message, Aad::empty(), &mut first)?;
//! sealing.seal_in_place_append_tag(MessageTag::Final, Aad::empty(), &mut last)?;
//!
//! let mut opening = OpeningStream::new(&key, &header)?;
//! let (tag, message) = opening.open_in_place(Aad::empty(), &mut first)?;
//! assert_eq!((tag, &*message), (MessageTag::Message, &b"hello, "[..]));
//! let (tag, message) = opening.open_in_place(Aad::empty(), &mut last)?;
//! assert_eq!((tag, &*message), (MessageTag::Final, &b"world"[..]));
//! # Ok::<(), glomar::error::Unspecified>(())
//! ```

use super::Aad;
use crate::chacha::{self, NONCE_LEN};
use crate::error::Unspecified;
use crate::platform::stack::{self, scrubbed};
use crate::platform::{ct, zeroize::overwrite};
use crate::poly1305::{self, Poly1305};
use core::fmt;

/// The key length in bytes.
pub const KEY_LEN: usize = chacha::KEY_LEN;

/// The header length in bytes.
pub const HEADER_LEN: usize = chacha::XNONCE_LEN;

/// How much longer a chunk is than its message: the encrypted tag byte
/// first, then the Poly1305 tag last.
pub const OVERHEAD: usize = 1 + poly1305::TAG_LEN;

/// The longest message in one chunk, in bytes: the keystream from block 2
/// to the end of the 32-bit counter, `64 * (2^32 - 2)`.
pub const MAX_MESSAGE_LEN: u64 = 274_877_906_816;

/// What a chunk says about its place in the stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageTag {
    /// An ordinary chunk.
    Message,
    /// The end of a set of chunks, such as a record, within the stream.
    Push,
    /// An ordinary chunk after which both ends derive a new key.
    Rekey,
    /// The last chunk.
    Final,
}

impl MessageTag {
    const fn byte(self) -> u8 {
        match self {
            Self::Message => 0,
            Self::Push => 1,
            Self::Rekey => 2,
            Self::Final => 3,
        }
    }

    const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::Message),
            1 => Some(Self::Push),
            2 => Some(Self::Rekey),
            3 => Some(Self::Final),
            _ => None,
        }
    }
}

/// The sending end of a stream.
pub struct SealingStream(State);

impl SealingStream {
    /// A stream under `key` and a fresh random header, which the receiver
    /// needs before the first chunk.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `key` is not [`KEY_LEN`] bytes or the random
    /// number generator fails.
    pub fn new(key: &[u8]) -> Result<(Self, [u8; HEADER_LEN]), Unspecified> {
        let key = <&[u8; KEY_LEN]>::try_from(key).map_err(|_| Unspecified)?;
        let mut header = [0; HEADER_LEN];
        crate::rand::fill_public(&mut header)?;
        Ok((Self::with_header(key, &header), header))
    }

    /// [`Self::new`] under `header`, for ct-audit.
    pub(crate) fn with_header(key: &[u8; KEY_LEN], header: &[u8; HEADER_LEN]) -> Self {
        scrubbed::<{ stack::OP }, _>(|| Self(State::new(key, header)))
    }

    /// Encrypts `in_out` in place into the next chunk: it moves up a byte
    /// for the encrypted `tag`, and the Poly1305 tag is appended.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the stream has ended or the message is longer than
    /// [`MAX_MESSAGE_LEN`]; `in_out` is then left as it was.
    pub fn seal_in_place_append_tag<A, InOut>(
        &mut self,
        tag: MessageTag,
        aad: Aad<A>,
        in_out: &mut InOut,
    ) -> Result<(), Unspecified>
    where
        A: AsRef<[u8]>,
        InOut: AsMut<[u8]> + for<'in_out> Extend<&'in_out u8>,
    {
        let len = in_out.as_mut().len();
        if self.0.finished || !fits(len) {
            return Err(Unspecified);
        }
        in_out.extend(&[0; OVERHEAD]);
        // Exactly `len + OVERHEAD` long, which proves `copy_within` in bounds.
        let chunk = in_out
            .as_mut()
            .get_mut(..len.checked_add(OVERHEAD).ok_or(Unspecified)?)
            .ok_or(Unspecified)?;
        chunk.copy_within(..len, 1);
        let aad = aad.into_inner();
        scrubbed::<{ stack::OP }, _>(|| self.0.seal(tag, aad.as_ref(), chunk))
    }

    /// Derives a new key, as libsodium's `rekey`: the receiver must do the
    /// same at the same point in the stream.
    pub fn rekey(&mut self) {
        scrubbed::<{ stack::OP }, _>(|| self.0.rekey());
    }
}

/// The receiving end of a stream.
pub struct OpeningStream(State);

impl OpeningStream {
    /// A stream under `key` and the sender's `header`.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `key` is not [`KEY_LEN`] bytes.
    pub fn new(key: &[u8], header: &[u8; HEADER_LEN]) -> Result<Self, Unspecified> {
        let key = <&[u8; KEY_LEN]>::try_from(key).map_err(|_| Unspecified)?;
        scrubbed::<{ stack::OP }, _>(|| Ok(Self(State::new(key, header))))
    }

    /// Authenticates the next chunk `in_out` and decrypts it in place,
    /// returning its tag and the message within it.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the stream has ended, the chunk is shorter than
    /// [`OVERHEAD`], longer than allowed, out of order, not authentic, or
    /// carries a tag libsodium does not define. `in_out` and the stream are
    /// then left as they were, so the next chunk can still open.
    pub fn open_in_place<'in_out, A: AsRef<[u8]>>(
        &mut self,
        aad: Aad<A>,
        in_out: &'in_out mut [u8],
    ) -> Result<(MessageTag, &'in_out mut [u8]), Unspecified> {
        if self.0.finished {
            return Err(Unspecified);
        }
        let aad = aad.into_inner();
        scrubbed::<{ stack::OP }, _>(|| self.0.open(aad.as_ref(), in_out))
    }

    /// Derives a new key, as [`SealingStream::rekey`].
    pub fn rekey(&mut self) {
        scrubbed::<{ stack::OP }, _>(|| self.0.rekey());
    }
}

impl fmt::Debug for SealingStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealingStream").finish_non_exhaustive()
    }
}

impl fmt::Debug for OpeningStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpeningStream").finish_non_exhaustive()
    }
}

/// The key and nonce, a little-endian 32-bit counter then 8 bytes that
/// every tag feeds. Wiped on drop (best effort).
struct State {
    key: [u8; KEY_LEN],
    nonce: [u8; NONCE_LEN],
    finished: bool,
}

const COUNTER_LEN: usize = 4;

impl State {
    fn new(key: &[u8; KEY_LEN], header: &[u8; HEADER_LEN]) -> Self {
        let _dit = crate::platform::dit::enable();
        let (subkey_nonce, inonce) = header.split_at(16);
        let mut state = Self {
            key: chacha::hchacha(key, subkey_nonce.try_into().unwrap_or(&[0; 16])),
            nonce: [0; NONCE_LEN],
            finished: false,
        };
        let (_, state_inonce) = state.nonce.split_at_mut(COUNTER_LEN);
        state_inonce.copy_from_slice(inonce);
        state.reset_counter();
        state
    }

    /// `chunk` holds the message after one spare byte and before
    /// [`poly1305::TAG_LEN`] more.
    fn seal(&mut self, tag: MessageTag, aad: &[u8], chunk: &mut [u8]) -> Result<(), Unspecified> {
        let _dit = crate::platform::dit::enable();
        let (marker, rest) = chunk.split_first_mut().ok_or(Unspecified)?;
        let (message, mac_out) = rest
            .split_last_chunk_mut::<{ poly1305::TAG_LEN }>()
            .ok_or(Unspecified)?;
        let mut keys = self.keys();
        let [poly_key, tag_block] = &mut keys;
        let [first, ..] = tag_block;
        *first ^= tag.byte();
        *marker = *first;
        chacha::checked_apply(chacha::state(&self.key, 2, &self.nonce), message)?;
        *mac_out = mac(poly_key, aad, tag_block, message);
        overwrite(&mut keys, [[0; chacha::BLOCK_LEN]; 2]);
        self.advance(tag, mac_out);
        Ok(())
    }

    fn open<'a>(
        &mut self,
        aad: &[u8],
        chunk: &'a mut [u8],
    ) -> Result<(MessageTag, &'a mut [u8]), Unspecified> {
        let _dit = crate::platform::dit::enable();
        let (marker, rest) = chunk.split_first_mut().ok_or(Unspecified)?;
        let (message, mac_in) = rest
            .split_last_chunk_mut::<{ poly1305::TAG_LEN }>()
            .ok_or(Unspecified)?;
        if !fits(message.len()) {
            return Err(Unspecified);
        }
        let mut keys = self.keys();
        let [poly_key, tag_block] = &mut keys;
        let [first, ..] = tag_block;
        let mut tag_byte = *first ^ *marker;
        *first = *marker;
        let mut expected = mac(poly_key, aad, tag_block, message);
        overwrite(&mut keys, [[0; chacha::BLOCK_LEN]; 2]);
        let authentic = ct::bytes_equal(&expected, mac_in).declassify();
        overwrite(&mut expected, [0; poly1305::TAG_LEN]);
        if !authentic {
            return Err(Unspecified);
        }
        // Authentic, so the caller gets the tag anyway.
        ct::declassify(&mut tag_byte);
        let tag = MessageTag::from_byte(tag_byte).ok_or(Unspecified)?;
        chacha::checked_apply(chacha::state(&self.key, 2, &self.nonce), message)?;
        self.advance(tag, mac_in);
        Ok((tag, message))
    }

    /// Keystream blocks 0 and 1: the Poly1305 key, then the block that
    /// encrypts the tag byte.
    fn keys(&self) -> [[u8; chacha::BLOCK_LEN]; 2] {
        let mut keys = [[0; chacha::BLOCK_LEN]; 2];
        chacha::apply_keystream(
            &mut chacha::state(&self.key, 0, &self.nonce),
            keys.as_flattened_mut(),
        );
        keys
    }

    /// Folds the chunk's MAC into the nonce and moves the counter on,
    /// rekeying where `tag` asks or the counter wraps.
    fn advance(&mut self, tag: MessageTag, mac: &[u8; poly1305::TAG_LEN]) {
        let (counter, inonce) = self.nonce.split_at_mut(COUNTER_LEN);
        crate::block::xor_into(inonce, mac);
        let next = le32(counter).wrapping_add(1);
        counter.copy_from_slice(&next.to_le_bytes());
        if matches!(tag, MessageTag::Rekey | MessageTag::Final) || next == 0 {
            self.rekey();
        }
        self.finished = tag == MessageTag::Final;
    }

    /// Encrypts the key and the nonce's last 8 bytes with their own
    /// keystream block 0, and resets the counter.
    fn rekey(&mut self) {
        let mut material = [0; KEY_LEN + 8];
        let (key, inonce) = material.split_at_mut(KEY_LEN);
        key.copy_from_slice(&self.key);
        inonce.copy_from_slice(self.nonce.get(COUNTER_LEN..).unwrap_or_default());
        chacha::apply_keystream(&mut chacha::state(&self.key, 0, &self.nonce), &mut material);
        let (key, inonce) = material.split_at(KEY_LEN);
        self.key.copy_from_slice(key);
        self.nonce
            .get_mut(COUNTER_LEN..)
            .unwrap_or_default()
            .copy_from_slice(inonce);
        overwrite(&mut material, [0; KEY_LEN + 8]);
        self.reset_counter();
    }

    const fn reset_counter(&mut self) {
        if let Some(counter) = self.nonce.first_chunk_mut::<COUNTER_LEN>() {
            *counter = 1u32.to_le_bytes();
        }
    }
}

impl Drop for State {
    fn drop(&mut self) {
        overwrite(&mut self.key, [0; KEY_LEN]);
        overwrite(&mut self.nonce, [0; NONCE_LEN]);
    }
}

/// Poly1305 under the start of `poly_key` over the padded AAD, the
/// encrypted tag block, the ciphertext, libsodium's `mlen mod 16` zeros,
/// and both lengths.
fn mac(
    poly_key: &[u8; chacha::BLOCK_LEN],
    aad: &[u8],
    tag_block: &[u8; chacha::BLOCK_LEN],
    ciphertext: &[u8],
) -> [u8; poly1305::TAG_LEN] {
    let mut mac = Poly1305::new(poly_key.first_chunk().unwrap_or(&[0; poly1305::KEY_LEN]));
    mac.update_padded(aad);
    mac.update(tag_block);
    mac.update(ciphertext);
    mac.update([0; 16].get(..ciphertext.len() & 15).unwrap_or_default());
    let len = |len: usize| u64::try_from(len).unwrap_or(u64::MAX);
    mac.update(&len(aad.len()).to_le_bytes());
    mac.update(&len(ciphertext.len()).saturating_add(64).to_le_bytes());
    mac.finish()
}

fn fits(len: usize) -> bool {
    u64::try_from(len).is_ok_and(|len| len <= MAX_MESSAGE_LEN)
}

fn le32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes.try_into().unwrap_or_default())
}

#[cfg(test)]
mod tests;
