//! `chacha20-poly1305@openssh.com` (OpenSSH `PROTOCOL.chacha20poly1305`).
//!
//! The key is two `ChaCha20` keys: the first encrypts the payload and keys
//! Poly1305, the second encrypts the 4-byte packet length on its own, so a
//! receiver can read the length before the whole packet arrives. The tag
//! covers the encrypted length and payload.
//!
//! # Example
//!
//! ```
//! use glomar::aead::chacha20_poly1305_openssh::{OpeningKey, SealingKey, TAG_LEN};
//!
//! let key = [0x42; 64];
//! let mut packet = *b"\x00\x00\x00\x0chello, world";
//! let mut tag = [0; TAG_LEN];
//! SealingKey::new(&key).seal_in_place(7, &mut packet, &mut tag);
//!
//! let opening = OpeningKey::new(&key);
//! let length = opening.decrypt_packet_length(7, packet[..4].try_into().unwrap());
//! assert_eq!(u32::from_be_bytes(length), 12);
//! assert_eq!(opening.open_in_place(7, &mut packet, &tag)?, b"hello, world");
//! # Ok::<(), glomar::error::Unspecified>(())
//! ```

use crate::block::xor_into;
use crate::chacha::{self, NONCE_LEN};
use crate::error::Unspecified;
use crate::platform::stack::{self, scrubbed};
use crate::platform::{ct, zeroize::overwrite};
use crate::poly1305::{self, Poly1305};
use core::fmt;

/// The key length in bytes: two `ChaCha20` keys.
pub const KEY_LEN: usize = chacha::KEY_LEN * 2;

/// The length of the encrypted packet length field, in bytes.
pub const PACKET_LENGTH_LEN: usize = 4;

/// The tag length in bytes.
pub const TAG_LEN: usize = poly1305::TAG_LEN;

/// A key for sealing packets.
pub struct SealingKey {
    key: Key,
}

impl SealingKey {
    /// A key from its 64 bytes.
    #[must_use]
    pub fn new(key_material: &[u8; KEY_LEN]) -> Self {
        scrubbed::<{ stack::KEY }, _>(|| Self {
            key: Key::new(key_material),
        })
    }

    /// Encrypts the packet `plaintext_in_ciphertext_out`, its length field
    /// first, and writes its tag to `tag_out`.
    ///
    /// A packet shorter than [`PACKET_LENGTH_LEN`], or longer than
    /// `ChaCha20`'s `2^32 - 1` blocks, is zeroed along with `tag_out`,
    /// where `ring` panics.
    pub fn seal_in_place(
        &self,
        sequence_number: u32,
        plaintext_in_ciphertext_out: &mut [u8],
        tag_out: &mut [u8; TAG_LEN],
    ) {
        scrubbed::<{ stack::OP }, _>(|| {
            let _dit = crate::platform::dit::enable();
            let nonce = nonce(sequence_number);
            let sealed = plaintext_in_ciphertext_out
                .split_first_chunk_mut::<PACKET_LENGTH_LEN>()
                .and_then(|(length, payload)| {
                    self.key.crypt(&nonce, payload).ok()?;
                    xor_into(length, &self.key.length_mask(&nonce));
                    Some(())
                });
            if sealed.is_some() {
                *tag_out = self.key.tag(&nonce, plaintext_in_ciphertext_out);
            } else {
                plaintext_in_ciphertext_out.fill(0);
                tag_out.fill(0);
            }
        });
    }
}

/// A key for opening packets.
pub struct OpeningKey {
    key: Key,
}

impl OpeningKey {
    /// A key from its 64 bytes.
    #[must_use]
    pub fn new(key_material: &[u8; KEY_LEN]) -> Self {
        scrubbed::<{ stack::KEY }, _>(|| Self {
            key: Key::new(key_material),
        })
    }

    /// Decrypts a packet's length field, before the packet is
    /// authenticated: check it against the protocol's limits.
    #[must_use]
    pub fn decrypt_packet_length(
        &self,
        sequence_number: u32,
        encrypted_packet_length: [u8; PACKET_LENGTH_LEN],
    ) -> [u8; PACKET_LENGTH_LEN] {
        scrubbed::<{ stack::SMALL_OP }, _>(|| {
            let _dit = crate::platform::dit::enable();
            let mut length = encrypted_packet_length;
            xor_into(&mut length, &self.key.length_mask(&nonce(sequence_number)));
            length
        })
    }

    /// Authenticates the packet `ciphertext_in_plaintext_out` against
    /// `tag` and decrypts it in place, returning the payload after the
    /// length field.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the packet is shorter than [`PACKET_LENGTH_LEN`],
    /// too long for `ChaCha20`, or not authentic; it is then left unchanged.
    pub fn open_in_place<'a>(
        &self,
        sequence_number: u32,
        ciphertext_in_plaintext_out: &'a mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<&'a [u8], Unspecified> {
        scrubbed::<{ stack::OP }, _>(|| {
            let _dit = crate::platform::dit::enable();
            let nonce = nonce(sequence_number);
            let mut expected = self.key.tag(&nonce, ciphertext_in_plaintext_out);
            let authentic = ct::bytes_equal(&expected, tag).declassify();
            overwrite(&mut expected, [0; TAG_LEN]);
            let (_, payload) = ciphertext_in_plaintext_out
                .split_first_chunk_mut::<PACKET_LENGTH_LEN>()
                .filter(|_| authentic)
                .ok_or(Unspecified)?;
            self.key.crypt(&nonce, payload)?;
            Ok(&*payload)
        })
    }
}

/// `K_2`, the first half of the key material, and `K_1`, the second.
/// Wiped on drop (best effort).
struct Key {
    main: [u8; chacha::KEY_LEN],
    header: [u8; chacha::KEY_LEN],
}

impl Key {
    fn new(key_material: &[u8; KEY_LEN]) -> Self {
        let (main, header) = key_material.split_at(chacha::KEY_LEN);
        Self {
            main: main.try_into().unwrap_or_default(),
            header: header.try_into().unwrap_or_default(),
        }
    }

    /// `K_2`'s keystream from block 1 over `payload`.
    fn crypt(&self, nonce: &[u8; NONCE_LEN], payload: &mut [u8]) -> Result<(), Unspecified> {
        chacha::checked_apply(chacha::state(&self.main, 1, nonce), payload)
    }

    /// `K_1`'s keystream block 0, which encrypts the length field.
    fn length_mask(&self, nonce: &[u8; NONCE_LEN]) -> [u8; PACKET_LENGTH_LEN] {
        first_bytes(&self.header, nonce)
    }

    /// Poly1305 over `packet`, keyed by `K_2`'s keystream block 0.
    fn tag(&self, nonce: &[u8; NONCE_LEN], packet: &[u8]) -> [u8; TAG_LEN] {
        let mut poly_key = first_bytes(&self.main, nonce);
        let mut mac = Poly1305::new(&poly_key);
        overwrite(&mut poly_key, [0; poly1305::KEY_LEN]);
        mac.update(packet);
        mac.finish()
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        overwrite(&mut self.main, [0; chacha::KEY_LEN]);
        overwrite(&mut self.header, [0; chacha::KEY_LEN]);
    }
}

/// The start of `key`'s keystream block 0.
fn first_bytes<const N: usize>(key: &[u8; chacha::KEY_LEN], nonce: &[u8; NONCE_LEN]) -> [u8; N] {
    let mut state = chacha::state(key, 0, nonce);
    let mut block = chacha::block(&state);
    overwrite(&mut state, [0; 16]);
    let out = block.first_chunk().copied().unwrap_or([0; N]);
    overwrite(&mut block, [0; chacha::BLOCK_LEN]);
    out
}

/// The sequence number as OpenSSH's 64-bit big-endian nonce, after a zero
/// high counter word.
const fn nonce(sequence_number: u32) -> [u8; NONCE_LEN] {
    let mut nonce = [0; NONCE_LEN];
    if let Some(tail) = nonce.last_chunk_mut::<4>() {
        *tail = sequence_number.to_be_bytes();
    }
    nonce
}

impl fmt::Debug for SealingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealingKey").finish_non_exhaustive()
    }
}

impl fmt::Debug for OpeningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpeningKey").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
