//! `ChaCha20-Poly1305` (RFC 8439 §2.8) and `XChaCha20-Poly1305`
//! (draft-irtf-cfrg-xchacha-03 §2), told apart by the nonce length `N`.

use super::{Aead, split_blocks, tag_matches};
use crate::block::Block;
use crate::chacha::{self, KEY_LEN, NONCE_LEN, XNONCE_LEN};
use crate::platform::ct::{self, Choice};
use crate::platform::zeroize::overwrite;
use crate::poly1305::{Poly1305, TAG_LEN};

/// A key for nonces of `N` bytes: 12 for `ChaCha20`, 24 for `XChaCha20`. Wiped
/// on drop (best effort).
pub(crate) struct Key<const N: usize>([u8; KEY_LEN]);

impl<const N: usize> Aead for Key<N> {
    const SPLITS: bool = true;

    fn new(key: &[u8], tag_len: usize) -> Option<Self> {
        let key = <[u8; KEY_LEN]>::try_from(key).ok()?;
        (tag_len == TAG_LEN).then_some(Self(key))
    }

    fn seal(&self, nonce: &[u8], aad: &[u8], in_out: &mut [u8]) -> Option<Block> {
        self.seal_split(nonce, aad, in_out, &mut [])
    }

    fn seal_split(
        &self,
        nonce: &[u8],
        aad: &[u8],
        in_out: &mut [u8],
        extra: &mut [u8],
    ) -> Option<Block> {
        let mut state = self.state(nonce)?;
        let mut mac = start(&state, aad);
        state[12] = 1;
        let len = in_out.len().saturating_add(extra.len());
        split_blocks::<{ chacha::BLOCK_LEN }>(in_out, extra, |piece| {
            chacha::apply_keystream(&mut state, piece);
            mac.update_padded(piece);
        });
        overwrite(&mut state, [0; 16]);
        Some(finish(mac, aad.len(), len))
    }

    fn open(&self, nonce: &[u8], aad: &[u8], in_out: &mut [u8], tag: &[u8]) -> Choice {
        let Some(mut state) = self.state(nonce) else {
            in_out.fill(0);
            return Choice::from_bit(0);
        };
        let mut mac = start(&state, aad);
        mac.update_padded(in_out);
        let ok = tag_matches(finish(mac, aad.len(), in_out.len()), tag);
        state[12] = 1;
        chacha::apply_keystream(&mut state, in_out);
        overwrite(&mut state, [0; 16]);
        ct::keep_or_wipe(in_out, ok);
        ok
    }
}

impl<const N: usize> Key<N> {
    /// The `ChaCha20` state at block 0 for a nonce of `N` bytes.
    fn state(&self, nonce: &[u8]) -> Option<[u32; 16]> {
        if nonce.len() != N {
            return None;
        }
        match (
            <&[u8; NONCE_LEN]>::try_from(nonce),
            <&[u8; XNONCE_LEN]>::try_from(nonce),
        ) {
            (Ok(nonce), _) => Some(chacha::state(&self.0, 0, nonce)),
            (_, Ok(nonce)) => Some(chacha::xstate(&self.0, 0, nonce)),
            _ => None,
        }
    }
}

impl<const N: usize> Drop for Key<N> {
    fn drop(&mut self) {
        overwrite(&mut self.0, [0; KEY_LEN]);
    }
}

/// §2.6: the one-time Poly1305 key is the start of block 0; it then takes
/// `aad || pad16`.
fn start(state: &[u32; 16], aad: &[u8]) -> Poly1305 {
    let mut block = chacha::block(state);
    let mut mac = Poly1305::new(block.first_chunk().unwrap_or(&[0; KEY_LEN]));
    overwrite(&mut block, [0; chacha::BLOCK_LEN]);
    mac.update_padded(aad);
    mac
}

/// The tag over the end of §2.8's input, after `ciphertext || pad16`:
/// `le64(len(aad)) || le64(len(ciphertext))`.
fn finish(mut mac: Poly1305, aad_len: usize, ciphertext_len: usize) -> Block {
    let le64 = |len: usize| u64::try_from(len).unwrap_or(u64::MAX).to_le_bytes();
    mac.update(&le64(aad_len));
    mac.update(&le64(ciphertext_len));
    mac.finish()
}
