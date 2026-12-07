//! `NaCl`'s `crypto_secretbox` ("Cryptography in `NaCl`" §9): `XSalsa20`
//! (24-byte nonces) or `Salsa20` (8-byte), told apart by the nonce length
//! `N`, then Poly1305 over the ciphertext alone. No associated data.

use super::{Aead, split_blocks, tag_matches};
use crate::block::Block;
use crate::chacha::BLOCK_LEN;
use crate::hazmat::salsa::{self, KEY_LEN, NONCE_LEN, XNONCE_LEN};
use crate::platform::ct::{self, Choice};
use crate::platform::zeroize::{Zeroize, overwrite};
use crate::poly1305::{KEY_LEN as MAC_KEY_LEN, Poly1305, TAG_LEN};

/// A key for nonces of `N` bytes: 8 for `Salsa20`, 24 for `XSalsa20`. Wiped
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
        let len = in_out.len().saturating_add(extra.len());
        let mut keystream = Keystream::new(self.state(nonce, aad)?, len);
        let mut mac = keystream.mac();
        split_blocks::<BLOCK_LEN>(in_out, extra, |piece| {
            keystream.apply(piece);
            mac.update(piece);
        });
        Some(mac.finish())
    }

    fn open(&self, nonce: &[u8], aad: &[u8], in_out: &mut [u8], tag: &[u8]) -> Choice {
        let Some(state) = self.state(nonce, aad) else {
            in_out.fill(0);
            return Choice::from_bit(0);
        };
        let mut keystream = Keystream::new(state, in_out.len());
        let mut mac = keystream.mac();
        mac.update(in_out);
        let ok = tag_matches(mac.finish(), tag);
        keystream.apply(in_out);
        ct::keep_or_wipe(in_out, ok);
        ok
    }
}

impl<const N: usize> Key<N> {
    /// The state at block 0 for a nonce of `N` bytes. `None` for any
    /// associated data, which the construction cannot authenticate.
    fn state(&self, nonce: &[u8], aad: &[u8]) -> Option<[u32; 16]> {
        if !aad.is_empty() || nonce.len() != N {
            return None;
        }
        match (
            <&[u8; NONCE_LEN]>::try_from(nonce),
            <&[u8; XNONCE_LEN]>::try_from(nonce),
        ) {
            (Ok(nonce), _) => Some(salsa::salsa20_state(&self.0, *nonce, 0)),
            (_, Ok(nonce)) => Some(salsa::xsalsa20_state(&self.0, nonce, 0)),
            _ => None,
        }
    }
}

impl<const N: usize> Drop for Key<N> {
    fn drop(&mut self) {
        overwrite(&mut self.0, [0; KEY_LEN]);
    }
}

/// The keystream from block 0, whose first 32 bytes are the Poly1305 key;
/// the message takes the rest. A message of up to 224 bytes comes from one
/// SIMD batch from block 0; a longer one from block 1 on after the rest of
/// block 0, so the wide kernels take whole groups.
struct Keystream {
    state: [u32; 16],
    first: [u8; 4 * BLOCK_LEN],
    used: usize,
    end: usize,
}

impl Keystream {
    /// For a message of `len` bytes, from the state at block 0.
    fn new(mut state: [u32; 16], len: usize) -> Self {
        let mut first = [0; 4 * BLOCK_LEN];
        let end = match len.checked_add(MAC_KEY_LEN) {
            Some(end) if end <= first.len() => end,
            _ => BLOCK_LEN,
        };
        salsa::apply_keystream(&mut state, first.get_mut(..end).unwrap_or_default());
        Self {
            state,
            first,
            used: MAC_KEY_LEN,
            end,
        }
    }

    fn mac(&self) -> Poly1305 {
        Poly1305::new(self.first.first_chunk().unwrap_or(&[0; MAC_KEY_LEN]))
    }

    /// XORs `data`, the next part of the message, with the keystream.
    ///
    /// The message starts 32 bytes into a block, so a split piece can end
    /// mid-block: the rest of that block is kept for the next piece.
    fn apply(&mut self, data: &mut [u8]) {
        let buffered = self.first.get(self.used..self.end).unwrap_or_default();
        let (head, rest) = data.split_at_mut(buffered.len().min(data.len()));
        xor(head, buffered);
        self.used = self.used.saturating_add(head.len());
        let (blocks, tail) = rest.split_at_mut(rest.len() & !(BLOCK_LEN - 1));
        salsa::apply_keystream(&mut self.state, blocks);
        if let Some(block) = self.first.first_chunk_mut::<BLOCK_LEN>()
            && !tail.is_empty()
        {
            *block = [0; BLOCK_LEN];
            salsa::apply_keystream(&mut self.state, block);
            xor(tail, block);
            self.used = tail.len();
            self.end = BLOCK_LEN;
        }
    }
}

fn xor(data: &mut [u8], keystream: &[u8]) {
    for (d, k) in data.iter_mut().zip(keystream) {
        *d ^= k;
    }
}

impl Drop for Keystream {
    fn drop(&mut self) {
        overwrite(&mut self.state, [0; 16]);
        self.first.zeroize();
    }
}
