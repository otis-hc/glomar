//! XAES-256-GCM (C2SP `XAES-256-GCM`): AES-256-GCM under a key derived per
//! message from the first half of a 24-byte nonce, with the second half as
//! its IV. The derivation is SP 800-108r1's counter KDF over CMAC-AES-256,
//! label `X`, whose inputs fit one block.

use super::{Aead, gcm};
use crate::aead::NONCE_LEN;
use crate::aes::Aes;
use crate::block::{BLOCK_LEN, Block, BlockCipher, dbl, xor_into};
use crate::platform::array::copy;
use crate::platform::ct::Choice;
use crate::platform::zeroize::{Zeroize, overwrite};

pub(crate) const XNONCE_LEN: usize = 24;
const KEY_LEN: usize = 32;

/// The key and CMAC's `K1`. Wiped on drop (best effort).
pub(crate) struct Key {
    cipher: Aes,
    k1: Block,
}

impl Aead for Key {
    const SPLITS: bool = true;

    fn new(key: &[u8], tag_len: usize) -> Option<Self> {
        if key.len() != KEY_LEN || tag_len != BLOCK_LEN {
            return None;
        }
        let cipher = Aes::new(key)?;
        let mut l = cipher.encrypt_block([0; BLOCK_LEN]);
        let k1 = dbl(l);
        overwrite(&mut l, [0; BLOCK_LEN]);
        Some(Self { cipher, k1 })
    }

    fn seal(&self, nonce: &[u8], aad: &[u8], in_out: &mut [u8]) -> Option<Block> {
        self.seal_split(nonce, aad, in_out, &mut [])
    }

    /// Not inlined, as [`Self::open`]: the per-message key would sit in
    /// `Inner`'s dispatch frame and deepen every mode's stack.
    #[inline(never)]
    fn seal_split(
        &self,
        nonce: &[u8],
        aad: &[u8],
        in_out: &mut [u8],
        extra: &mut [u8],
    ) -> Option<Block> {
        let (key, iv) = self.derive(nonce)?;
        key.seal_split(iv, aad, in_out, extra)
    }

    #[inline(never)]
    fn open(&self, nonce: &[u8], aad: &[u8], in_out: &mut [u8], tag: &[u8]) -> Choice {
        let Some((key, iv)) = self.derive(nonce) else {
            in_out.fill(0);
            return Choice::from_bit(0);
        };
        key.open(iv, aad, in_out, tag)
    }
}

impl Key {
    /// The AES-256-GCM key for `nonce[..12]` and the IV `nonce[12..]`:
    /// `AES(K, M_i ^ K1)` for `M_i = [i]_16 || "X" || 0x00 || nonce[..12]`.
    fn derive<'a>(&self, nonce: &'a [u8]) -> Option<(gcm::Key<Aes>, &'a [u8])> {
        let nonce = <&[u8; XNONCE_LEN]>::try_from(nonce).ok()?;
        let (context, iv) = nonce.split_at(NONCE_LEN);
        let mut blocks = [[0; BLOCK_LEN]; 2];
        for (i, block) in (1u8..).zip(&mut blocks) {
            let (label, rest) = block.split_at_mut(4);
            copy(label, &[0, i, b'X', 0]);
            copy(rest, context);
            xor_into(block, &self.k1);
        }
        self.cipher.encrypt_blocks(&mut blocks);
        let key = gcm::Key::new(blocks.as_flattened(), BLOCK_LEN);
        blocks.as_flattened_mut().zeroize();
        Some((key?, iv))
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        overwrite(&mut self.k1, [0; BLOCK_LEN]);
    }
}
