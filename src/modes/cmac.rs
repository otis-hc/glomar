//! CMAC (SP 800-38B), used by the public `cmac` API and by SIV.

use crate::block::{BLOCK_LEN, Block, BlockCipher, dbl, xor_into};
use crate::platform::array::copy;
use crate::platform::zeroize::overwrite;

/// The cipher and the subkeys `K1`, `K2` (SP 800-38B §6.1).
#[derive(Clone)]
pub(crate) struct CmacKey<C> {
    cipher: C,
    k1: Block,
    k2: Block,
}

impl<C: BlockCipher> CmacKey<C> {
    pub(crate) fn new(cipher: C) -> Self {
        let k1 = dbl(cipher.encrypt_block([0; BLOCK_LEN]));
        let k2 = dbl(k1);
        Self { cipher, k1, k2 }
    }

    /// The cipher, for modes that also run CTR under the same key (EAX).
    pub(crate) const fn cipher(&self) -> &C {
        &self.cipher
    }
}

impl<C> Drop for CmacKey<C> {
    fn drop(&mut self) {
        overwrite(&mut self.k1, [0; BLOCK_LEN]);
        overwrite(&mut self.k2, [0; BLOCK_LEN]);
    }
}

/// A running CMAC (SP 800-38B §6.2), over a key owned or borrowed. The last
/// block is held back until `finish`, which needs to know whether it was
/// complete. Wiped on drop (best effort).
#[derive(Clone)]
pub(crate) struct Cmac<K> {
    key: K,
    chain: Block,
    buffer: Block,
    buffered: usize,
}

impl<K> Cmac<K> {
    pub(crate) const fn new(key: K) -> Self {
        Self {
            key,
            chain: [0; BLOCK_LEN],
            buffer: [0; BLOCK_LEN],
            buffered: 0,
        }
    }

    pub(crate) fn update<C: BlockCipher>(&mut self, mut data: &[u8])
    where
        K: core::borrow::Borrow<CmacKey<C>>,
    {
        while !data.is_empty() {
            if self.buffered == BLOCK_LEN {
                xor_into(&mut self.chain, &self.buffer);
                self.chain = self.key.borrow().cipher.encrypt_block(self.chain);
                self.buffered = 0;
            }
            let free = self.buffer.get_mut(self.buffered..).unwrap_or_default();
            let taken = free.len().min(data.len());
            copy(free, data);
            self.buffered = self.buffered.wrapping_add(taken);
            data = data.get(taken..).unwrap_or_default();
        }
    }

    pub(crate) fn finish<C: BlockCipher>(mut self) -> Block
    where
        K: core::borrow::Borrow<CmacKey<C>>,
    {
        let key = self.key.borrow();
        if self.buffered == BLOCK_LEN {
            xor_into(&mut self.buffer, &key.k1);
        } else {
            if let [first, rest @ ..] = self.buffer.get_mut(self.buffered..).unwrap_or_default() {
                *first = 0x80;
                rest.fill(0);
            }
            xor_into(&mut self.buffer, &key.k2);
        }
        xor_into(&mut self.chain, &self.buffer);
        key.cipher.encrypt_block(self.chain)
    }
}

impl<K> Drop for Cmac<K> {
    fn drop(&mut self) {
        overwrite(&mut self.chain, [0; BLOCK_LEN]);
        overwrite(&mut self.buffer, [0; BLOCK_LEN]);
    }
}
