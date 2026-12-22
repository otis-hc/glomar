//! CMAC (SP 800-38B), used by the public `cmac` API, SIV and EAX, over a
//! 128-bit block cipher or, for TDEA, a 64-bit one.

use crate::block::{BLOCK_LEN, BlockCipher, BlockCipher64, dbl, xor_into};
use crate::platform::array::copy;
use crate::platform::ct::Choice;
use crate::platform::zeroize::overwrite;

/// A block cipher with `N`-byte blocks, as CMAC needs it.
pub(crate) trait CmacCipher<const N: usize> {
    fn encrypt(&self, block: [u8; N]) -> [u8; N];

    /// Doubling in `GF(2^(8N))` (SP 800-38B §6.1).
    fn dbl(block: [u8; N]) -> [u8; N];
}

impl<C: BlockCipher> CmacCipher<BLOCK_LEN> for C {
    fn encrypt(&self, block: [u8; BLOCK_LEN]) -> [u8; BLOCK_LEN] {
        self.encrypt_block(block)
    }

    fn dbl(block: [u8; BLOCK_LEN]) -> [u8; BLOCK_LEN] {
        dbl(block)
    }
}

impl<C: BlockCipher64> CmacCipher<8> for C {
    fn encrypt(&self, block: [u8; 8]) -> [u8; 8] {
        self.encrypt_block(block)
    }

    /// `R_64 = 0x1b` (SP 800-38B §5.3); the carry passes the barrier as in
    /// [`dbl`].
    fn dbl(block: [u8; 8]) -> [u8; 8] {
        let [top, ..] = block;
        let carry = 0u64.wrapping_sub(u64::from(Choice::from_bit(top >> 7).bit()));
        ((u64::from_be_bytes(block) << 1) ^ (0x1b & carry)).to_be_bytes()
    }
}

/// The cipher and the subkeys `K1`, `K2` (SP 800-38B §6.1).
#[derive(Clone)]
pub(crate) struct CmacKey<C, const N: usize = BLOCK_LEN> {
    cipher: C,
    k1: [u8; N],
    k2: [u8; N],
}

impl<C: CmacCipher<N>, const N: usize> CmacKey<C, N> {
    pub(crate) fn new(cipher: C) -> Self {
        let k1 = C::dbl(cipher.encrypt([0; N]));
        let k2 = C::dbl(k1);
        Self { cipher, k1, k2 }
    }

    /// The cipher, for modes that also run CTR under the same key (EAX).
    pub(crate) const fn cipher(&self) -> &C {
        &self.cipher
    }
}

impl<C, const N: usize> Drop for CmacKey<C, N> {
    fn drop(&mut self) {
        overwrite(&mut self.k1, [0; N]);
        overwrite(&mut self.k2, [0; N]);
    }
}

/// A running CMAC (SP 800-38B §6.2), over a key owned or borrowed. The last
/// block is held back until `finish`, which needs to know whether it was
/// complete. Wiped on drop (best effort).
#[derive(Clone)]
pub(crate) struct Cmac<K, const N: usize = BLOCK_LEN> {
    key: K,
    chain: [u8; N],
    buffer: [u8; N],
    buffered: usize,
}

impl<K, const N: usize> Cmac<K, N> {
    pub(crate) const fn new(key: K) -> Self {
        Self {
            key,
            chain: [0; N],
            buffer: [0; N],
            buffered: 0,
        }
    }

    pub(crate) fn update<C: CmacCipher<N>>(&mut self, mut data: &[u8])
    where
        K: core::borrow::Borrow<CmacKey<C, N>>,
    {
        while !data.is_empty() {
            if self.buffered == N {
                xor_into(&mut self.chain, &self.buffer);
                self.chain = self.key.borrow().cipher.encrypt(self.chain);
                self.buffered = 0;
            }
            let free = self.buffer.get_mut(self.buffered..).unwrap_or_default();
            let taken = free.len().min(data.len());
            copy(free, data);
            self.buffered = self.buffered.wrapping_add(taken);
            data = data.get(taken..).unwrap_or_default();
        }
    }

    pub(crate) fn finish<C: CmacCipher<N>>(&mut self) -> [u8; N]
    where
        K: core::borrow::Borrow<CmacKey<C, N>>,
    {
        let key = self.key.borrow();
        if self.buffered == N {
            xor_into(&mut self.buffer, &key.k1);
        } else {
            if let [first, rest @ ..] = self.buffer.get_mut(self.buffered..).unwrap_or_default() {
                *first = 0x80;
                rest.fill(0);
            }
            xor_into(&mut self.buffer, &key.k2);
        }
        xor_into(&mut self.chain, &self.buffer);
        key.cipher.encrypt(self.chain)
    }
}

impl<K, const N: usize> Drop for Cmac<K, N> {
    fn drop(&mut self) {
        overwrite(&mut self.chain, [0; N]);
        overwrite(&mut self.buffer, [0; N]);
    }
}
