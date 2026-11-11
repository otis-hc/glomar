//! EAX (Bellare, Rogaway and Wagner, FSE 2004, Figure 3): CTR from
//! `N' = OMAC^0(N)` with a 128-bit counter, and the tag
//! `N' ^ OMAC^1(H) ^ OMAC^2(C)`. Nonces of any length.

use super::cmac::{Cmac, CmacKey};
use super::{Aead, tag_matches};
use crate::block::{BLOCK_LEN, Block, BlockCipher, Counter, xor_into};
use crate::platform::ct::{self, Choice};
use crate::platform::zeroize::overwrite;

pub(crate) struct Key<C> {
    mac: CmacKey<C>,
}

impl<C: BlockCipher> Aead for Key<C> {
    fn new(key: &[u8], tag_len: usize) -> Option<Self> {
        if tag_len != BLOCK_LEN {
            return None;
        }
        C::new(key).map(|cipher| Self {
            mac: CmacKey::new(cipher),
        })
    }

    fn seal(&self, nonce: &[u8], aad: &[u8], in_out: &mut [u8]) -> Option<Block> {
        let mut n = self.omac(0, nonce);
        self.ctr(&n, in_out);
        xor_into(&mut n, &self.omac(1, aad));
        xor_into(&mut n, &self.omac(2, in_out));
        Some(n)
    }

    fn open(&self, nonce: &[u8], aad: &[u8], in_out: &mut [u8], tag: &[u8]) -> Choice {
        let n = self.omac(0, nonce);
        let mut expected = n;
        xor_into(&mut expected, &self.omac(1, aad));
        xor_into(&mut expected, &self.omac(2, in_out));
        self.ctr(&n, in_out);
        let ok = tag_matches(expected, tag);
        ct::keep_or_wipe(in_out, ok);
        overwrite(&mut expected, [0; BLOCK_LEN]);
        ok
    }
}

impl<C: BlockCipher> Key<C> {
    /// `OMAC^t(M) = CMAC([t]_128 || M)`.
    fn omac(&self, t: u8, data: &[u8]) -> Block {
        let mut tweak = [0; BLOCK_LEN];
        tweak[BLOCK_LEN - 1] = t;
        let mut mac = Cmac::<&CmacKey<C>>::new(&self.mac);
        mac.update(&tweak);
        mac.update(data);
        mac.finish()
    }

    fn ctr(&self, n: &Block, data: &mut [u8]) {
        let mut counter = *n;
        self.mac.cipher().ctr(&mut counter, Counter::Be128, data);
        overwrite(&mut counter, [0; BLOCK_LEN]);
    }
}
