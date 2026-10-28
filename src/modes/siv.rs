//! SIV (RFC 5297) as an AEAD: `V = S2V(K1, A, N, P)`, then CTR under `K2`
//! from `V` with two bits cleared (§6: the nonce is the second component).

use super::cmac::{Cmac, CmacKey};
use super::{Aead, tag_matches};
use crate::block::{BLOCK_LEN, Block, BlockCipher, Counter, dbl, xor_into};
use crate::platform::ct::{self, Choice};

pub(crate) struct Key<C> {
    mac: CmacKey<C>,
    ctr: C,
    /// `CMAC(K1, zero)`, the start of every S2V.
    zero_mac: Block,
}

impl<C: BlockCipher> Aead for Key<C> {
    /// The key is `K1 || K2` (§2.6).
    fn new(key: &[u8], _tag_len: usize) -> Option<Self> {
        let (k1, k2) = key.split_at_checked(key.len() >> 1)?;
        let mut key = Self {
            mac: CmacKey::new(C::new(k1)?),
            ctr: C::new(k2)?,
            zero_mac: [0; BLOCK_LEN],
        };
        key.zero_mac = key.cmac(&[0; BLOCK_LEN]);
        Some(key)
    }

    fn seal(&self, nonce: &[u8], aad: &[u8], in_out: &mut [u8]) -> Option<Block> {
        let v = self.s2v(aad, nonce, in_out);
        self.ctr(&v, in_out);
        Some(v)
    }

    fn open(&self, nonce: &[u8], aad: &[u8], in_out: &mut [u8], tag: &[u8]) -> Choice {
        let mut v = [0; BLOCK_LEN];
        v.iter_mut().zip(tag).for_each(|(v, t)| *v = *t);
        self.ctr(&v, in_out);
        let ok = tag_matches(self.s2v(aad, nonce, in_out), tag);
        ct::keep_or_wipe(in_out, ok);
        ok
    }
}

impl<C: BlockCipher> Key<C> {
    /// §2.6: `Q = V bitand (1^64 || 0^1 || 1^31 || 0^1 || 1^31)`.
    fn ctr(&self, v: &Block, data: &mut [u8]) {
        let mut q = *v;
        q[8] &= 0x7f;
        q[12] &= 0x7f;
        self.ctr.ctr(&mut q, Counter::Be128, data);
    }

    /// §2.4 `S2V(K, S1, S2, Sn)`.
    fn s2v(&self, aad: &[u8], nonce: &[u8], last: &[u8]) -> Block {
        let mut d = self.zero_mac;
        for component in [aad, nonce] {
            d = dbl(d);
            xor_into(&mut d, &self.cmac(component));
        }
        let mut mac = Cmac::<&CmacKey<C>>::new(&self.mac);
        if let Some((head, end)) = last.split_last_chunk::<BLOCK_LEN>() {
            // `Sn xorend D`
            mac.update(head);
            xor_into(&mut d, end);
        } else {
            // `dbl(D) xor pad(Sn)`
            d = dbl(d);
            xor_into(&mut d, last);
            if let Some(b) = d.get_mut(last.len()) {
                *b ^= 0x80;
            }
        }
        mac.update(&d);
        crate::platform::zeroize::overwrite(&mut d, [0; BLOCK_LEN]);
        mac.finish()
    }

    fn cmac(&self, data: &[u8]) -> Block {
        let mut mac = Cmac::<&CmacKey<C>>::new(&self.mac);
        mac.update(data);
        mac.finish()
    }
}

impl<C> Drop for Key<C> {
    fn drop(&mut self) {
        crate::platform::zeroize::overwrite(&mut self.zero_mac, [0; BLOCK_LEN]);
    }
}
