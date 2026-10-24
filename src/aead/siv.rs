//! SIV (RFC 5297) as an AEAD: `V = S2V(K1, A, N, P)`, then CTR under `K2`
//! from `V` with two bits cleared (§6: the nonce is the second component).

use super::tag_matches;
use crate::aes::{self, Aes, BLOCK_LEN, Block};
use crate::cmac::{Cmac, CmacKey, dbl, xor_into};
use crate::ct::{self, Choice};

pub(super) struct Key {
    mac: CmacKey,
    ctr: Aes,
}

impl Key {
    /// The key is `K1 || K2` (§2.6).
    pub(super) fn new(key: &[u8]) -> Option<Self> {
        let (k1, k2) = key.split_at_checked(key.len() >> 1)?;
        Some(Self {
            mac: CmacKey::new(Aes::new(k1)?),
            ctr: Aes::new(k2)?,
        })
    }

    pub(super) fn seal(&self, nonce: &[u8], aad: &[u8], in_out: &mut [u8]) -> Block {
        let v = self.s2v(aad, nonce, in_out);
        self.ctr(&v, in_out);
        v
    }

    pub(super) fn open(&self, nonce: &[u8], aad: &[u8], in_out: &mut [u8], tag: &[u8]) -> Choice {
        let mut v = [0; BLOCK_LEN];
        v.iter_mut().zip(tag).for_each(|(v, t)| *v = *t);
        self.ctr(&v, in_out);
        let ok = tag_matches(&self.s2v(aad, nonce, in_out), tag);
        ct::keep_or_wipe(in_out, ok);
        ok
    }

    /// §2.6: `Q = V bitand (1^64 || 0^1 || 1^31 || 0^1 || 1^31)`.
    fn ctr(&self, v: &Block, data: &mut [u8]) {
        let mut q = *v;
        q[8] &= 0x7f;
        q[12] &= 0x7f;
        self.ctr.ctr(&mut q, aes::increment_be128, data);
    }

    /// §2.4 `S2V(K, S1, S2, Sn)`.
    fn s2v(&self, aad: &[u8], nonce: &[u8], last: &[u8]) -> Block {
        let mut d = self.cmac(&[0; BLOCK_LEN]);
        for component in [aad, nonce] {
            d = dbl(d);
            xor_into(&mut d, &self.cmac(component));
        }
        let mut mac = Cmac::new(&self.mac);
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
        crate::zeroize::overwrite(&mut d, [0; BLOCK_LEN]);
        mac.finish()
    }

    fn cmac(&self, data: &[u8]) -> Block {
        let mut mac = Cmac::new(&self.mac);
        mac.update(data);
        mac.finish()
    }
}
