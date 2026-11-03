//! CCM (SP 800-38C) with a nonce of `n` bytes (7 to 13), so a payload length
//! field of `q = 15 - n` bytes, and a tag of `t` bytes (4 to 16, even).

use super::{Aead, tag_matches};
use crate::block::{BLOCK_LEN, Block, BlockCipher, Counter, xor_into};
use crate::platform::array::copy;
use crate::platform::ct::{self, Choice};
use crate::platform::zeroize::overwrite;

pub(crate) struct Key<C> {
    cipher: C,
    tag_len: usize,
}

impl<C: BlockCipher> Aead for Key<C> {
    /// SP 800-38C §A.1: `t` is 4, 6, 8, 10, 12, 14 or 16.
    fn new(key: &[u8], tag_len: usize) -> Option<Self> {
        if !(4..=16).contains(&tag_len) || tag_len & 1 == 1 {
            return None;
        }
        C::new(key).map(|cipher| Self { cipher, tag_len })
    }

    /// `nonce` must be 7 to 13 bytes.
    fn seal(&self, nonce: &[u8], aad: &[u8], in_out: &mut [u8]) -> Option<Block> {
        if !(7..=13).contains(&nonce.len()) {
            return None;
        }
        let mut tag = self.mac(nonce, aad, in_out);
        self.ctr(nonce, &mut tag, in_out);
        Some(tag)
    }

    fn open(&self, nonce: &[u8], aad: &[u8], in_out: &mut [u8], tag: &[u8]) -> Choice {
        if !(7..=13).contains(&nonce.len()) {
            in_out.fill(0);
            return Choice::from_bit(0);
        }
        let mut mask = [0; BLOCK_LEN];
        self.ctr(nonce, &mut mask, in_out);
        let mut expected = self.mac(nonce, aad, in_out);
        xor_into(&mut expected, &mask);
        let ok = tag_matches(expected, tag);
        ct::keep_or_wipe(in_out, ok);
        overwrite(&mut expected, [0; BLOCK_LEN]);
        ok
    }
}

impl<C: BlockCipher> Key<C> {
    /// §6.1 steps 5–8: the payload under counter blocks `1, 2, ...`, the
    /// tag under block 0. `Ctr_i = [q - 1]_8 || N || [i]_{8q}`; payloads
    /// stay below `2^(8q)` bytes, so the count never reaches `N`.
    fn ctr(&self, nonce: &[u8], tag: &mut Block, data: &mut [u8]) {
        let mut counter = [0; BLOCK_LEN];
        counter[0] = q(nonce).wrapping_sub(1);
        counter
            .iter_mut()
            .skip(1)
            .zip(nonce)
            .for_each(|(c, n)| *c = *n);
        xor_into(tag, &self.cipher.encrypt_block(counter));
        Counter::Be128.advance(&mut counter, 1);
        self.cipher.ctr(&mut counter, Counter::Be128, data);
    }

    /// CBC-MAC over `B_0`, the encoded AAD and the payload, each zero-padded
    /// to whole blocks (§A.2).
    fn mac(&self, nonce: &[u8], aad: &[u8], payload: &[u8]) -> Block {
        // Flags: Adata, [(t - 2) / 2]_3, [q - 1]_3.
        let adata = if aad.is_empty() { 0 } else { 0x40 };
        let t = u8::try_from(self.tag_len).unwrap_or(16).wrapping_sub(2) << 2;
        let mut b0 = [0; BLOCK_LEN];
        b0[0] = adata | t | q(nonce).wrapping_sub(1);
        b0.iter_mut().skip(1).zip(nonce).for_each(|(b, n)| *b = *n);
        let len = u64::try_from(payload.len())
            .unwrap_or(u64::MAX)
            .to_be_bytes();
        b0.iter_mut()
            .rev()
            .zip(len.iter().rev())
            .take(usize::from(q(nonce)))
            .for_each(|(b, l)| *b = *l);

        let mut mac = CbcMac::new(&self.cipher);
        mac.update(&b0);
        if !aad.is_empty() {
            // §A.2.2: 2, 6 or 10 bytes of length.
            let len = u64::try_from(aad.len()).unwrap_or(u64::MAX);
            let wide = len.to_be_bytes();
            if len < 0xff00 {
                mac.update(&wide[6..]);
            } else if let Ok(len) = u32::try_from(len) {
                mac.update(&[0xff, 0xfe]);
                mac.update(&len.to_be_bytes());
            } else {
                mac.update(&[0xff, 0xff]);
                mac.update(&wide);
            }
            mac.update(aad);
            mac.pad();
        }
        mac.update(payload);
        mac.pad();
        mac.finish()
    }
}

/// The length field size `q = 15 - n`.
fn q(nonce: &[u8]) -> u8 {
    15u8.wrapping_sub(u8::try_from(nonce.len()).unwrap_or(15))
}

struct CbcMac<'a, C> {
    cipher: &'a C,
    state: Block,
    buffer: Block,
    buffered: usize,
}

impl<'a, C: BlockCipher> CbcMac<'a, C> {
    const fn new(cipher: &'a C) -> Self {
        Self {
            cipher,
            state: [0; BLOCK_LEN],
            buffer: [0; BLOCK_LEN],
            buffered: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            let free = self.buffer.get_mut(self.buffered..).unwrap_or_default();
            let taken = free.len().min(data.len());
            copy(free, data);
            self.buffered = self.buffered.wrapping_add(taken);
            data = data.get(taken..).unwrap_or_default();
            if self.buffered == BLOCK_LEN {
                self.absorb();
            }
        }
    }

    /// Zero-pads to a block boundary.
    fn pad(&mut self) {
        if self.buffered != 0 {
            self.buffer
                .iter_mut()
                .skip(self.buffered)
                .for_each(|b| *b = 0);
            self.absorb();
        }
    }

    fn absorb(&mut self) {
        xor_into(&mut self.state, &self.buffer);
        self.state = self.cipher.encrypt_block(self.state);
        self.buffered = 0;
    }

    fn finish(mut self) -> Block {
        let tag = self.state;
        overwrite(&mut self.state, [0; BLOCK_LEN]);
        overwrite(&mut self.buffer, [0; BLOCK_LEN]);
        tag
    }
}
