//! XTS-AES (IEEE 1619-2018 §5, SP 800-38E): one data unit per call, with
//! ciphertext stealing for a partial last block.

use crate::aes::{Aes, BLOCK_LEN, Block};
use crate::ct;
use crate::error::Unspecified;
use crate::zeroize::overwrite;

/// SP 800-38E §4: at most `2^20` blocks per data unit.
const MAX_BLOCKS: usize = 1 << 20;
const BATCH: usize = 32;

pub(super) struct Key {
    data: Aes,
    tweak: Aes,
}

impl Key {
    /// `Key1 || Key2`, which must differ (FIPS 140-3 IG C.I).
    pub(super) fn new(key: &[u8]) -> Option<Self> {
        let (key1, key2) = key.split_at_checked(key.len() >> 1)?;
        if ct::bytes_equal(key1, key2).bit() == 1 {
            return None;
        }
        Self::from_halves(key)
    }

    pub(super) fn from_halves(key: &[u8]) -> Option<Self> {
        let (key1, key2) = key.split_at_checked(key.len() >> 1)?;
        Some(Self {
            data: Aes::new(key1)?,
            tweak: Aes::new(key2)?,
        })
    }

    pub(super) fn encrypt(&self, tweak: &Block, data: &mut [u8]) -> Result<(), Unspecified> {
        self.crypt(tweak, data, Direction::Encrypt)
    }

    pub(super) fn decrypt(&self, tweak: &Block, data: &mut [u8]) -> Result<(), Unspecified> {
        self.crypt(tweak, data, Direction::Decrypt)
    }

    fn crypt(
        &self,
        tweak: &Block,
        data: &mut [u8],
        direction: Direction,
    ) -> Result<(), Unspecified> {
        let (blocks, tail) = data.as_chunks_mut::<BLOCK_LEN>();
        if blocks.is_empty() || blocks.len() > MAX_BLOCKS {
            return Err(Unspecified);
        }
        let mut t = u128::from_le_bytes(self.tweak.encrypt_block(*tweak));
        // With stealing, the last whole block is handled with the tail.
        let (body, last) = if tail.is_empty() {
            (blocks, None)
        } else {
            let (last, body) = blocks.split_last_mut().ok_or(Unspecified)?;
            (body, Some(last))
        };
        let mut tweaks = [0u128; BATCH];
        for batch in body.chunks_mut(BATCH) {
            for (tw, block) in tweaks.iter_mut().zip(batch.iter_mut()) {
                *tw = t;
                t = mul_alpha(t);
                *block = (u128::from_le_bytes(*block) ^ *tw).to_le_bytes();
            }
            match direction {
                Direction::Encrypt => self.data.encrypt_blocks(batch),
                Direction::Decrypt => self.data.decrypt_blocks(batch),
            }
            for (tw, block) in tweaks.iter().zip(batch.iter_mut()) {
                *block = (u128::from_le_bytes(*block) ^ tw).to_le_bytes();
            }
        }
        overwrite(&mut tweaks, [0; BATCH]);

        if let Some(last) = last {
            // §5.3.2 / §5.4.2: the last whole block uses the later tweak
            // when decrypting, so the stolen bytes come back first.
            let (first, second) = match direction {
                Direction::Encrypt => (t, mul_alpha(t)),
                Direction::Decrypt => (mul_alpha(t), t),
            };
            let mut cc = self.block(last, first, direction);
            let mut pp = cc;
            pp.iter_mut().zip(tail.iter()).for_each(|(p, d)| *p = *d);
            tail.iter_mut().zip(cc).for_each(|(d, c)| *d = c);
            *last = self.block(&pp, second, direction);
            overwrite(&mut cc, [0; BLOCK_LEN]);
            overwrite(&mut pp, [0; BLOCK_LEN]);
        }
        Ok(())
    }

    fn block(&self, block: &Block, tweak: u128, direction: Direction) -> Block {
        let x = (u128::from_le_bytes(*block) ^ tweak).to_le_bytes();
        let y = match direction {
            Direction::Encrypt => self.data.encrypt_block(x),
            Direction::Decrypt => self.data.decrypt_block(x),
        };
        (u128::from_le_bytes(y) ^ tweak).to_le_bytes()
    }
}

#[derive(Clone, Copy)]
enum Direction {
    Encrypt,
    Decrypt,
}

/// Multiplication by `α` in GF(2^128) mod `x^128 + x^7 + x^2 + x + 1`,
/// little-endian (§5.2).
const fn mul_alpha(t: u128) -> u128 {
    (t << 1) ^ (0x87 & 0u128.wrapping_sub(t >> 127))
}
