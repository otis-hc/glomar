//! XTS (IEEE 1619-2018 §5, SP 800-38E): one data unit per call, with
//! ciphertext stealing for a partial last block.

use crate::block::{BLOCK_LEN, Block, BlockCipher, Direction, double};
use crate::error::Unspecified;
use crate::platform::ct;
use crate::platform::zeroize::overwrite;

/// SP 800-38E §4: at most `2^20` blocks per data unit, a partial one
/// included.
const MAX_LEN: usize = BLOCK_LEN << 20;

pub(crate) struct Key<C> {
    data: C,
    tweak: C,
}

impl<C: BlockCipher> Key<C> {
    /// `Key1 || Key2`, which must differ (FIPS 140-3 IG C.I).
    pub(crate) fn new(key: &[u8]) -> Option<Self> {
        let (key1, key2) = key.split_at_checked(key.len() >> 1)?;
        if ct::bytes_equal(key1, key2).declassify() {
            return None;
        }
        Self::from_halves(key)
    }

    pub(crate) fn from_halves(key: &[u8]) -> Option<Self> {
        let (key1, key2) = key.split_at_checked(key.len() >> 1)?;
        Some(Self {
            data: C::new(key1)?,
            tweak: C::new(key2)?,
        })
    }

    pub(crate) fn encrypt(&self, tweak: &Block, data: &mut [u8]) -> Result<(), Unspecified> {
        self.crypt(tweak, data, Direction::Encrypt)
    }

    pub(crate) fn decrypt(&self, tweak: &Block, data: &mut [u8]) -> Result<(), Unspecified> {
        self.crypt(tweak, data, Direction::Decrypt)
    }

    fn crypt(
        &self,
        tweak: &Block,
        data: &mut [u8],
        direction: Direction,
    ) -> Result<(), Unspecified> {
        if data.len() > MAX_LEN {
            return Err(Unspecified);
        }
        let (blocks, tail) = data.as_chunks_mut::<BLOCK_LEN>();
        if blocks.is_empty() {
            return Err(Unspecified);
        }
        let t = u128::from_le_bytes(self.tweak.encrypt_block(*tweak));
        // With stealing, the last whole block is handled with the tail.
        let (body, last) = if tail.is_empty() {
            (blocks, None)
        } else {
            let (last, body) = blocks.split_last_mut().ok_or(Unspecified)?;
            (body, Some(last))
        };
        let t = self.data.xex(direction, t, body);

        if let Some(last) = last {
            // §5.3.2 / §5.4.2: the last whole block uses the later tweak
            // when decrypting, so the stolen bytes come back first.
            let (first, second) = match direction {
                Direction::Encrypt => (t, double(t)),
                Direction::Decrypt => (double(t), t),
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
        let mut blocks = [*block];
        self.data.xex(direction, tweak, &mut blocks);
        let [out] = blocks;
        out
    }
}
