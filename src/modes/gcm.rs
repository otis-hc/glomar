//! GCM (SP 800-38D §7) with 96-bit IVs only, as in `ring`: other lengths
//! are hashed into `J0`, which weakens the collision bounds of random IVs
//! (SP 800-38D §8.3), so they fail closed.

use super::{Aead, bits, split_blocks, tag_matches};
use crate::aead::NONCE_LEN;
use crate::block::{BLOCK_LEN, Block, BlockCipher, Direction};
use crate::platform::ct::Choice;
use crate::platform::zeroize::overwrite;
use crate::polyval::HashKey;

pub(crate) struct Key<C> {
    cipher: C,
    ghash: HashKey,
}

impl<C: BlockCipher> Aead for Key<C> {
    const SPLITS: bool = true;

    fn new(key: &[u8], _tag_len: usize) -> Option<Self> {
        let cipher = C::new(key)?;
        let mut h = cipher.encrypt_block([0; BLOCK_LEN]);
        let ghash = HashKey::ghash(&h);
        overwrite(&mut h, [0; BLOCK_LEN]);
        Some(Self { cipher, ghash })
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
        let iv = <&[u8; NONCE_LEN]>::try_from(nonce).ok()?;
        Some(self.crypt(iv, aad, in_out, extra, Direction::Encrypt))
    }

    fn open(&self, nonce: &[u8], aad: &[u8], in_out: &mut [u8], tag: &[u8]) -> Choice {
        let Ok(iv) = <&[u8; NONCE_LEN]>::try_from(nonce) else {
            in_out.fill(0);
            return Choice::from_bit(0);
        };
        let ok = tag_matches(
            self.crypt(iv, aad, in_out, &mut [], Direction::Decrypt),
            tag,
        );
        // The caller's `Err` reveals the verdict anyway. Public here, it
        // wipes a failure by a branch, not a success by a masking pass (6%
        // of a 64 KiB open).
        if !ok.declassify() {
            in_out.fill(0);
        }
        ok
    }
}

impl<C: BlockCipher> Key<C> {
    /// GMAC (§3): the tag over `aad` with no payload.
    pub(crate) fn gmac(&self, iv: &[u8; NONCE_LEN], aad: &[u8]) -> Block {
        self.crypt(iv, aad, &mut [], &mut [], Direction::Encrypt)
    }

    /// §7.1 steps 2-6 (§7.2 for decryption): the payload `in_out || extra`
    /// under counters from `inc32(J0)`, and the tag `E(J0) ^ GHASH(A || 0^v
    /// || C || 0^u || [len(A)]_64 || [len(C)]_64)`.
    fn crypt(
        &self,
        iv: &[u8; NONCE_LEN],
        aad: &[u8],
        in_out: &mut [u8],
        extra: &mut [u8],
        direction: Direction,
    ) -> Block {
        // §7.1 step 2 for a 96-bit IV: `J0 = IV || 0^31 || 1`, and `inc32`
        // counters from it, built in registers: a block stored a piece at a
        // time stalls the load of it.
        let iv = u128::from(u64::from_le_bytes(*iv.first_chunk().unwrap_or(&[0; 8])))
            | u128::from(u32::from_le_bytes(*iv.last_chunk().unwrap_or(&[0; 4]))) << 64;
        let block = |n: u32| (iv | u128::from(n.swap_bytes()) << 96).to_le_bytes();
        let mask = u128::from_ne_bytes(self.cipher.encrypt_block(block(1)));
        let mut ghash = self.ghash.start();
        ghash.update_padded(aad);
        let mut counter = block(2);
        let len = in_out.len().saturating_add(extra.len());
        split_blocks::<BLOCK_LEN>(in_out, extra, |piece| {
            self.cipher
                .gctr_ghash(&mut counter, piece, &mut ghash, direction);
        });
        // `[len(A)]_64 || [len(C)]_64` in a register, read as GHASH reads it.
        let lengths = u128::from(bits(aad.len())) << 64 | u128::from(bits(len));
        ghash.update_le(lengths.swap_bytes());
        (mask ^ u128::from_ne_bytes(ghash.finish())).to_ne_bytes()
    }
}
