//! GCM (SP 800-38D §7) with IVs of any length from 1 to 128 bytes.
//!
//! Accepting IVs other than 96 bits is a deliberate design choice, not an
//! oversight: SP 800-38D §5.2.1.1 defines them, ACVP and Wycheproof test
//! them, and protocols use them. A non-96-bit IV is hashed into `J0`, so
//! random IVs then have the weaker collision bounds of SP 800-38D §8.3;
//! 12 bytes stays the recommended length (`Algorithm::nonce_len`).

use super::{Aead, bits, tag_matches};
use crate::aead::NONCE_LEN;
use crate::block::{BLOCK_LEN, Block, BlockCipher, Counter, Direction, xor_into};
use crate::platform::ct::{self, Choice};
use crate::platform::zeroize::overwrite;
use crate::polyval::HashKey;

pub(crate) struct Key<C> {
    cipher: C,
    ghash: HashKey,
}

impl<C: BlockCipher> Aead for Key<C> {
    fn new(key: &[u8], _tag_len: usize) -> Option<Self> {
        let cipher = C::new(key)?;
        let mut h = cipher.encrypt_block([0; BLOCK_LEN]);
        let ghash = HashKey::ghash(&h);
        overwrite(&mut h, [0; BLOCK_LEN]);
        Some(Self { cipher, ghash })
    }

    fn seal(&self, nonce: &[u8], aad: &[u8], in_out: &mut [u8]) -> Option<Block> {
        Some(self.crypt(nonce, aad, in_out, Direction::Encrypt))
    }

    fn open(&self, nonce: &[u8], aad: &[u8], in_out: &mut [u8], tag: &[u8]) -> Choice {
        let ok = tag_matches(&self.crypt(nonce, aad, in_out, Direction::Decrypt), tag);
        ct::keep_or_wipe(in_out, ok);
        ok
    }
}

impl<C: BlockCipher> Key<C> {
    /// §7.1 steps 2-6 (§7.2 for decryption): the payload under counters from
    /// `inc32(J0)`, and the tag `E(J0) ^ GHASH(A || 0^v || C || 0^u ||
    /// [len(A)]_64 || [len(C)]_64)`.
    fn crypt(&self, nonce: &[u8], aad: &[u8], in_out: &mut [u8], direction: Direction) -> Block {
        let j0 = self.j0(nonce);
        let mut ghash = self.ghash.start();
        ghash.update_padded(aad);
        let mut counter = j0;
        Counter::Be32.advance(&mut counter, 1);
        self.cipher
            .gctr_ghash(&mut counter, in_out, &mut ghash, direction);
        let mut lengths = [0; BLOCK_LEN];
        lengths[..8].copy_from_slice(&bits(aad.len()).to_be_bytes());
        lengths[8..].copy_from_slice(&bits(in_out.len()).to_be_bytes());
        ghash.update(&[lengths]);
        let mut tag = self.cipher.encrypt_block(j0);
        xor_into(&mut tag, &ghash.finish());
        tag
    }

    /// §7.1 step 2: `IV || 0^31 || 1` for a 96-bit IV, otherwise
    /// `GHASH(IV || 0^(s + 64) || [len(IV)]_64)`.
    fn j0(&self, iv: &[u8]) -> Block {
        let mut j0 = [0; BLOCK_LEN];
        if let Ok(iv) = <&[u8; NONCE_LEN]>::try_from(iv) {
            j0[..NONCE_LEN].copy_from_slice(iv);
            j0[15] = 1;
        } else {
            let mut ghash = self.ghash.start();
            ghash.update_padded(iv);
            j0[8..].copy_from_slice(&bits(iv.len()).to_be_bytes());
            ghash.update(&[j0]);
            j0 = ghash.finish();
        }
        j0
    }
}
