//! GCM with a 96-bit IV (SP 800-38D §7).

use super::{NONCE_LEN, bits, tag_matches};
use crate::aes::{self, Aes, BLOCK_LEN, Block};
use crate::cmac::xor_into;
use crate::ct::{self, Choice};
use crate::polyval::Hash;

pub(super) struct Key {
    aes: Aes,
    h: Block,
}

impl Key {
    pub(super) fn new(key: &[u8]) -> Option<Self> {
        let aes = Aes::new(key)?;
        let h = aes.encrypt_block([0; BLOCK_LEN]);
        Some(Self { aes, h })
    }

    pub(super) fn seal(&self, nonce: &[u8], aad: &[u8], in_out: &mut [u8]) -> Block {
        let j0 = self.j0(nonce);
        let mut counter = j0;
        aes::increment_be32(&mut counter);
        self.aes.ctr(&mut counter, aes::increment_be32, in_out);
        self.tag(&j0, aad, in_out)
    }

    pub(super) fn open(&self, nonce: &[u8], aad: &[u8], in_out: &mut [u8], tag: &[u8]) -> Choice {
        let j0 = self.j0(nonce);
        let ok = tag_matches(&self.tag(&j0, aad, in_out), tag);
        let mut counter = j0;
        aes::increment_be32(&mut counter);
        self.aes.ctr(&mut counter, aes::increment_be32, in_out);
        ct::keep_or_wipe(in_out, ok);
        ok
    }

    /// `E(J0) ^ GHASH(A || 0^v || C || 0^u || [len(A)]_64 || [len(C)]_64)`.
    fn tag(&self, j0: &Block, aad: &[u8], ciphertext: &[u8]) -> Block {
        let mut ghash = Hash::ghash(&self.h);
        ghash.update_padded(aad);
        ghash.update_padded(ciphertext);
        let mut lengths = [0; BLOCK_LEN];
        lengths[..8].copy_from_slice(&bits(aad.len()).to_be_bytes());
        lengths[8..].copy_from_slice(&bits(ciphertext.len()).to_be_bytes());
        ghash.update(&[lengths]);
        let mut tag = self.aes.encrypt_block(*j0);
        xor_into(&mut tag, &ghash.finish());
        tag
    }
}

impl Key {
    /// §7.1 step 2: `IV || 0^31 || 1` for a 96-bit IV, otherwise
    /// `GHASH(IV || 0^(s + 64) || [len(IV)]_64)`.
    fn j0(&self, iv: &[u8]) -> Block {
        let mut j0 = [0; BLOCK_LEN];
        if let Ok(iv) = <&[u8; NONCE_LEN]>::try_from(iv) {
            j0[..NONCE_LEN].copy_from_slice(iv);
            j0[15] = 1;
        } else {
            let mut ghash = Hash::ghash(&self.h);
            ghash.update_padded(iv);
            j0[8..].copy_from_slice(&bits(iv.len()).to_be_bytes());
            ghash.update(&[j0]);
            j0 = ghash.finish();
        }
        j0
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        crate::zeroize::overwrite(&mut self.h, [0; BLOCK_LEN]);
    }
}
