//! AES-GCM-SIV (RFC 8452 §4, §5).

use super::{NONCE_LEN, bits, tag_matches};
use crate::aes::{Aes, BLOCK_LEN, Block};
use crate::ct::{self, Choice};
use crate::polyval::HashKey;
use crate::zeroize::overwrite;

pub(super) struct Key {
    aes: Aes,
    aes_256: bool,
}

impl Key {
    pub(super) fn new(key: &[u8]) -> Option<Self> {
        let aes_256 = key.len() == 32;
        Aes::new(key).map(|aes| Self { aes, aes_256 })
    }

    pub(super) fn seal(&self, nonce: &[u8; NONCE_LEN], aad: &[u8], in_out: &mut [u8]) -> Block {
        let (auth, enc) = self.derive_keys(nonce);
        let tag = tag(&auth, &enc, nonce, aad, in_out);
        ctr(&enc, &tag, in_out);
        tag
    }

    pub(super) fn open(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        in_out: &mut [u8],
        tag: &[u8],
    ) -> Choice {
        let (auth, enc) = self.derive_keys(nonce);
        let mut counter = [0; BLOCK_LEN];
        counter.iter_mut().zip(tag).for_each(|(c, t)| *c = *t);
        ctr(&enc, &counter, in_out);
        let ok = tag_matches(&self::tag(&auth, &enc, nonce, aad, in_out), tag);
        ct::keep_or_wipe(in_out, ok);
        ok
    }

    /// §4: the first halves of `AES(K, LE32(i) || nonce)` are the
    /// authentication key (`i = 0, 1`), then the encryption key (`i = 2..`).
    fn derive_keys(&self, nonce: &[u8; NONCE_LEN]) -> (Block, Aes) {
        let mut blocks = [[0; BLOCK_LEN]; 6];
        for (counter, block) in (0u32..).zip(&mut blocks) {
            block[..4].copy_from_slice(&counter.to_le_bytes());
            block[4..].copy_from_slice(nonce);
        }
        self.aes.encrypt_blocks(if self.aes_256 {
            &mut blocks
        } else {
            &mut blocks[..4]
        });

        let mut halves = [[0; 8]; 6];
        for (half, block) in halves.iter_mut().zip(&blocks) {
            half.copy_from_slice(&block[..8]);
        }
        let [a0, a1, e0, e1, e2, e3] = halves;
        let auth = concat([a0, a1]);
        let enc = if self.aes_256 {
            let mut key: [u8; 32] = concat([e0, e1, e2, e3]);
            let aes = Aes::from_key(&key);
            overwrite(&mut key, [0; 32]);
            aes
        } else {
            let mut key: [u8; 16] = concat([e0, e1]);
            let aes = Aes::from_key(&key);
            overwrite(&mut key, [0; 16]);
            aes
        };
        overwrite(&mut blocks, [[0; BLOCK_LEN]; 6]);
        overwrite(&mut halves, [[0; 8]; 6]);
        (auth, enc)
    }
}

fn concat<const N: usize, const M: usize>(halves: [[u8; 8]; N]) -> [u8; M] {
    let mut out = [0; M];
    out.iter_mut()
        .zip(halves.as_flattened())
        .for_each(|(o, h)| *o = *h);
    out
}

/// §4: `AES(enc, S_s)`, where `S_s` is the POLYVAL of the padded AAD and
/// plaintext and their bit lengths, XOR-ed with the nonce, with the top bit
/// cleared.
fn tag(auth: &Block, enc: &Aes, nonce: &[u8; NONCE_LEN], aad: &[u8], plaintext: &[u8]) -> Block {
    let key = HashKey::polyval(auth);
    let mut polyval = key.start();
    polyval.update_padded(aad);
    polyval.update_padded(plaintext);
    let mut lengths = [0; BLOCK_LEN];
    lengths[..8].copy_from_slice(&bits(aad.len()).to_le_bytes());
    lengths[8..].copy_from_slice(&bits(plaintext.len()).to_le_bytes());
    polyval.update(&[lengths]);
    let mut s = polyval.finish();
    s.iter_mut().zip(nonce).for_each(|(s, n)| *s ^= n);
    s[15] &= 0x7f;
    enc.encrypt_block(s)
}

/// §4: CTR from the tag with its MSB set; the first 32 bits count, LE.
fn ctr(enc: &Aes, tag: &Block, data: &mut [u8]) {
    let mut counter = *tag;
    counter[15] |= 0x80;
    enc.ctr(&mut counter, increment_le32, data);
}

const fn increment_le32(block: &mut Block) {
    if let Some((head, _)) = block.split_first_chunk_mut::<4>() {
        *head = u32::from_le_bytes(*head).wrapping_add(1).to_le_bytes();
    }
}
