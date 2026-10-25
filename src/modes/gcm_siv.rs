//! AES-GCM-SIV (RFC 8452 §4, §5). Defined for AES only.

use super::{Aead, bits, tag_matches};
use crate::aead::NONCE_LEN;
use crate::aes::Aes;
use crate::block::{BLOCK_LEN, Block, BlockCipher, Counter};
use crate::platform::ct::{self, Choice};
use crate::platform::zeroize::overwrite;
use crate::polyval::HashKey;

pub(crate) struct Key {
    aes: Aes,
    aes_256: bool,
}

impl Aead for Key {
    /// AES-128 or AES-256; RFC 8452 defines no AES-192 variant.
    fn new(key: &[u8], _tag_len: usize) -> Option<Self> {
        let aes_256 = match key.len() {
            16 => false,
            32 => true,
            _ => return None,
        };
        Aes::new(key).map(|aes| Self { aes, aes_256 })
    }

    fn seal(&self, nonce: &[u8], aad: &[u8], in_out: &mut [u8]) -> Option<Block> {
        let nonce = <&[u8; NONCE_LEN]>::try_from(nonce).ok()?;
        let (mut auth, enc) = self.derive_keys(nonce);
        let tag = tag(&auth, &enc, nonce, aad, in_out);
        overwrite(&mut auth, [0; BLOCK_LEN]);
        ctr(&enc, &tag, in_out);
        Some(tag)
    }

    fn open(&self, nonce: &[u8], aad: &[u8], in_out: &mut [u8], tag: &[u8]) -> Choice {
        let Ok(nonce) = <&[u8; NONCE_LEN]>::try_from(nonce) else {
            in_out.fill(0);
            return Choice::from_bit(0);
        };
        let (mut auth, enc) = self.derive_keys(nonce);
        let mut counter = [0; BLOCK_LEN];
        counter.iter_mut().zip(tag).for_each(|(c, t)| *c = *t);
        ctr(&enc, &counter, in_out);
        let ok = tag_matches(&self::tag(&auth, &enc, nonce, aad, in_out), tag);
        overwrite(&mut auth, [0; BLOCK_LEN]);
        ct::keep_or_wipe(in_out, ok);
        ok
    }
}

impl Key {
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
    let blocks = aad
        .len()
        .div_ceil(BLOCK_LEN)
        .saturating_add(plaintext.len().div_ceil(BLOCK_LEN))
        .saturating_add(1);
    let key = HashKey::polyval(auth, blocks);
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
    let tag = enc.encrypt_block(s);
    overwrite(&mut s, [0; BLOCK_LEN]);
    tag
}

/// §4: CTR from the tag with its MSB set; the first 32 bits count, LE.
fn ctr(enc: &Aes, tag: &Block, data: &mut [u8]) {
    let mut counter = *tag;
    counter[15] |= 0x80;
    enc.ctr(&mut counter, Counter::Le32, data);
}
