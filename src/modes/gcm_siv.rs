//! AES-GCM-SIV (RFC 8452 §4, §5). Defined for AES only.

use super::{Aead, bits, tag_matches};
use crate::aead::NONCE_LEN;
use crate::aes::{Aes, EncryptOnly};
use crate::block::{BLOCK_LEN, Block, BlockCipher, Counter};
use crate::platform::ct::{self, Choice};
use crate::platform::zeroize::Zeroize;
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
        Some(if self.aes_256 {
            self.seal_with::<32>(nonce, aad, in_out)
        } else {
            self.seal_with::<16>(nonce, aad, in_out)
        })
    }

    fn open(&self, nonce: &[u8], aad: &[u8], in_out: &mut [u8], tag: &[u8]) -> Choice {
        let ok = match <&[u8; NONCE_LEN]>::try_from(nonce) {
            Ok(nonce) if self.aes_256 => self.open_with::<32>(nonce, aad, in_out, tag),
            Ok(nonce) => self.open_with::<16>(nonce, aad, in_out, tag),
            Err(_) => Choice::from_bit(0),
        };
        ct::keep_or_wipe(in_out, ok);
        ok
    }
}

impl Key {
    /// §4, with an `N`-byte encryption key. `S_s` comes first, so that the
    /// tag's AES rounds can run as the expansion makes each round key.
    fn seal_with<const N: usize>(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        in_out: &mut [u8],
    ) -> Block {
        let (mut auth, mut key) = self.derive::<N>(nonce);
        let mut s = s_s(&auth, nonce, aad, in_out);
        auth.zeroize();
        let tag = EncryptOnly::with(&key, |enc| {
            let tag = enc.encrypt_block(s);
            ctr(enc, &tag, in_out);
            tag
        });
        key.zeroize();
        s.zeroize();
        tag
    }

    /// §5: CTR under the tag, then the tag again from the plaintext.
    fn open_with<const N: usize>(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        in_out: &mut [u8],
        tag: &[u8],
    ) -> Choice {
        let (mut auth, mut key) = self.derive::<N>(nonce);
        let ok = EncryptOnly::with(&key, |enc| {
            let mut counter = [0; BLOCK_LEN];
            counter.iter_mut().zip(tag).for_each(|(c, t)| *c = *t);
            ctr(enc, &counter, in_out);
            let mut s = s_s(&auth, nonce, aad, in_out);
            let ok = tag_matches(enc.encrypt_block(s), tag);
            s.zeroize();
            ok
        });
        auth.zeroize();
        key.zeroize();
        ok
    }

    /// §4: the first halves of `AES(K, LE32(i) || nonce)` are the
    /// authentication key (`i = 0, 1`), then the `N`-byte encryption key
    /// (`i = 2..`), all encrypted side by side.
    fn derive<const N: usize>(&self, nonce: &[u8; NONCE_LEN]) -> (Block, [u8; N]) {
        let mut blocks = [[0; BLOCK_LEN]; 6];
        for (counter, block) in (0u32..).zip(&mut blocks) {
            block[..4].copy_from_slice(&counter.to_le_bytes());
            block[4..].copy_from_slice(nonce);
        }
        let used = blocks.get_mut(..const { 2 + (N >> 3) }).unwrap_or_default();
        self.aes.encrypt_blocks(used);
        let mut auth = [0; BLOCK_LEN];
        let mut key = [0; N];
        let halves = auth
            .as_chunks_mut::<8>()
            .0
            .iter_mut()
            .chain(key.as_chunks_mut::<8>().0);
        for (half, block) in halves.zip(used.iter()) {
            half.copy_from_slice(&block[..8]);
        }
        blocks.as_flattened_mut().zeroize();
        (auth, key)
    }
}

/// §4: `S_s`, the POLYVAL of the padded AAD and plaintext and their bit
/// lengths, XOR-ed with the nonce, with the top bit cleared.
fn s_s(auth: &Block, nonce: &[u8; NONCE_LEN], aad: &[u8], plaintext: &[u8]) -> Block {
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
    s
}

/// §4: CTR from the tag with its MSB set; the first 32 bits count, LE.
fn ctr(enc: EncryptOnly<'_>, tag: &Block, data: &mut [u8]) {
    let mut counter = *tag;
    counter[15] |= 0x80;
    enc.ctr(&mut counter, Counter::Le32, data);
}
