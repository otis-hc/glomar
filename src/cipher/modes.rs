//! CTR, CFB128, CBC and ECB (SP 800-38A §6), and PKCS#7 padding.
//!
//! Chained encryption is serial; decryption, CTR and ECB go through the
//! cipher in batches, as wide as the widest AES implementation.

use crate::aes::{self, Aes, BLOCK_LEN, Block};
use crate::cmac::xor_into;
use crate::ct::Choice;
use crate::error::Unspecified;
use crate::zeroize::overwrite;

const BATCH: usize = 32;

const fn whole_blocks(data: &mut [u8]) -> Result<&mut [Block], Unspecified> {
    match data.as_chunks_mut::<BLOCK_LEN>() {
        (blocks, []) => Ok(blocks),
        _ => Err(Unspecified),
    }
}

pub(super) fn ecb_encrypt(aes: &Aes, data: &mut [u8]) -> Result<(), Unspecified> {
    aes.encrypt_blocks(whole_blocks(data)?);
    Ok(())
}

pub(super) fn ecb_decrypt(aes: &Aes, data: &mut [u8]) -> Result<(), Unspecified> {
    aes.decrypt_blocks(whole_blocks(data)?);
    Ok(())
}

/// The IV block as a 128-bit big-endian counter.
pub(super) fn ctr(aes: &Aes, iv: Block, data: &mut [u8]) {
    let mut counter = iv;
    aes.ctr(&mut counter, aes::increment_be128, data);
}

/// `C_i = E(P_i ^ C_{i-1})`.
pub(super) fn cbc_encrypt(aes: &Aes, iv: Block, data: &mut [u8]) -> Result<(), Unspecified> {
    let mut chain = iv;
    for block in whole_blocks(data)? {
        xor_into(&mut chain, block);
        chain = aes.encrypt_block(chain);
        *block = chain;
    }
    Ok(())
}

/// `P_i = D(C_i) ^ C_{i-1}`, a batch at a time.
pub(super) fn cbc_decrypt(aes: &Aes, iv: Block, data: &mut [u8]) -> Result<(), Unspecified> {
    let mut previous = [[0; BLOCK_LEN]; BATCH];
    let mut chain = iv;
    for batch in whole_blocks(data)?.chunks_mut(BATCH) {
        let previous = previous.get_mut(..batch.len()).unwrap_or_default();
        for (p, c) in previous.iter_mut().zip(batch.iter()) {
            *p = chain;
            chain = *c;
        }
        aes.decrypt_blocks(batch);
        batch
            .iter_mut()
            .zip(previous.iter())
            .for_each(|(b, p)| xor_into(b, p));
    }
    Ok(())
}

/// `C_i = P_i ^ E(C_{i-1})`; a final partial segment uses a prefix.
pub(super) fn cfb_encrypt(aes: &Aes, iv: Block, data: &mut [u8]) {
    let mut chain = iv;
    for segment in data.chunks_mut(BLOCK_LEN) {
        let keystream = aes.encrypt_block(chain);
        xor_into(segment, &keystream);
        chain
            .iter_mut()
            .zip(segment.iter())
            .for_each(|(c, s)| *c = *s);
    }
}

/// `P_i = C_i ^ E(C_{i-1})`: the cipher inputs are all known, so batched.
pub(super) fn cfb_decrypt(aes: &Aes, iv: Block, data: &mut [u8]) {
    let mut keystream = [[0; BLOCK_LEN]; BATCH];
    let mut chain = iv;
    for batch in data.chunks_mut(BATCH * BLOCK_LEN) {
        let blocks = batch.len().div_ceil(BLOCK_LEN);
        let keystream = keystream.get_mut(..blocks).unwrap_or_default();
        // Not `chunks`: zipping it divides by a runtime chunk size.
        let (whole, tail) = batch.as_chunks::<BLOCK_LEN>();
        let mut inputs = keystream.iter_mut();
        for (k, segment) in inputs.by_ref().zip(whole) {
            *k = chain;
            chain = *segment;
        }
        if let (Some(k), false) = (inputs.next(), tail.is_empty()) {
            *k = chain;
        }
        aes.encrypt_blocks(keystream);
        xor_into(batch, keystream.as_flattened());
    }
    overwrite(&mut keystream, [[0; BLOCK_LEN]; BATCH]);
}

/// `n` bytes of value `n`, with `n = 16 - len mod 16` (RFC 5652 §6.3).
pub(super) fn pkcs7_padding(len: usize) -> Padding {
    let [low, ..] = len.to_le_bytes();
    let n = 16u8.wrapping_sub(low & 15);
    Padding {
        bytes: [n; BLOCK_LEN],
        len: usize::from(n),
    }
}

pub(super) struct Padding {
    bytes: Block,
    len: usize,
}

impl AsRef<[u8]> for Padding {
    fn as_ref(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or_default()
    }
}

/// Whether `data` ends in valid padding, and its length without it. The
/// last block is checked without branching on its contents.
pub(super) fn pkcs7_unpad(data: &[u8]) -> (Choice, usize) {
    let Some((_, last)) = data.split_last_chunk::<BLOCK_LEN>() else {
        return (Choice::from_bit(0), 0);
    };
    let [.., n] = *last;
    let n32 = u32::from(n);
    // Nonzero unless 1 <= n <= 16.
    let mut bad = n32.wrapping_sub(1) >> 4;
    for (from_end, &byte) in (1u32..).zip(last.iter().rev()) {
        // 1 exactly when `from_end <= n`: the byte is padding.
        let inside = (n32.wrapping_sub(from_end) >> 31) ^ 1;
        bad |= 0u32.wrapping_sub(inside) & u32::from(byte ^ n);
    }
    let valid = Choice::is_zero(u64::from(bad));
    let len = data.len().wrapping_sub(usize::from(n & valid.mask()));
    (valid, len)
}
