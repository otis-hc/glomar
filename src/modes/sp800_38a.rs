//! ECB, CBC, CFB128 and CTR (SP 800-38A §6).
//!
//! Chained encryption is serial; decryption, CTR and ECB go through the
//! cipher in batches, as wide as the widest AES implementation.

use crate::block::{BLOCK_LEN, Block, BlockCipher, Counter, xor_into};
use crate::error::Unspecified;
use crate::platform::zeroize::overwrite;

const BATCH: usize = 32;

const fn whole_blocks(data: &mut [u8]) -> Result<&mut [Block], Unspecified> {
    match data.as_chunks_mut::<BLOCK_LEN>() {
        (blocks, []) => Ok(blocks),
        _ => Err(Unspecified),
    }
}

pub(crate) fn ecb_encrypt<C: BlockCipher>(cipher: &C, data: &mut [u8]) -> Result<(), Unspecified> {
    cipher.encrypt_blocks(whole_blocks(data)?);
    Ok(())
}

pub(crate) fn ecb_decrypt<C: BlockCipher>(cipher: &C, data: &mut [u8]) -> Result<(), Unspecified> {
    cipher.decrypt_blocks(whole_blocks(data)?);
    Ok(())
}

/// The IV block as a 128-bit big-endian counter.
pub(crate) fn ctr<C: BlockCipher>(cipher: &C, iv: Block, data: &mut [u8]) {
    let mut counter = iv;
    cipher.ctr(&mut counter, Counter::Be128, data);
}

/// `C_i = E(P_i ^ C_{i-1})`.
pub(crate) fn cbc_encrypt<C: BlockCipher>(
    cipher: &C,
    iv: Block,
    data: &mut [u8],
) -> Result<(), Unspecified> {
    let mut chain = iv;
    for block in whole_blocks(data)? {
        xor_into(&mut chain, block);
        chain = cipher.encrypt_block(chain);
        *block = chain;
    }
    Ok(())
}

/// `P_i = D(C_i) ^ C_{i-1}`, a batch at a time.
pub(crate) fn cbc_decrypt<C: BlockCipher>(
    cipher: &C,
    iv: Block,
    data: &mut [u8],
) -> Result<(), Unspecified> {
    let mut previous = [[0; BLOCK_LEN]; BATCH];
    let mut chain = iv;
    for batch in whole_blocks(data)?.chunks_mut(BATCH) {
        let previous = previous.get_mut(..batch.len()).unwrap_or_default();
        for (p, c) in previous.iter_mut().zip(batch.iter()) {
            *p = chain;
            chain = *c;
        }
        cipher.decrypt_blocks(batch);
        batch
            .iter_mut()
            .zip(previous.iter())
            .for_each(|(b, p)| xor_into(b, p));
    }
    Ok(())
}

/// `C_i = P_i ^ E(C_{i-1})`; a final partial segment uses a prefix.
pub(crate) fn cfb_encrypt<C: BlockCipher>(cipher: &C, iv: Block, data: &mut [u8]) {
    let mut chain = iv;
    for segment in data.chunks_mut(BLOCK_LEN) {
        let keystream = cipher.encrypt_block(chain);
        xor_into(segment, &keystream);
        chain
            .iter_mut()
            .zip(segment.iter())
            .for_each(|(c, s)| *c = *s);
    }
}

/// `P_i = C_i ^ E(C_{i-1})`: the cipher inputs are all known, so batched.
pub(crate) fn cfb_decrypt<C: BlockCipher>(cipher: &C, iv: Block, data: &mut [u8]) {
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
        cipher.encrypt_blocks(keystream);
        xor_into(batch, keystream.as_flattened());
    }
    overwrite(&mut keystream, [[0; BLOCK_LEN]; BATCH]);
}
