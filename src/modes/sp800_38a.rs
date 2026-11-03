//! ECB, CBC, CFB1, CFB8, CFB128, OFB and CTR (SP 800-38A §6).
//!
//! Chained encryption is serial; decryption, CTR and ECB go through the
//! cipher in batches, as wide as the widest AES implementation. CFB1, CFB8
//! and OFB are serial both ways.

use crate::block::{BLOCK_LEN, Block, BlockCipher, Counter, Direction, xor_into};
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
        for (k, segment) in keystream.iter_mut().zip(whole) {
            *k = chain;
            chain = *segment;
        }
        if let (Some(k), false) = (keystream.last_mut(), tail.is_empty()) {
            *k = chain;
        }
        cipher.encrypt_blocks(keystream);
        xor_into(batch, keystream.as_flattened());
    }
    overwrite(&mut keystream, [[0; BLOCK_LEN]; BATCH]);
}

/// `O_j = E(O_{j-1})`, `C_j = P_j ^ O_j` (§6.4), with `register` holding
/// `O_{j-1}`; a final partial segment uses a prefix. Its own inverse.
pub(crate) fn ofb<C: BlockCipher>(cipher: &C, register: &mut Block, data: &mut [u8]) {
    for segment in data.chunks_mut(BLOCK_LEN) {
        *register = cipher.encrypt_block(*register);
        xor_into(segment, register);
    }
}

/// CFB8 (§6.3, `s = 8`): each byte is XOR-ed with the top byte of
/// `E(register)`, then its ciphertext is shifted into `register`.
pub(crate) fn cfb8<C: BlockCipher>(
    cipher: &C,
    register: &mut Block,
    data: &mut [u8],
    direction: Direction,
) {
    for byte in data {
        let [keystream, ..] = cipher.encrypt_block(*register);
        let input = *byte;
        *byte ^= keystream;
        let ciphertext = if direction == Direction::Encrypt {
            *byte
        } else {
            input
        };
        shift_in::<8>(register, ciphertext);
    }
}

/// CFB1 (§6.3, `s = 1`): as CFB8, a bit at a time, most significant first.
pub(crate) fn cfb1<C: BlockCipher>(
    cipher: &C,
    register: &mut Block,
    data: &mut [u8],
    direction: Direction,
) {
    for byte in data {
        let input = *byte;
        let mut output = 0;
        for shift in (0..8).rev() {
            let [keystream, ..] = cipher.encrypt_block(*register);
            let in_bit = (input >> shift) & 1;
            let out_bit = in_bit ^ (keystream >> 7);
            output |= out_bit << shift;
            let ciphertext = if direction == Direction::Encrypt {
                out_bit
            } else {
                in_bit
            };
            shift_in::<1>(register, ciphertext);
        }
        *byte = output;
    }
}

/// `register = LSB_{128-BITS}(register) || segment`.
fn shift_in<const BITS: u32>(register: &mut Block, segment: u8) {
    let shifted = u128::from_be_bytes(*register) << BITS;
    *register = (shifted | u128::from(segment)).to_be_bytes();
}
