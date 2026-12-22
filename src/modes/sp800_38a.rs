//! ECB, CBC, CFB1, CFB8, CFB (full block), OFB and CTR (SP 800-38A §6), for
//! 128-bit and 64-bit blocks.
//!
//! Chained encryption is serial; decryption, CTR and ECB go through the
//! cipher in batches, as wide as the widest AES implementation. CFB1, CFB8
//! and OFB are serial both ways.

use crate::block::{BlockCipher, BlockCipher64, Counter, Direction, xor_into};
use crate::error::Unspecified;
use crate::platform::zeroize::overwrite;

const BATCH: usize = 32;

/// A cipher with `N`-byte blocks, as these modes use it: every
/// [`BlockCipher`] (`N = 16`) and [`BlockCipher64`] (`N = 8`).
pub(crate) trait Blocks<const N: usize> {
    fn encrypt_blocks(&self, blocks: &mut [[u8; N]]);

    fn decrypt_blocks(&self, blocks: &mut [[u8; N]]);

    fn encrypt_one(&self, block: [u8; N]) -> [u8; N];

    /// CBC decryption of `blocks` chained from `iv`.
    fn cbc_decrypt(&self, iv: [u8; N], blocks: &mut [[u8; N]]);

    /// CTR with the whole block a big-endian counter, left at the block
    /// after the last one used.
    fn ctr(&self, counter: &mut [u8; N], data: &mut [u8]);
}

impl<C: BlockCipher> Blocks<16> for C {
    fn encrypt_blocks(&self, blocks: &mut [[u8; 16]]) {
        BlockCipher::encrypt_blocks(self, blocks);
    }

    fn decrypt_blocks(&self, blocks: &mut [[u8; 16]]) {
        BlockCipher::decrypt_blocks(self, blocks);
    }

    fn encrypt_one(&self, block: [u8; 16]) -> [u8; 16] {
        self.encrypt_block(block)
    }

    fn cbc_decrypt(&self, iv: [u8; 16], blocks: &mut [[u8; 16]]) {
        BlockCipher::cbc_decrypt(self, iv, blocks);
    }

    fn ctr(&self, counter: &mut [u8; 16], data: &mut [u8]) {
        BlockCipher::ctr(self, counter, Counter::Be128, data);
    }
}

impl<C: BlockCipher64> Blocks<8> for C {
    fn encrypt_blocks(&self, blocks: &mut [[u8; 8]]) {
        BlockCipher64::encrypt_blocks(self, blocks);
    }

    fn decrypt_blocks(&self, blocks: &mut [[u8; 8]]) {
        BlockCipher64::decrypt_blocks(self, blocks);
    }

    fn encrypt_one(&self, block: [u8; 8]) -> [u8; 8] {
        self.encrypt_block(block)
    }

    fn cbc_decrypt(&self, iv: [u8; 8], blocks: &mut [[u8; 8]]) {
        cbc_decrypt_blocks(self, iv, blocks);
    }

    fn ctr(&self, counter: &mut [u8; 8], data: &mut [u8]) {
        let mut keystream = [[0; 8]; BATCH];
        for batch in data.chunks_mut(BATCH * 8) {
            let used = keystream
                .get_mut(..batch.len().div_ceil(8))
                .unwrap_or_default();
            for block in used.iter_mut() {
                *block = *counter;
                *counter = u64::from_be_bytes(*counter).wrapping_add(1).to_be_bytes();
            }
            BlockCipher64::encrypt_blocks(self, used);
            xor_into(batch, used.as_flattened());
        }
        overwrite(&mut keystream, [[0; 8]; BATCH]);
    }
}

const fn whole_blocks<const N: usize>(data: &mut [u8]) -> Result<&mut [[u8; N]], Unspecified> {
    match data.as_chunks_mut::<N>() {
        (blocks, []) => Ok(blocks),
        _ => Err(Unspecified),
    }
}

pub(crate) fn ecb_encrypt<const N: usize, C: Blocks<N>>(
    cipher: &C,
    data: &mut [u8],
) -> Result<(), Unspecified> {
    cipher.encrypt_blocks(whole_blocks(data)?);
    Ok(())
}

pub(crate) fn ecb_decrypt<const N: usize, C: Blocks<N>>(
    cipher: &C,
    data: &mut [u8],
) -> Result<(), Unspecified> {
    cipher.decrypt_blocks(whole_blocks(data)?);
    Ok(())
}

/// The IV block as a big-endian counter.
pub(crate) fn ctr<const N: usize, C: Blocks<N>>(cipher: &C, iv: [u8; N], data: &mut [u8]) {
    let mut counter = iv;
    cipher.ctr(&mut counter, data);
}

/// `C_i = E(P_i ^ C_{i-1})`.
pub(crate) fn cbc_encrypt<const N: usize, C: Blocks<N>>(
    cipher: &C,
    iv: [u8; N],
    data: &mut [u8],
) -> Result<(), Unspecified> {
    let mut chain = iv;
    for block in whole_blocks(data)? {
        xor_into(&mut chain, block);
        chain = cipher.encrypt_one(chain);
        *block = chain;
    }
    Ok(())
}

/// `P_i = D(C_i) ^ C_{i-1}`.
pub(crate) fn cbc_decrypt<const N: usize, C: Blocks<N>>(
    cipher: &C,
    iv: [u8; N],
    data: &mut [u8],
) -> Result<(), Unspecified> {
    cipher.cbc_decrypt(iv, whole_blocks(data)?);
    Ok(())
}

/// [`Blocks::cbc_decrypt`] a batch at a time, through `decrypt_blocks`.
pub(crate) fn cbc_decrypt_blocks<const N: usize, C: Blocks<N>>(
    cipher: &C,
    iv: [u8; N],
    blocks: &mut [[u8; N]],
) {
    let mut previous = [[0; N]; BATCH];
    let mut chain = iv;
    for batch in blocks.chunks_mut(BATCH) {
        let previous = previous.get_mut(..batch.len()).unwrap_or_default();
        // The batch shifted by a block, not threaded through `chain`: that
        // is a store-to-load chain across the batch.
        if let Some((first, rest)) = previous.split_first_mut() {
            *first = chain;
            rest.iter_mut().zip(batch.iter()).for_each(|(p, c)| *p = *c);
        }
        if let Some(last) = batch.last() {
            chain = *last;
        }
        cipher.decrypt_blocks(batch);
        batch
            .iter_mut()
            .zip(previous.iter())
            .for_each(|(b, p)| xor_into(b, p));
    }
}

/// `C_i = P_i ^ E(C_{i-1})`; a final partial segment uses a prefix.
pub(crate) fn cfb_encrypt<const N: usize, C: Blocks<N>>(cipher: &C, iv: [u8; N], data: &mut [u8]) {
    let mut chain = iv;
    for segment in data.chunks_mut(N) {
        let keystream = cipher.encrypt_one(chain);
        xor_into(segment, &keystream);
        chain
            .iter_mut()
            .zip(segment.iter())
            .for_each(|(c, s)| *c = *s);
    }
}

/// `P_i = C_i ^ E(C_{i-1})`: the cipher inputs are all known, so batched.
pub(crate) fn cfb_decrypt<const N: usize, C: Blocks<N>>(cipher: &C, iv: [u8; N], data: &mut [u8]) {
    let mut keystream = [[0; N]; BATCH];
    let mut chain = iv;
    for batch in data.chunks_mut(BATCH.wrapping_mul(N)) {
        let blocks = batch.len().div_ceil(N);
        let keystream = keystream.get_mut(..blocks).unwrap_or_default();
        // Not `chunks`: zipping it divides by a runtime chunk size.
        let (whole, _) = batch.as_chunks::<N>();
        // As in `cbc_decrypt`; a partial tail takes the last whole segment.
        if let Some((first, rest)) = keystream.split_first_mut() {
            *first = chain;
            rest.iter_mut().zip(whole).for_each(|(k, s)| *k = *s);
        }
        if let Some(last) = whole.last() {
            chain = *last;
        }
        cipher.encrypt_blocks(keystream);
        xor_into(batch, keystream.as_flattened());
    }
    overwrite(&mut keystream, [[0; N]; BATCH]);
}

/// `O_j = E(O_{j-1})`, `C_j = P_j ^ O_j` (§6.4), with `register` holding
/// `O_{j-1}`; a final partial segment uses a prefix. Its own inverse.
pub(crate) fn ofb<const N: usize, C: Blocks<N>>(
    cipher: &C,
    register: &mut [u8; N],
    data: &mut [u8],
) {
    for segment in data.chunks_mut(N) {
        *register = cipher.encrypt_one(*register);
        xor_into(segment, register);
    }
}

/// CFB8 (§6.3, `s = 8`): each byte is XOR-ed with the top byte of
/// `E(register)`, then its ciphertext is shifted into `register`.
pub(crate) fn cfb8<const N: usize, C: Blocks<N>>(
    cipher: &C,
    register: &mut [u8; N],
    data: &mut [u8],
    direction: Direction,
) {
    for byte in data {
        let input = *byte;
        *byte ^= keystream_head(cipher, *register);
        let ciphertext = if direction == Direction::Encrypt {
            *byte
        } else {
            input
        };
        *register = core::array::from_fn(|i| {
            register
                .get(i.wrapping_add(1))
                .copied()
                .unwrap_or(ciphertext)
        });
    }
}

/// CFB1 (§6.3, `s = 1`): as CFB8, a bit at a time, most significant first.
pub(crate) fn cfb1<const N: usize, C: Blocks<N>>(
    cipher: &C,
    register: &mut [u8; N],
    data: &mut [u8],
    direction: Direction,
) {
    for byte in data {
        let input = *byte;
        let mut output = 0;
        for shift in (0..8).rev() {
            let in_bit = (input >> shift) & 1;
            let out_bit = in_bit ^ (keystream_head(cipher, *register) >> 7);
            output |= out_bit << shift;
            let mut carry = if direction == Direction::Encrypt {
                out_bit
            } else {
                in_bit
            };
            for r in register.iter_mut().rev() {
                let top = *r >> 7;
                *r = *r << 1 | carry;
                carry = top;
            }
        }
        *byte = output;
    }
}

/// The first byte of `E(register)`. Not inlined: inside the CFB8 and CFB1
/// loops, LLVM hoists the cipher's tier dispatch into a jump target spilled
/// to the stack, which asm-audit can't resolve.
#[inline(never)]
fn keystream_head<const N: usize, C: Blocks<N>>(cipher: &C, register: [u8; N]) -> u8 {
    cipher.encrypt_one(register).first().copied().unwrap_or(0)
}
