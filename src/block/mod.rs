//! 128-bit block ciphers, and what their modes share.
//!
//! A cipher implements [`BlockCipher`]: a constructor and whole-block
//! encryption and decryption. Every mode in [`crate::modes`] is generic over
//! it. The provided methods are the modes' hot loops (CTR, XEX, GCM's GCTR
//! with GHASH); a cipher with a fused kernel for one overrides it, and the
//! default here is the portable reference.
//!
//! Wide-block ciphers (e.g. Threefish's 256-1024-bit blocks) get a sibling
//! trait when they arrive: these modes are defined for 128-bit blocks.

mod gf128;

pub(crate) use gf128::{dbl, double};

use crate::platform::zeroize::overwrite;
use crate::polyval::Hash;

pub(crate) const BLOCK_LEN: usize = 16;
pub(crate) type Block = [u8; BLOCK_LEN];

/// Blocks per batch in the portable loops: as many as VAES-512 runs at once.
const BATCH: usize = 32;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Direction {
    Encrypt,
    Decrypt,
}

/// How a CTR counter block advances.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Counter {
    /// The whole block as a 128-bit big-endian integer (SP 800-38A, CCM, SIV).
    Be128,
    /// The last four bytes as a 32-bit big-endian integer (`inc32`, GCM).
    Be32,
    /// The first four bytes as a 32-bit little-endian integer (GCM-SIV).
    Le32,
}

impl Counter {
    /// Advances `block` by `n` steps. The 32-bit counters wrap mod `2^32`.
    pub(crate) fn advance(self, block: &mut Block, n: u64) {
        let low = low32(n);
        match self {
            Self::Be128 => {
                *block = u128::from_be_bytes(*block)
                    .wrapping_add(u128::from(n))
                    .to_be_bytes();
            }
            Self::Be32 => {
                if let Some((_, tail)) = block.split_last_chunk_mut::<4>() {
                    *tail = u32::from_be_bytes(*tail).wrapping_add(low).to_be_bytes();
                }
            }
            Self::Le32 => {
                if let Some((head, _)) = block.split_first_chunk_mut::<4>() {
                    *head = u32::from_le_bytes(*head).wrapping_add(low).to_le_bytes();
                }
            }
        }
    }
}

/// `n mod 2^32`.
fn low32(n: u64) -> u32 {
    u32::try_from(n & 0xffff_ffff).unwrap_or(0)
}

/// A block cipher with 128-bit blocks.
pub(crate) trait BlockCipher: Sized {
    /// Expands `key`; `None` if its length does not suit the cipher.
    fn new(key: &[u8]) -> Option<Self>;

    /// Encrypts each block in place (ECB on whole blocks).
    fn encrypt_blocks(&self, blocks: &mut [Block]);

    /// Decrypts each block in place.
    fn decrypt_blocks(&self, blocks: &mut [Block]);

    fn encrypt_block(&self, block: Block) -> Block {
        let mut blocks = [block];
        self.encrypt_blocks(&mut blocks);
        let [out] = blocks;
        out
    }

    fn decrypt_block(&self, block: Block) -> Block {
        let mut blocks = [block];
        self.decrypt_blocks(&mut blocks);
        let [out] = blocks;
        out
    }

    /// XORs `data` with the keystream `E(counter), E(counter + 1), ...` and
    /// leaves `counter` at the block after the last one used.
    fn ctr(&self, counter: &mut Block, kind: Counter, data: &mut [u8]) {
        portable_ctr(self, counter, kind, data);
    }

    /// XEX (IEEE 1619 §5.3.1): `E(P_j ^ T_j) ^ T_j` (or `D` for decryption)
    /// with `T_{j+1} = T_j α`, tweaks read little-endian. Returns the tweak
    /// after the last block.
    fn xex(&self, direction: Direction, tweak: u128, blocks: &mut [Block]) -> u128 {
        portable_xex(self, direction, tweak, blocks)
    }

    /// GCM's `GCTR` with `inc32` counters, and GHASH over the ciphertext
    /// (SP 800-38D §7.1 steps 3-5): the output when encrypting, the input
    /// when decrypting. A partial last block is zero-padded into the hash.
    fn gctr_ghash(
        &self,
        counter: &mut Block,
        data: &mut [u8],
        ghash: &mut Hash<'_>,
        direction: Direction,
    ) {
        portable_gctr_ghash(self, counter, data, ghash, direction);
    }
}

/// [`BlockCipher::ctr`] through `encrypt_blocks`, a batch at a time.
pub(crate) fn portable_ctr<C: BlockCipher>(
    cipher: &C,
    counter: &mut Block,
    kind: Counter,
    data: &mut [u8],
) {
    if data.is_empty() {
        return;
    }
    let mut keystream = [[0; BLOCK_LEN]; BATCH];
    for chunk in data.chunks_mut(BATCH * BLOCK_LEN) {
        let blocks = chunk.len().div_ceil(BLOCK_LEN);
        let used = keystream.get_mut(..blocks).unwrap_or_default();
        for block in used.iter_mut() {
            *block = *counter;
            kind.advance(counter, 1);
        }
        cipher.encrypt_blocks(used);
        xor_into(chunk, used.as_flattened());
    }
    overwrite(&mut keystream, [[0; BLOCK_LEN]; BATCH]);
}

/// [`BlockCipher::xex`] through `encrypt_blocks` or `decrypt_blocks`.
pub(crate) fn portable_xex<C: BlockCipher>(
    cipher: &C,
    direction: Direction,
    mut tweak: u128,
    blocks: &mut [Block],
) -> u128 {
    let mut tweaks = [0u128; BATCH];
    for batch in blocks.chunks_mut(BATCH) {
        for (t, block) in tweaks.iter_mut().zip(batch.iter_mut()) {
            *t = tweak;
            tweak = double(tweak);
            *block = (u128::from_le_bytes(*block) ^ *t).to_le_bytes();
        }
        match direction {
            Direction::Encrypt => cipher.encrypt_blocks(batch),
            Direction::Decrypt => cipher.decrypt_blocks(batch),
        }
        for (t, block) in tweaks.iter().zip(batch.iter_mut()) {
            *block = (u128::from_le_bytes(*block) ^ t).to_le_bytes();
        }
    }
    overwrite(&mut tweaks, [0; BATCH]);
    tweak
}

/// [`BlockCipher::gctr_ghash`] as CTR and GHASH, one after the other.
pub(crate) fn portable_gctr_ghash<C: BlockCipher>(
    cipher: &C,
    counter: &mut Block,
    data: &mut [u8],
    ghash: &mut Hash<'_>,
    direction: Direction,
) {
    if data.is_empty() {
        return;
    }
    if direction == Direction::Decrypt {
        ghash.update_padded(data);
    }
    cipher.ctr(counter, Counter::Be32, data);
    if direction == Direction::Encrypt {
        ghash.update_padded(data);
    }
}

pub(crate) fn xor_into(dst: &mut [u8], src: &[u8]) {
    for (d, s) in dst.iter_mut().zip(src) {
        *d ^= s;
    }
}
