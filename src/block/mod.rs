//! 128-bit block ciphers, and what their modes share.
//!
//! A cipher implements [`BlockCipher`]: a constructor and whole-block
//! encryption and decryption. Every mode in [`crate::modes`] is generic over
//! it. The provided methods are the modes' hot loops (CTR, XEX, GCM's GCTR
//! with GHASH); a cipher with a fused kernel for one overrides it, and the
//! default here is the portable reference.
//!
//! Wide-block ciphers (e.g. Threefish's 256-1024-bit blocks) get a sibling
//! trait when they arrive: these modes are defined for 128-bit blocks. The
//! 64-bit ciphers implement [`BlockCipher64`], which only the SP
//! 800-38A modes take.

pub(crate) mod affine;
mod gf128;
pub(crate) mod sbox;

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
        const LOW: u128 = 0xffff_ffff;
        let n = u128::from(n);
        let wrap32 = |x: u128| x & !LOW | x.wrapping_add(n) & LOW;
        // Whole-block stores: a 4-byte one would fail to forward to the
        // 16-byte load of the next block.
        *block = match self {
            Self::Be128 => u128::from_be_bytes(*block).wrapping_add(n).to_be_bytes(),
            Self::Be32 => wrap32(u128::from_be_bytes(*block)).to_be_bytes(),
            Self::Le32 => wrap32(u128::from_le_bytes(*block)).to_le_bytes(),
        };
    }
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

    /// CBC decryption of `blocks` chained from `iv` (SP 800-38A §6.2).
    fn cbc_decrypt(&self, iv: Block, blocks: &mut [Block]) {
        crate::modes::sp800_38a::cbc_decrypt_blocks(self, iv, blocks);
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

/// A block cipher with 64-bit blocks: 3DES, CAST5, IDEA and Blowfish, for
/// legacy protocols only, and Magma.
pub(crate) trait BlockCipher64: Sized {
    /// Expands `key`; `None` if its length does not suit the cipher.
    fn new(key: &[u8]) -> Option<Self>;

    fn encrypt_block(&self, block: [u8; 8]) -> [u8; 8];

    fn decrypt_block(&self, block: [u8; 8]) -> [u8; 8];

    fn encrypt_blocks(&self, blocks: &mut [[u8; 8]]) {
        for block in blocks {
            *block = self.encrypt_block(*block);
        }
    }

    fn decrypt_blocks(&self, blocks: &mut [[u8; 8]]) {
        for block in blocks {
            *block = self.decrypt_block(*block);
        }
    }
}

/// A 64-bit block as its big-endian halves.
pub(crate) const fn halves64(block: [u8; 8]) -> (u32, u32) {
    let [b0, b1, b2, b3, b4, b5, b6, b7] = block;
    (
        u32::from_be_bytes([b0, b1, b2, b3]),
        u32::from_be_bytes([b4, b5, b6, b7]),
    )
}

/// [`halves64`]'s inverse.
pub(crate) const fn join64(left: u32, right: u32) -> [u8; 8] {
    let ([b0, b1, b2, b3], [b4, b5, b6, b7]) = (left.to_be_bytes(), right.to_be_bytes());
    [b0, b1, b2, b3, b4, b5, b6, b7]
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
    // A block in registers: through the batch, a tail pays for zeroing and
    // wiping all of it.
    if data.len() <= BLOCK_LEN {
        let mut keystream = cipher.encrypt_block(*counter);
        kind.advance(counter, 1);
        let output = padded_le(data) ^ u128::from_le_bytes(keystream);
        crate::platform::array::copy(data, &output.to_le_bytes());
        overwrite(&mut keystream, [0; BLOCK_LEN]);
        return;
    }
    let mut keystream = [[0; BLOCK_LEN]; BATCH];
    // In a local: through `counter`, LLVM reloads it after each store, and the
    // load waits on a failed store forward.
    let mut next = *counter;
    for chunk in data.chunks_mut(BATCH * BLOCK_LEN) {
        let blocks = chunk.len().div_ceil(BLOCK_LEN);
        let used = keystream.get_mut(..blocks).unwrap_or_default();
        for block in used.iter_mut() {
            *block = next;
            kind.advance(&mut next, 1);
        }
        cipher.encrypt_blocks(used);
        xor_into(chunk, used.as_flattened());
    }
    *counter = next;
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

/// `bytes`, at most 16, zero-padded to a block and read little-endian, by
/// overlapping loads: a block copied together byte by byte stalls the load
/// that reads it whole.
pub(crate) fn padded_le(bytes: &[u8]) -> u128 {
    let at = |k: usize| u32::try_from(bytes.len().wrapping_sub(k).wrapping_mul(8)).unwrap_or(128);
    if let (Some(lo), Some(hi)) = (bytes.first_chunk::<8>(), bytes.last_chunk::<8>()) {
        let hi = u128::from(u64::from_le_bytes(*hi)).checked_shl(at(8));
        u128::from(u64::from_le_bytes(*lo)) | hi.unwrap_or(0)
    } else if let (Some(lo), Some(hi)) = (bytes.first_chunk::<4>(), bytes.last_chunk::<4>()) {
        let hi = u128::from(u32::from_le_bytes(*hi)).checked_shl(at(4));
        u128::from(u32::from_le_bytes(*lo)) | hi.unwrap_or(0)
    } else {
        match *bytes {
            [a] => u128::from(a),
            [a, b] => u128::from(u16::from_le_bytes([a, b])),
            [a, b, c] => u128::from(u16::from_le_bytes([a, b])) | u128::from(c) << 16,
            _ => 0,
        }
    }
}

pub(crate) fn xor_into(dst: &mut [u8], src: &[u8]) {
    for (d, s) in dst.iter_mut().zip(src) {
        *d ^= s;
    }
}
