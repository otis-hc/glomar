//! MGM, the Multilinear Galois Mode (RFC 9058), on 128-bit and 64-bit block
//! ciphers: CTR from `E(0 || ICN)`, and a tag from the sum of `H_i ⊗ B_i`
//! over the padded associated data, ciphertext and lengths, where `H_i`
//! encrypts a second counter from `E(1 || ICN)`.
//!
//! Every `H_i` is a fresh block, so the mode costs two cipher calls a block.
//! They run through the cipher together, those of the associated data and
//! the lengths with the data's, and the products are reduced once, at the
//! end.

mod product;

use super::sp800_38a::Blocks;
use super::{Aead, bits, tag_matches};
use crate::block::{BLOCK_LEN, Block, BlockCipher, BlockCipher64, Direction, xor_into};
use crate::platform::array::copy;
use crate::platform::cpu::ClmulTier;
use crate::platform::ct::Choice;
use crate::platform::zeroize::{Zeroize, overwrite};

/// Blocks under each counter per call of the cipher.
const BATCH: usize = 16;

/// What the two block lengths, `N` bytes, do differently.
pub(crate) trait Cipher<const N: usize>: Blocks<N> + Sized {
    /// `Σ H_i ⊗ B_i`, not reduced.
    type Sum: Copy + Default + Zeroize;

    fn new(key: &[u8]) -> Option<Self>;

    /// `incr_r`: the right half plus `n`, mod `2^(4N)` (§3).
    fn add_right(block: [u8; N], n: u32) -> [u8; N];

    /// `incr_l`: the left half plus `n`, mod `2^(4N)`.
    fn add_left(block: [u8; N], n: u32) -> [u8; N];

    /// `len(A) || len(C)` in bits; `None` if their sum reaches `2^(4N)`.
    fn lengths(aad: usize, input: usize) -> Option<[u8; N]>;

    /// Adds `h_i ⊗ b_i` to `sum` for each pair.
    fn accumulate(tier: ClmulTier, sum: Self::Sum, h: &[[u8; N]], b: &[[u8; N]]) -> Self::Sum;

    fn reduce(sum: Self::Sum) -> [u8; N];
}

impl<C: BlockCipher> Cipher<16> for C {
    type Sum = [u128; 2];

    fn new(key: &[u8]) -> Option<Self> {
        BlockCipher::new(key)
    }

    fn add_right(block: Block, n: u32) -> Block {
        let (left, right) = halves(block);
        join(left, right.wrapping_add(u64::from(n)))
    }

    fn add_left(block: Block, n: u32) -> Block {
        let (left, right) = halves(block);
        join(left.wrapping_add(u64::from(n)), right)
    }

    fn lengths(aad: usize, input: usize) -> Option<Block> {
        bits(aad).checked_add(bits(input))?;
        Some(join(bits(aad), bits(input)))
    }

    fn accumulate(tier: ClmulTier, sum: Self::Sum, h: &[Block], b: &[Block]) -> Self::Sum {
        product::sum128(tier, sum, h, b)
    }

    fn reduce(sum: Self::Sum) -> Block {
        product::reduce128(sum).to_be_bytes()
    }
}

impl<C: BlockCipher64> Cipher<8> for C {
    type Sum = u128;

    fn new(key: &[u8]) -> Option<Self> {
        BlockCipher64::new(key)
    }

    fn add_right(block: [u8; 8], n: u32) -> [u8; 8] {
        let (left, right) = crate::block::halves64(block);
        crate::block::join64(left, right.wrapping_add(n))
    }

    fn add_left(block: [u8; 8], n: u32) -> [u8; 8] {
        let (left, right) = crate::block::halves64(block);
        crate::block::join64(left.wrapping_add(n), right)
    }

    fn lengths(aad: usize, input: usize) -> Option<[u8; 8]> {
        let half = |len| u32::try_from(bits(len)).ok();
        let (aad, input) = (half(aad)?, half(input)?);
        aad.checked_add(input)?;
        Some(crate::block::join64(aad, input))
    }

    fn accumulate(tier: ClmulTier, sum: u128, h: &[[u8; 8]], b: &[[u8; 8]]) -> u128 {
        product::sum64(tier, sum, h, b)
    }

    fn reduce(sum: u128) -> [u8; 8] {
        product::reduce64(sum).to_be_bytes()
    }
}

const fn halves(block: Block) -> (u64, u64) {
    let (right, left) = crate::polyval::soft::split(u128::from_be_bytes(block));
    (left, right)
}

fn join(left: u64, right: u64) -> Block {
    crate::polyval::soft::join(right, left).to_be_bytes()
}

pub(crate) struct Key<C, const N: usize>(C);

impl<C: Cipher<N>, const N: usize> Aead for Key<C, N> {
    fn new(key: &[u8], tag_len: usize) -> Option<Self> {
        (tag_len <= N).then(|| C::new(key).map(Self)).flatten()
    }

    fn seal(&self, nonce: &[u8], aad: &[u8], in_out: &mut [u8]) -> Option<Block> {
        self.crypt(nonce, aad, in_out, Direction::Encrypt)
    }

    fn open(&self, nonce: &[u8], aad: &[u8], in_out: &mut [u8], tag: &[u8]) -> Choice {
        let ok = self
            .crypt(nonce, aad, in_out, Direction::Decrypt)
            .map_or_else(
                || Choice::from_bit(0),
                |expected| tag_matches(expected, tag),
            );
        // The caller's `Err` reveals the verdict anyway.
        if !ok.declassify() {
            in_out.fill(0);
        }
        ok
    }
}

impl<C: Cipher<N>, const N: usize> Key<C, N> {
    /// §4.1, or §4.2 before its comparison. The tag is the first `N` bytes.
    ///
    /// `None`, with `in_out` untouched, for what the RFC excludes: a nonce
    /// whose top bit is set, inputs that are both empty (their tag would not
    /// depend on the nonce) or that together reach `2^(4N)` bits.
    fn crypt(
        &self,
        nonce: &[u8],
        aad: &[u8],
        in_out: &mut [u8],
        direction: Direction,
    ) -> Option<Block> {
        let icn = <[u8; N]>::try_from(nonce).ok()?;
        if icn.first()? >> 7 != 0 || (aad.is_empty() && in_out.is_empty()) {
            return None;
        }
        let lengths = C::lengths(aad.len(), in_out.len())?;
        let tier = ClmulTier::get();

        let mut one = icn;
        *one.first_mut()? |= 0x80;
        let mut starts = [icn, one];
        self.0.encrypt_blocks(&mut starts);
        let [mut y, mut z] = starts;

        let mut sum = C::Sum::default();
        let mut scratch = [[0; N]; 3 * BATCH + 1];
        // The last batch of the associated data shares the first call with
        // the data, and the lengths the last.
        // Masks, not `Chunks::len` or `next_back`: at opt-level `z` those
        // divide by the batch with DIV.
        let batch = N.wrapping_mul(BATCH);
        let (alone, mut pending) =
            aad.split_at_checked(aad.len().saturating_sub(1) & batch.wrapping_neg())?;
        for chunk in alone.chunks(batch) {
            let h = scratch.get_mut(..chunk.len().div_ceil(N))?;
            z = counters(h, z, C::add_left);
            self.0.encrypt_blocks(h);
            sum = accumulate::<C, N>(tier, sum, h, chunk);
        }
        let mut rest = in_out;
        loop {
            let (chunk, tail) = rest.split_at_mut_checked(rest.len().min(batch))?;
            let last = tail.is_empty();
            let (blocks, pending_blocks) = (chunk.len().div_ceil(N), pending.len().div_ceil(N));
            let used = blocks
                .wrapping_mul(2)
                .wrapping_add(pending_blocks)
                .wrapping_add(usize::from(last));
            let all = scratch.get_mut(..used)?;
            // Keystream, then the `H_i` of the associated data, the data and
            // the lengths.
            let (keystream, h) = all.split_at_mut_checked(blocks)?;
            let (h_aad, h) = h.split_at_mut_checked(pending_blocks)?;
            let (h_data, h_lengths) = h.split_at_mut_checked(blocks)?;
            y = counters(keystream, y, C::add_right);
            z = counters(h_aad, z, C::add_left);
            z = counters(h_data, z, C::add_left);
            z = counters(h_lengths, z, C::add_left);
            self.0.encrypt_blocks(all);
            let (keystream, h) = all.split_at_checked(blocks)?;
            let (h_aad, h) = h.split_at_checked(pending_blocks)?;
            let (h_data, h_lengths) = h.split_at_checked(blocks)?;
            sum = accumulate::<C, N>(tier, sum, h_aad, pending);
            if direction == Direction::Decrypt {
                sum = accumulate::<C, N>(tier, sum, h_data, chunk);
            }
            xor_into(chunk, keystream.as_flattened());
            if direction == Direction::Encrypt {
                sum = accumulate::<C, N>(tier, sum, h_data, chunk);
            }
            if last {
                sum = C::accumulate(tier, sum, h_lengths, &[lengths]);
                break;
            }
            (pending, rest) = (&[], tail);
        }
        overwrite(&mut scratch, [[0; N]; 3 * BATCH + 1]);

        let mut tag = [0; BLOCK_LEN];
        copy(&mut tag, &self.0.encrypt_one(C::reduce(sum)));
        sum.zeroize();
        Some(tag)
    }
}

/// Fills `blocks` with the counters from `first`, returning the next.
fn counters<const N: usize>(
    blocks: &mut [[u8; N]],
    first: [u8; N],
    add: impl Fn([u8; N], u32) -> [u8; N],
) -> [u8; N] {
    let mut n = 0;
    for block in blocks {
        *block = add(first, n);
        n = n.wrapping_add(1);
    }
    add(first, n)
}

/// [`Cipher::accumulate`] over `data`, zero-padded to whole blocks.
fn accumulate<C: Cipher<N>, const N: usize>(
    tier: ClmulTier,
    sum: C::Sum,
    h: &[[u8; N]],
    data: &[u8],
) -> C::Sum {
    let (whole, tail) = data.as_chunks::<N>();
    let (h, last) = h.split_at(whole.len().min(h.len()));
    let sum = C::accumulate(tier, sum, h, whole);
    if tail.is_empty() {
        return sum;
    }
    let mut padded = [0; N];
    copy(&mut padded, tail);
    C::accumulate(tier, sum, last, &[padded])
}

#[cfg(test)]
pub(crate) mod tests;
