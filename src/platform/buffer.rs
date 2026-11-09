//! Splitting a byte stream into fixed-size blocks.

use super::array::copy;
use super::zeroize::overwrite;

/// Buffers a partial block between `update` calls. Wiped on drop (best
/// effort).
#[derive(Clone)]
pub(crate) struct BlockBuffer<const B: usize> {
    bytes: [u8; B],
    len: usize,
}

impl<const B: usize> BlockBuffer<B> {
    pub(crate) const fn new() -> Self {
        // `update` never ends on empty blocks.
        const { assert!(B > 0) };
        Self {
            bytes: [0; B],
            len: 0,
        }
    }

    /// Bytes buffered, always `< B`.
    pub(crate) const fn len(&self) -> usize {
        self.len
    }

    /// The buffered bytes, zero-padded to a block.
    pub(crate) fn padded(&self) -> [u8; B] {
        let mut block = self.bytes;
        block.iter_mut().skip(self.len).for_each(|byte| *byte = 0);
        block
    }

    /// FIPS 180-4 §5.1's padding of the buffered bytes: `0x80`, zeros, then
    /// `length` ending the last block. One block, or two where `length`
    /// does not fit after the `0x80`, so the kernel gets them in one call.
    /// The blocks hold message bytes: the caller wipes them.
    pub(crate) fn md_tail(&self, length: &[u8]) -> ([[u8; B]; 2], usize) {
        let mut tail = [self.padded(), [0; B]];
        let flat = tail.as_flattened_mut();
        if let Some(byte) = flat.get_mut(self.len) {
            *byte = 0x80;
        }
        let fits = self.len.wrapping_add(1).saturating_add(length.len()) <= B;
        let (blocks, end) = if fits { (1, B) } else { (2, B.wrapping_mul(2)) };
        let start = end.saturating_sub(length.len());
        copy(flat.get_mut(start..end).unwrap_or_default(), length);
        (tail, blocks)
    }

    /// Appends `data`, handing every completed block to `compress`.
    ///
    /// Walks the input block by block: `as_chunks` would divide the length by
    /// `B`, which LLVM leaves as a `div` instruction at `opt-level = "z"`.
    pub(crate) fn update(&mut self, data: &[u8], mut compress: impl FnMut(&[u8; B])) {
        let mut data = data;
        if self.len != 0 {
            let free = self.bytes.get_mut(self.len..).unwrap_or_default();
            let taken = free.len().min(data.len());
            copy(free, data);
            self.len = self.len.wrapping_add(taken);
            data = data.get(taken..).unwrap_or_default();
            if self.len < B {
                return;
            }
            compress(&self.bytes);
            self.len = 0;
        }
        while let Some((block, rest)) = data.split_first_chunk::<B>() {
            compress(block);
            data = rest;
        }
        self.len = data.len();
        copy(&mut self.bytes, data);
    }

    /// As [`Self::update`], handing each run of whole blocks to `compress`
    /// at once. `B` must be a power of two, so `as_chunks` is a shift.
    pub(crate) fn update_runs(&mut self, data: &[u8], mut compress: impl FnMut(&[[u8; B]])) {
        const { assert!(B.is_power_of_two()) };
        let mut data = data;
        if self.len != 0 {
            let free = self.bytes.get_mut(self.len..).unwrap_or_default();
            let taken = free.len().min(data.len());
            copy(free, data);
            self.len = self.len.wrapping_add(taken);
            data = data.get(taken..).unwrap_or_default();
            if self.len < B {
                return;
            }
            compress(core::slice::from_ref(&self.bytes));
            self.len = 0;
        }
        let (blocks, rest) = data.as_chunks::<B>();
        if !blocks.is_empty() {
            compress(blocks);
        }
        self.len = rest.len();
        copy(&mut self.bytes, rest);
    }
}

impl<const B: usize> Drop for BlockBuffer<B> {
    fn drop(&mut self) {
        overwrite(&mut self.bytes, [0; B]);
    }
}

/// `chunks_exact(n)` without its panic on `n == 0`, which yields nothing
/// here: the form that stays panic-free when `n` is not a constant.
pub(crate) fn blocks<T>(mut rest: &[T], n: usize) -> impl Iterator<Item = &[T]> {
    core::iter::from_fn(move || {
        let (block, tail) = rest.split_at_checked(n).filter(|_| n > 0)?;
        rest = tail;
        Some(block)
    })
}

/// [`blocks`], mutably.
pub(crate) fn blocks_mut<T>(mut rest: &mut [T], n: usize) -> impl Iterator<Item = &mut [T]> {
    core::iter::from_fn(move || {
        if n == 0 {
            return None;
        }
        let (block, tail) = core::mem::take(&mut rest).split_at_mut_checked(n)?;
        rest = tail;
        Some(block)
    })
}
