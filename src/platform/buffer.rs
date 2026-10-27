//! Splitting a byte stream into fixed-size blocks.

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

    /// Appends `data`, handing every completed block to `compress`.
    ///
    /// Walks the input block by block: `as_chunks` would divide the length by
    /// `B`, which LLVM leaves as a `div` instruction at `opt-level = "z"`.
    pub(crate) fn update(&mut self, data: &[u8], mut compress: impl FnMut(&[u8; B])) {
        let mut data = data;
        if self.len != 0 {
            let free = self.bytes.iter_mut().skip(self.len);
            let taken = free.zip(data).map(|(dst, &src)| *dst = src).count();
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
        self.len = self
            .bytes
            .iter_mut()
            .zip(data)
            .map(|(dst, &src)| *dst = src)
            .count();
    }

    /// As [`Self::update`], handing each run of whole blocks to `compress`
    /// at once. `B` must be a power of two, so `as_chunks` is a shift.
    pub(crate) fn update_runs(&mut self, data: &[u8], mut compress: impl FnMut(&[[u8; B]])) {
        const { assert!(B.is_power_of_two()) };
        let mut data = data;
        if self.len != 0 {
            let free = self.bytes.iter_mut().skip(self.len);
            let taken = free.zip(data).map(|(dst, &src)| *dst = src).count();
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
        self.len = self
            .bytes
            .iter_mut()
            .zip(rest)
            .map(|(dst, &src)| *dst = src)
            .count();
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
