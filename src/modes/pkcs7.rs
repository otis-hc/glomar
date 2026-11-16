//! PKCS#7 padding (RFC 5652 §6.3) for 16- and 8-byte blocks, and ISO/IEC
//! 10126-2 unpadding. The block length is public.

use crate::block::{BLOCK_LEN, Block};
use crate::platform::ct::Choice;

/// `n` bytes of value `n`, with `n = block - len mod block` (RFC 5652
/// §6.3), for a `block` of 8 or 16 bytes.
pub(crate) fn padding(len: usize, block: usize) -> Padding {
    let [low, ..] = len.to_le_bytes();
    let [block, ..] = block.to_le_bytes();
    let n = block.wrapping_sub(low & block.wrapping_sub(1));
    Padding {
        bytes: [n; BLOCK_LEN],
        len: usize::from(n),
    }
}

pub(crate) struct Padding {
    bytes: Block,
    len: usize,
}

impl AsRef<[u8]> for Padding {
    fn as_ref(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or_default()
    }
}

/// `log2(block)` for 8- and 16-byte blocks; not `trailing_zeros`, which
/// asm-audit refuses (not DOIT).
const fn log2(block: usize) -> u32 {
    if block == 8 { 3 } else { 4 }
}

/// The last `block` bytes of `data`, if it has them.
fn last_block(data: &[u8], block: usize) -> Option<&[u8]> {
    data.get(data.len().checked_sub(block)?..)
        .filter(|last| !last.is_empty())
}

/// Whether `data` ends in valid padding for `block`-byte blocks (8 or 16),
/// and its length without it. The last block is checked without branching
/// on its contents.
pub(crate) fn unpad(data: &[u8], block: usize) -> (Choice, usize) {
    let Some(last) = last_block(data, block) else {
        return (Choice::from_bit(0), 0);
    };
    let n = last.last().copied().unwrap_or(0);
    let n32 = u32::from(n);
    // Nonzero unless 1 <= n <= block.
    let mut bad = n32.wrapping_sub(1) >> log2(block);
    for (from_end, &byte) in (1..=u32::MAX).zip(last.iter().rev()) {
        // 1 exactly when `from_end <= n`: the byte is padding.
        let [inside, ..] = ((n32.wrapping_sub(from_end) >> 31) ^ 1).to_le_bytes();
        bad |= u32::from(Choice::from_bit(inside).mask() & (byte ^ n));
    }
    let valid = Choice::is_zero(u64::from(bad));
    let len = data.len().wrapping_sub(usize::from(n & valid.mask()));
    (valid, len)
}

/// As [`unpad`] for ISO/IEC 10126-2 padding, whose bytes before the length
/// are random: only the length byte is checked.
pub(crate) fn unpad_iso10126(data: &[u8], block: usize) -> (Choice, usize) {
    let Some(&n) = last_block(data, block).and_then(<[u8]>::last) else {
        return (Choice::from_bit(0), 0);
    };
    let valid = Choice::is_zero(u64::from(u32::from(n).wrapping_sub(1) >> log2(block)));
    let len = data.len().wrapping_sub(usize::from(n & valid.mask()));
    (valid, len)
}
