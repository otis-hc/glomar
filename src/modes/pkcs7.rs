//! PKCS#7 padding (RFC 5652 §6.3) for 16-byte blocks, and ISO/IEC 10126-2
//! unpadding.

use crate::block::{BLOCK_LEN, Block};
use crate::platform::ct::Choice;

/// `n` bytes of value `n`, with `n = 16 - len mod 16` (RFC 5652 §6.3).
pub(crate) fn padding(len: usize) -> Padding {
    let [low, ..] = len.to_le_bytes();
    let n = 16u8.wrapping_sub(low & 15);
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

/// Whether `data` ends in valid padding, and its length without it. The
/// last block is checked without branching on its contents.
pub(crate) fn unpad(data: &[u8]) -> (Choice, usize) {
    let Some((_, last)) = data.split_last_chunk::<BLOCK_LEN>() else {
        return (Choice::from_bit(0), 0);
    };
    let [.., n] = *last;
    let n32 = u32::from(n);
    // Nonzero unless 1 <= n <= 16.
    let mut bad = n32.wrapping_sub(1) >> 4;
    for (from_end, &byte) in (1u32..).zip(last.iter().rev()) {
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
pub(crate) fn unpad_iso10126(data: &[u8]) -> (Choice, usize) {
    let Some((_, &[.., n])) = data.split_last_chunk::<BLOCK_LEN>() else {
        return (Choice::from_bit(0), 0);
    };
    let valid = Choice::is_zero(u64::from(u32::from(n).wrapping_sub(1) >> 4));
    let len = data.len().wrapping_sub(usize::from(n & valid.mask()));
    (valid, len)
}
