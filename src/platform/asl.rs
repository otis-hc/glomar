//! The bitvector operations of Arm's pseudocode (ASL, in the Arm ARM and
//! its machine-readable A64 ISA), for the Miri transcriptions of the
//! cryptographic instructions Miri cannot execute. A bitvector of up to 128
//! bits is a `u128` whose bit `i` is the ASL bit `i`; element 0 of a vector
//! register is its low bits. Compiled only under Miri.

/// `x[hi:lo]`, with its width.
pub(crate) const fn bits(x: u128, hi: u32, lo: u32) -> (u128, u32) {
    let width = hi - lo + 1;
    ((x >> lo) & mask(width), width)
}

/// `x[lo+:width]`.
pub(crate) const fn field(x: u128, lo: u32, width: u32) -> u128 {
    (x >> lo) & mask(width)
}

/// `x[lo+:width] = value`.
pub(crate) const fn set_field(x: u128, lo: u32, width: u32, value: u128) -> u128 {
    (x & !(mask(width) << lo)) | ((value & mask(width)) << lo)
}

/// `a :: b :: ...`, most significant first.
pub(crate) fn cat(parts: &[(u128, u32)]) -> u128 {
    parts.iter().fold(0, |acc, &(value, width)| {
        acc.checked_shl(width).unwrap_or(0) | (value & mask(width))
    })
}

/// `table[index*8+:8]`, for a table written as 128-bit rows, most
/// significant first (`row_F :: ... :: row_0`).
pub(crate) fn table_byte(rows_msb_first: &[u128; 16], index: u8) -> u8 {
    let row = rows_msb_first[15 - usize::from(index >> 4)];
    u8::try_from(field(row, u32::from(index & 15) * 8, 8)).unwrap()
}

const fn mask(width: u32) -> u128 {
    if width >= 128 {
        u128::MAX
    } else {
        (1 << width) - 1
    }
}
