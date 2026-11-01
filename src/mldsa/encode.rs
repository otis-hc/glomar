//! FIPS 204's bit packing (§7.1) for polynomials in `[0, q)`, and the hint
//! encoding (Algorithms 20, 21).

use super::poly::{N, Poly, caddq};
use crate::bits;

/// `SimpleBitPack(w, 2^bits - 1)` (Algorithm 16).
pub(crate) fn simple_pack(f: &Poly, bits: u32, out: &mut [u8]) {
    bits::pack(f.iter().map(|&a| a.cast_unsigned()), bits, out);
}

/// `SimpleBitUnpack(v, 2^bits - 1)` (Algorithm 18).
pub(crate) fn simple_unpack(bytes: &[u8], bits: u32) -> Poly {
    let mut values = bits::unpack(bytes, bits);
    core::array::from_fn(|_| values.next().unwrap_or(0).cast_signed())
}

/// `BitPack(w, a, b)` (Algorithm 17): `b - w` in `bits` bits, for `w` in
/// `(-q, q)`, `[-a, b]` once taken mod `q`, and `b` below `2^20`.
pub(crate) fn pack(f: &Poly, b: i32, bits: u32, out: &mut [u8]) {
    let values = f.iter().map(|&w| caddq(b.wrapping_sub(w)).cast_unsigned());
    bits::pack(values, bits, out);
}

/// `BitUnpack(v, a, b)` (Algorithm 19), in `[0, q)`, and whether every
/// value was in `[-a, b]`: within `bits` bits, `b - w` can exceed `a + b`.
pub(crate) fn unpack(bytes: &[u8], a: i32, b: i32, bits: u32) -> (Poly, bool) {
    let mut values = bits::unpack(bytes, bits);
    let mut in_range = true;
    let f = core::array::from_fn(|_| {
        let v = values.next().unwrap_or(0).cast_signed();
        in_range &= v <= a.wrapping_add(b);
        caddq(b.wrapping_sub(v))
    });
    (f, in_range)
}

/// `HintBitPack(h)` (Algorithm 20) into `ω + K` bytes; `false` if `h` has
/// more than `ω` ones.
pub(crate) fn hint_pack<const K: usize>(h: &[[bool; N]; K], omega: usize, out: &mut [u8]) -> bool {
    let (positions, ends) = out.split_at_mut(omega.min(out.len()));
    positions.fill(0);
    let mut slots = positions.iter_mut();
    let mut index = 0u8;
    for (row, end) in h.iter().zip(ends) {
        for (j, _) in (0u8..=255).zip(row).filter(|(_, set)| **set) {
            let Some(slot) = slots.next() else {
                return false;
            };
            *slot = j;
            index = index.wrapping_add(1);
        }
        *end = index;
    }
    true
}

/// `HintBitUnpack(y)` (Algorithm 21); `None` (`⊥`) for a malformed
/// encoding: positions not strictly increasing within a polynomial, or
/// counts out of order, past `ω`, or followed by nonzero padding.
pub(crate) fn hint_unpack<const K: usize>(y: &[u8], omega: usize) -> Option<[[bool; N]; K]> {
    let (positions, ends) = y.split_at_checked(omega)?;
    let mut h = [[false; N]; K];
    let mut index = 0;
    for (row, &end) in h.iter_mut().zip(ends) {
        let end = usize::from(end);
        if end < index || end > omega {
            return None;
        }
        let row_positions = positions.get(index..end)?;
        if row_positions.windows(2).any(|w| w.first() >= w.last()) {
            return None;
        }
        for &j in row_positions {
            *row.get_mut(usize::from(j))? = true;
        }
        index = end;
    }
    positions.get(index..)?.iter().all(|&p| p == 0).then_some(h)
}
