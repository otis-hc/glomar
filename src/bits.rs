//! Little-endian packing of `d`-bit integers: FIPS 203's `ByteEncode_d` and
//! `ByteDecode_d` (Algorithms 5, 6), and FIPS 204's `SimpleBitPack` and
//! `SimpleBitUnpack` (Algorithms 16, 18), which share one bit order. The
//! control flow depends only on `bits` and the lengths, never on the values.

/// Writes the low `bits` (1 to 24) bits of each value into `out`, least
/// significant bit first. Bits past the end of `out` are dropped.
pub(crate) fn pack(values: impl IntoIterator<Item = u32>, bits: u32, out: &mut [u8]) {
    let mask = mask(bits);
    let (words, tail) = out.as_chunks_mut::<4>();
    let (mut words, mut tail) = (words.iter_mut(), tail.iter_mut());
    let (mut acc, mut filled) = (0u64, 0u32);
    for value in values {
        acc |= u64::from(value & mask).wrapping_shl(filled);
        filled = filled.wrapping_add(bits);
        if filled >= 32 {
            let [b0, b1, b2, b3, ..] = acc.to_le_bytes();
            match words.next() {
                Some(word) => *word = [b0, b1, b2, b3],
                None => tail
                    .by_ref()
                    .zip([b0, b1, b2, b3])
                    .for_each(|(o, b)| *o = b),
            }
            acc >>= 32;
            filled = filled.wrapping_sub(32);
        }
    }
    let rest = words.flatten().chain(tail);
    let whole_bytes = usize::try_from(filled >> 3).unwrap_or(0);
    let whole_bytes = acc.to_le_bytes().into_iter().take(whole_bytes);
    rest.zip(whole_bytes).for_each(|(o, b)| *o = b);
}

/// The `bits`-bit (1 to 24) values packed in `input`, as [`pack`] wrote
/// them, until `input` runs out.
pub(crate) fn unpack(input: &[u8], bits: u32) -> impl Iterator<Item = u32> + '_ {
    let mask = mask(bits);
    let total = input.len().wrapping_mul(8);
    let width = usize::try_from(bits).unwrap_or(0);
    let mut bit = 0usize;
    core::iter::from_fn(move || {
        let next = bit.wrapping_add(width);
        if next > total {
            return None;
        }
        // Each value lies in the eight bytes from its first bit's.
        let bytes = input.get(bit >> 3..).unwrap_or_default();
        let window = bytes.first_chunk::<8>().copied().unwrap_or_else(|| {
            let mut tail = [0; 8];
            tail.iter_mut().zip(bytes).for_each(|(t, &b)| *t = b);
            tail
        });
        let [a, b, c, d, ..] = (u64::from_le_bytes(window) >> (bit & 7)).to_le_bytes();
        bit = next;
        Some(u32::from_le_bytes([a, b, c, d]) & mask)
    })
}

/// The bytes of 256 values packed at `bits` bits each: `32 * bits`, by
/// repeated addition, as `u32` has no const conversion to `usize`.
pub(crate) const fn poly_len(bits: u32) -> usize {
    let (mut len, mut left) = (0usize, bits);
    while left > 0 {
        len = len.wrapping_add(32);
        left = left.wrapping_sub(1);
    }
    len
}

const fn mask(bits: u32) -> u32 {
    u32::MAX.wrapping_shr(32u32.wrapping_sub(bits))
}

#[cfg(test)]
mod tests {
    #[test]
    fn unpack_inverts_pack() {
        for bits in 1..=24u32 {
            let values: [u32; 256] =
                core::array::from_fn(|_| rand::random::<u32>() & super::mask(bits));
            let mut packed = [0u8; 256 * 3];
            let packed = &mut packed[..32 * usize::try_from(bits).unwrap()];
            super::pack(values, bits, packed);
            assert!(super::unpack(packed, bits).eq(values), "{bits} bits");
        }
    }
}
