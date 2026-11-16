//! Four 8-to-32-bit S-boxes read at once in constant time, for CAST5 and
//! Blowfish.

use crate::platform::ct;

/// An S-box per lane: entry `i` holds `[S1[i], S2[i], S3[i], S4[i]]`.
pub(crate) type Table = [[u32; 4]; 256];

/// `[S1[a], S2[b], S3[c], S4[d]]` for `index = [a, b, c, d]`: a tree of
/// masked selects over all 256 entries, one level per index bit, lowest
/// first. Each select takes the four lanes, each under its own index.
pub(crate) fn lookup4(table: &Table, index: [u8; 4]) -> [u32; 4] {
    let index = u64::from(u32::from_be_bytes(index));
    // Lane `j` reads byte `j` of the big-endian index. Each mask goes through
    // a barrier: known to be 0 or all ones, LLVM unswitches the selects into
    // a branch on the index bit.
    let mask = |bit: u32| -> [u32; 4] {
        [24, 16, 8, 0].map(|shift: u32| {
            let set = index.wrapping_shr(shift.wrapping_add(bit)) & 1;
            let [.., b4, b5, b6, b7] = ct::opaque(0u64.wrapping_sub(set)).to_le_bytes();
            u32::from_le_bytes([b4, b5, b6, b7])
        })
    };
    let mut level = [[0u32; 4]; 128];
    let low = mask(0);
    for (out, [even, odd]) in level.iter_mut().zip(table.as_chunks::<2>().0) {
        *out = select(even, odd, &low);
    }
    for (bit, len) in (1..8).zip([64, 32, 16, 8, 4, 2, 1]) {
        let m = mask(bit);
        for i in 0..len {
            let pair = level.as_chunks::<2>().0.get(i).copied();
            let [even, odd] = pair.unwrap_or_default();
            if let Some(out) = level.get_mut(i) {
                *out = select(&even, &odd, &m);
            }
        }
    }
    let [out, ..] = level;
    out
}

/// `odd` in the lanes where `mask` is all ones, else `even`.
fn select(even: &[u32; 4], odd: &[u32; 4], mask: &[u32; 4]) -> [u32; 4] {
    let mut out = *even;
    for ((o, e), (d, m)) in out.iter_mut().zip(even).zip(odd.iter().zip(mask)) {
        *o = e ^ ((e ^ d) & m);
    }
    out
}

/// Four S-boxes as a [`Table`].
pub(crate) const fn interleave(boxes: [&[u32; 256]; 4]) -> Table {
    let mut out = [[0; 4]; 256];
    let [a, b, c, d] = boxes;
    let mut rows: (&[u32], &[u32], &[u32], &[u32]) = (a, b, c, d);
    let mut entries: &mut [[u32; 4]] = &mut out;
    while let (([w, a @ ..], [x, b @ ..], [y, c @ ..], [z, d @ ..]), [entry, rest @ ..]) =
        (rows, entries)
    {
        *entry = [*w, *x, *y, *z];
        (rows, entries) = ((a, b, c, d), rest);
    }
    out
}

#[cfg(test)]
#[test]
fn reads_each_lane_by_its_own_index() {
    let table: Table = core::array::from_fn(|_| rand::random());
    for _ in 0..256 {
        let index: [u8; 4] = rand::random();
        let want: [u32; 4] = core::array::from_fn(|j| table[usize::from(index[j])][j]);
        assert_eq!(lookup4(&table, index), want);
    }
}
