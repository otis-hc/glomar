//! Affine maps over GF(2) on bytes, for the ciphers whose S-boxes are AES's
//! inversion between two of them (SM4, ARIA, SEED): `S(x) = POST ·
//! S_AES(PRE · x ^ c) ^ d`.

use crate::aes::soft::Planes;

/// Rows of an 8x8 matrix over GF(2): bit `j` of row `i` maps input bit `j`
/// to output bit `i`.
pub(crate) type Matrix = [u8; 8];

#[cfg_attr(
    not(any(
        target_feature = "sse2",
        all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon"
        )
    )),
    allow(dead_code, reason = "only ARIA's soft tier on these targets")
)]
pub(crate) const IDENTITY: Matrix = [1, 2, 4, 8, 16, 32, 64, 128];

/// `m · x`.
pub(crate) const fn mul(m: Matrix, x: u8) -> u8 {
    let mut out = 0;
    let mut bit = 1u8;
    let mut rows: &[u8] = &m;
    while let [row, rest @ ..] = rows {
        if (*row & x).count_ones() & 1 == 1 {
            out |= bit;
        }
        bit = bit.rotate_left(1);
        rows = rest;
    }
    out
}

/// AES's affine map `L` (FIPS 197 §5.1.1), before its constant `0x63`.
#[cfg_attr(not(target_feature = "sse2"), allow(dead_code, reason = "x86 only"))]
pub(crate) const AES_L: Matrix = [0xf1, 0xe3, 0xc7, 0x8f, 0x1f, 0x3e, 0x7c, 0xf8];

/// `a · b`: `b`, then `a`.
#[cfg_attr(not(target_feature = "sse2"), allow(dead_code, reason = "x86 only"))]
pub(crate) const fn product(a: Matrix, b: Matrix) -> Matrix {
    let mut out = [0; 8];
    let mut column = 1u8;
    while column != 0 {
        let image = mul(a, mul(b, column));
        let (mut rows, mut i): (&mut [u8], u32) = (&mut out, 0);
        while let [row, rest @ ..] = rows {
            if image.wrapping_shr(i) & 1 == 1 {
                *row |= column;
            }
            (rows, i) = (rest, i.wrapping_add(1));
        }
        column = column.wrapping_shl(1);
    }
    out
}

/// `m` as GF2P8AFFINEQB takes it: the row of output bit `i` in byte `7 - i`
/// of the little-endian qword.
#[cfg_attr(not(target_feature = "sse2"), allow(dead_code, reason = "x86 only"))]
pub(crate) const fn gfni_matrix(m: Matrix) -> u64 {
    u64::from_be_bytes(m)
}

/// `m · x ^ c` for each nibble `x`, low (with `c`) and high: the
/// byte-lookup (PSHUFB, TBL) tables of the affine map.
#[cfg_attr(
    not(any(
        target_feature = "sse2",
        all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon"
        )
    )),
    allow(dead_code, reason = "vector tiers only")
)]
pub(crate) const fn nibble_tables(m: Matrix, c: u8) -> [[u8; 16]; 2] {
    let (mut low, mut high) = ([0; 16], [0; 16]);
    let (mut lows, mut highs): (&mut [u8], &mut [u8]) = (&mut low, &mut high);
    let mut x = 0u8;
    while let ([l, l_rest @ ..], [h, h_rest @ ..]) = (lows, highs) {
        *l = mul(m, x) ^ c;
        *h = mul(m, x.rotate_left(4));
        (lows, highs, x) = (l_rest, h_rest, x.wrapping_add(1));
    }
    [low, high]
}

/// An affine map per byte position mod 4 on [`crate::aes::soft`]'s bit
/// planes, whose byte `p` is bit `p` of each plane: plane `i` of the output
/// is `c_i ^ XOR_j (x_j & mask_ij)`, the masks selecting the positions whose
/// map has bit `j` in row `i`. As cheap as one map on every byte.
pub(crate) struct PositionAffine {
    masks: [[u64; 8]; 8],
    constant: [u64; 8],
}

impl PositionAffine {
    /// Bits `0, 4, 8, ...`: positions `0 mod 4`.
    const CLASS: u64 = 0x1111_1111_1111_1111;

    /// The map `maps[k]` on the positions `k mod 4`.
    pub(crate) const fn new(maps: [(Matrix, u8); 4]) -> Self {
        let mut masks = [[0; 8]; 8];
        let mut constant = [0; 8];
        let mut maps_left: &[(Matrix, u8)] = &maps;
        let mut class = Self::CLASS;
        while let [(m, c), maps_rest @ ..] = maps_left {
            let (mut rows, mut row_masks): (&[u8], &mut [[u64; 8]]) = (m, &mut masks);
            let mut consts: &mut [u64] = &mut constant;
            let mut i = 0u32;
            while let ([row, rows_rest @ ..], [row_mask, masks_rest @ ..], [k, consts_rest @ ..]) =
                (rows, row_masks, consts)
            {
                let mut cells: &mut [u64] = row_mask;
                let mut j = 0u32;
                while let [cell, cells_rest @ ..] = cells {
                    if row.wrapping_shr(j) & 1 == 1 {
                        *cell |= class;
                    }
                    (cells, j) = (cells_rest, j.wrapping_add(1));
                }
                if c.wrapping_shr(i) & 1 == 1 {
                    *k |= class;
                }
                (rows, row_masks, consts, i) =
                    (rows_rest, masks_rest, consts_rest, i.wrapping_add(1));
            }
            (maps_left, class) = (maps_rest, class.wrapping_shl(1));
        }
        Self { masks, constant }
    }

    pub(crate) fn apply(&self, x: &Planes) -> Planes {
        let mut out = self.constant;
        for (plane, row) in out.iter_mut().zip(&self.masks) {
            for (input, mask) in x.iter().zip(row) {
                *plane ^= input & mask;
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aes::soft::{pack, unpack};

    #[test]
    fn product_composes() {
        let (a, b, x): (Matrix, Matrix, u8) = rand::random();
        assert_eq!(mul(product(a, b), x), mul(a, mul(b, x)));
        assert_eq!(product(IDENTITY, a), a);
    }

    /// Each byte position gets its own map.
    #[test]
    fn position_affine_matches_mul() {
        let maps: [(Matrix, u8); 4] = core::array::from_fn(|_| (rand::random(), rand::random()));
        let blocks: [[u8; 16]; 4] = rand::random();
        let got = unpack(PositionAffine::new(maps).apply(&pack(&blocks)));
        for (got, block) in got.iter().zip(&blocks) {
            for ((g, x), (m, c)) in got.iter().zip(block).zip(maps.iter().cycle()) {
                assert_eq!(*g, mul(*m, *x) ^ c);
            }
        }
    }
}
