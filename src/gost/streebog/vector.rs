//! Streebog on byte shuffles, for every vector tier: word `m` of the state
//! and of the key alternate byte by byte in lane `m`, so each lookup of a
//! nibble in a multiplication table serves both. The matrix is two lookups
//! per lane and row; a 16-bit transpose then makes the rows' bytes words.

use super::{C, matrix, mul};
use crate::gost::pi::tables::{OMEGA_L, OMEGA_R_EXP};

/// Byte shuffle: the bytes of a lane's two words, alternating.
pub(super) const ZIP: [u8; 16] = [0, 8, 1, 9, 2, 10, 3, 11, 4, 12, 5, 13, 6, 14, 7, 15];
/// [`ZIP`]'s inverse.
pub(super) const UNZIP: [u8; 16] = [0, 2, 4, 6, 8, 10, 12, 14, 1, 3, 5, 7, 9, 11, 13, 15];
/// Byte shuffle: the key's bytes in the state's places, and zeros.
pub(super) const KEY_TO_STATE: [u8; 16] = [
    1, 0x80, 3, 0x80, 5, 0x80, 7, 0x80, 9, 0x80, 11, 0x80, 13, 0x80, 15, 0x80,
];
/// The key's bytes.
pub(super) const KEY: [u8; 16] = [
    0, 0xff, 0, 0xff, 0, 0xff, 0, 0xff, 0, 0xff, 0, 0xff, 0, 0xff, 0, 0xff,
];

/// By row `b`, register `j` and lane: `MATRIX[m][b]` times each half of `ω`,
/// for the lane's word `m = j + REGS · lane`.
pub(super) type Tables<const REGS: usize, const LANES: usize> = [[[[[u8; 16]; LANES]; 2]; REGS]; 8];

pub(super) const fn tables<const REGS: usize, const LANES: usize>() -> Tables<REGS, LANES> {
    let mut out = [[[[[0; 16]; LANES]; 2]; REGS]; 8];
    let mut rest: &mut [[u8; 16]] = out.as_flattened_mut().as_flattened_mut().as_flattened_mut();
    let mut i = 0usize;
    while let [table, tail @ ..] = rest {
        let lane_bits = LANES.trailing_zeros();
        let lane = i & LANES.wrapping_sub(1);
        let half = i >> lane_bits & 1;
        let j = i.wrapping_shr(lane_bits.wrapping_add(1)) & REGS.wrapping_sub(1);
        let m = j.wrapping_add(REGS.wrapping_mul(lane));
        let c = matrix(m, i >> 4);
        *table = if half == 0 { OMEGA_L } else { OMEGA_R_EXP };
        let mut bytes: &mut [u8] = table;
        while let [byte, bytes_tail @ ..] = bytes {
            *byte = mul(c, *byte);
            bytes = bytes_tail;
        }
        (rest, i) = (tail, i.wrapping_add(1));
    }
    out
}

/// `C`, in the key's places.
pub(super) type Constants<const REGS: usize, const LANES: usize> = [[[[u8; 16]; LANES]; REGS]; 12];

pub(super) const fn constants<const REGS: usize, const LANES: usize>() -> Constants<REGS, LANES> {
    let mut out = [[[[0; 16]; LANES]; REGS]; 12];
    let mut sets: &mut [[[[u8; 16]; LANES]; REGS]] = &mut out;
    let mut constants: &[[u64; 8]] = &C;
    while let ([set, sets_tail @ ..], [c, constants_tail @ ..]) = (sets, constants) {
        let mut lanes: &mut [[u8; 16]] = set.as_flattened_mut();
        let mut i = 0usize;
        while let [lane, lanes_tail @ ..] = lanes {
            let at = i & LANES.wrapping_sub(1);
            let j = i.wrapping_shr(LANES.trailing_zeros());
            let mut word = j.wrapping_add(REGS.wrapping_mul(at));
            let mut words: &[u64] = c;
            while let ([_, words_tail @ ..], 1..) = (words, word) {
                (words, word) = (words_tail, word.wrapping_sub(1));
            }
            if let [w, ..] = words {
                let [b0, b1, b2, b3, b4, b5, b6, b7] = w.to_le_bytes();
                *lane = [0, b0, 0, b1, 0, b2, 0, b3, 0, b4, 0, b5, 0, b6, 0, b7];
            }
            (lanes, i) = (lanes_tail, i.wrapping_add(1));
        }
        (sets, constants) = (sets_tail, constants_tail);
    }
    out
}

/// `g` on the operations of [`crate::gost::simd`] in scope. `$rows` turns
/// the eight rows, whose lanes are partial sums, into the registers of the
/// next round.
macro_rules! rounds {
    ($width:ident, $feature:literal, $rows:ident) => {
        use super::*;
        use crate::gost::pi::tables;
        use crate::gost::simd::$width::*;

        const REGS: usize = 8 >> LANES.trailing_zeros();
        static TABLES: Tables<REGS, LANES> = tables();
        static CONSTANTS: Constants<REGS, LANES> = constants();

        vector_pi!($feature);

        #[target_feature(enable = $feature)]
        pub(super) fn g(h: &mut Words, n: &Words, m: &Words) {
            let (state_key, zip) = (splat(&KEY_TO_STATE), splat(&ZIP));
            // The words of `a`, and of `b` in the key's places.
            let load_pair = |a: &Words, b: &Words| {
                let mut lanes = [[[0; 16]; LANES]; REGS];
                let mut words = a.iter().zip(b);
                for at in 0..LANES {
                    for (register, (&a, &b)) in lanes.iter_mut().zip(&mut words) {
                        if let Some(lane) = register.get_mut(at) {
                            *lane = (u128::from(b) << 64 | u128::from(a)).to_le_bytes();
                        }
                    }
                }
                let out = lanes.each_ref().map(|x| shuffle(load(x), zip));
                overwrite(&mut lanes, [[[0; 16]; LANES]; REGS]);
                out
            };
            let mut hn = *h;
            hn.iter_mut().zip(n).for_each(|(h, n)| *h ^= n);
            let mut x = lps(load_pair(&[0; 8], &hn));
            for (x, m) in x.iter_mut().zip(load_pair(m, &[0; 8])) {
                *x = xor(and(*x, splat(&KEY)), m);
            }
            for constants in &CONSTANTS {
                for (x, c) in x.iter_mut().zip(constants) {
                    *x = xor(xor(*x, shuffle(*x, state_key)), load(c));
                }
                x = lps(x);
            }
            let mut lanes = x.map(|x| store(shuffle(x, splat(&UNZIP))));
            for at in 0..LANES {
                let pairs = lanes.iter().filter_map(|register| register.get(at));
                let words = h.iter_mut().zip(m).skip(REGS.wrapping_mul(at));
                for ((h, m), lane) in words.zip(pairs) {
                    let [state, key] = halves(lane);
                    *h ^= m ^ state ^ key;
                }
            }
            overwrite(&mut lanes, [[[0; 16]; LANES]; REGS]);
            overwrite(&mut hn, [0; 8]);
        }

        #[target_feature(enable = $feature)]
        #[inline]
        fn lps(x: [V; REGS]) -> [V; REGS] {
            let halves = x.map(|x| pi_halves(x));
            let mut rows = [set1(0); 8];
            for (row, tables) in rows.iter_mut().zip(&TABLES) {
                for ([l, r], [table_l, table_r]) in halves.iter().zip(tables) {
                    *row = xor(
                        *row,
                        xor(shuffle(load(table_l), *l), shuffle(load(table_r), *r)),
                    );
                }
            }
            $rows(rows)
        }
    };
}

/// A lane as its two words.
pub(super) fn halves(lane: &[u8; 16]) -> [u64; 2] {
    let mut out = [0; 2];
    for (word, bytes) in out.iter_mut().zip(lane.as_chunks::<8>().0) {
        *word = u64::from_le_bytes(*bytes);
    }
    out
}

/// The transpose of `[row; 8]` for one lane per register: three rounds of
/// interleaving rotate the index of each 16-bit element by three bits.
macro_rules! transpose_rows {
    ($feature:literal) => {
        #[target_feature(enable = $feature)]
        #[inline]
        fn transpose(mut x: [V; 8]) -> [V; 8] {
            for _ in 0..3 {
                let [x0, x1, x2, x3, x4, x5, x6, x7] = x;
                let ([a, b], [c, d]) = (zip16(x0, x4), zip16(x1, x5));
                let ([e, f], [g, h]) = (zip16(x2, x6), zip16(x3, x7));
                x = [a, b, c, d, e, f, g, h];
            }
            x
        }
    };
}

pub(super) use {rounds, transpose_rows};
