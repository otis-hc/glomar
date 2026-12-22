//! Streebog in software: the S-box on bit planes, and the matrix a power of
//! `x` at a time on the bytes of `u64` lanes.

use super::{C, Words, matrix};
use crate::aes::soft::bit_planes;
use crate::gost::pi::pi;
use crate::platform::zeroize::overwrite;

/// Bit `7 - k` of `MATRIX[m][b]` as a mask, by `k`, `m` and `b`.
static MASKS: [[Words; 8]; 8] = {
    let mut masks = [[[0; 8]; 8]; 8];
    let mut rest: &mut [u64] = masks.as_flattened_mut().as_flattened_mut();
    let mut i = 0usize;
    while let [mask, tail @ ..] = rest {
        let (k, m, b) = (i >> 6, i >> 3 & 7, i & 7);
        if matrix(m, b) << k & 0x80 != 0 {
            *mask = u64::MAX;
        }
        (rest, i) = (tail, i.wrapping_add(1));
    }
    masks
};

pub(super) fn g(h: &mut Words, n: &Words, m: &Words) {
    let mut key = lps(&xor(h, n));
    let mut state = *m;
    for c in &C {
        state = lps(&xor(&state, &key));
        key = lps(&xor(&key, c));
    }
    *h = xor(h, &xor(m, &xor(&state, &key)));
    overwrite(&mut key, [0; 8]);
    overwrite(&mut state, [0; 8]);
}

fn xor(a: &Words, b: &Words) -> Words {
    let mut out = *a;
    out.iter_mut().zip(b).for_each(|(o, b)| *o ^= b);
    out
}

fn lps(x: &Words) -> Words {
    let mut s = *x;
    bit_planes(&mut s);
    s = pi(&s);
    bit_planes(&mut s);
    let mut rows = [0; 8];
    for masks in &MASKS {
        rows = rows.map(double);
        for (word, masks) in s.iter().zip(masks) {
            for (row, mask) in rows.iter_mut().zip(masks) {
                *row ^= word & mask;
            }
        }
    }
    transpose(&mut rows);
    rows
}

/// Each byte times `x`.
const fn double(x: u64) -> u64 {
    let top = x >> 7 & 0x0101_0101_0101_0101;
    (x & 0x7f7f_7f7f_7f7f_7f7f) << 1 ^ top.wrapping_mul(0x1d)
}

/// Byte `j` of word `i` to byte `i` of word `j`.
const fn transpose([w0, w1, w2, w3, w4, w5, w6, w7]: &mut Words) {
    const fn swap(a: &mut u64, b: &mut u64, shift: u32, mask: u64) {
        let t = (*a >> shift ^ *b) & mask;
        *b ^= t;
        *a ^= t << shift;
    }
    const BYTES: u64 = 0x00ff_00ff_00ff_00ff;
    const PAIRS: u64 = 0x0000_ffff_0000_ffff;
    const HALVES: u64 = 0xffff_ffff;
    swap(w0, w1, 8, BYTES);
    swap(w2, w3, 8, BYTES);
    swap(w4, w5, 8, BYTES);
    swap(w6, w7, 8, BYTES);
    swap(w0, w2, 16, PAIRS);
    swap(w1, w3, 16, PAIRS);
    swap(w4, w6, 16, PAIRS);
    swap(w5, w7, 16, PAIRS);
    swap(w0, w4, 32, HALVES);
    swap(w1, w5, 32, HALVES);
    swap(w2, w6, 32, HALVES);
    swap(w3, w7, 32, HALVES);
}
