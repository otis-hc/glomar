//! `A S` and `S' A` with AVX2 (Intel Intrinsics Guide): [`super::matrix`]'s
//! products, sixteen 16-bit coefficients per register, mod `2^16` as there.

use super::matrix::{BLOCK_ROWS, Block};
use super::{NBAR, Rows};
use crate::platform::array::copy;
use crate::platform::cpu;
use crate::platform::simd::arch::{
    __m256i, _mm256_add_epi16, _mm256_hadd_epi16, _mm256_mullo_epi16, _mm256_permute2x128_si256,
    _mm256_set1_epi16, _mm256_setzero_si256,
};
use crate::platform::simd::{load_i16x16, load_u8x32, store_i16x16};

cpu::kernel! { FrodoAvx2 =>
    pub(super) fn mul_as(block: &Block, s: &Rows, n: usize) -> [[i16; NBAR]; BLOCK_ROWS] {
        mul_as_avx2(block, s, n)
    }
}

cpu::kernel! { FrodoAvx2 =>
    pub(super) fn mul_sa(block: &Block, s: &[[i16; BLOCK_ROWS]; NBAR], acc: &mut Rows, n: usize) {
        mul_sa_avx2(block, s, acc, n);
    }
}

/// The block's rows, sixteen coefficients at a time.
fn chunks(block: &Block, n: usize) -> [&[[u8; 32]]; BLOCK_ROWS] {
    let len = n.wrapping_mul(2);
    block
        .each_ref()
        .map(|row| row.get(..len).unwrap_or_default().as_chunks::<32>().0)
}

/// Two rows of `S^T` against the four rows of the block per pass: eight
/// accumulators, six loads per eight products. Each row's eight sums are
/// then reduced together.
#[target_feature(enable = "avx2")]
fn mul_as_avx2(block: &Block, s: &Rows, n: usize) -> [[i16; NBAR]; BLOCK_ROWS] {
    let [a0, a1, a2, a3] = chunks(block, n);
    let mut sums = [[_mm256_setzero_si256(); NBAR]; BLOCK_ROWS];
    for (k, [s0, s1]) in (0..).step_by(2).zip(s.as_chunks::<2>().0) {
        let s0 = s0.get(..n).unwrap_or_default().as_chunks::<16>().0;
        let s1 = s1.get(..n).unwrap_or_default().as_chunks::<16>().0;
        let mut acc = [_mm256_setzero_si256(); 2 * BLOCK_ROWS];
        let columns = s0.iter().zip(s1).zip(a0).zip(a1).zip(a2).zip(a3);
        for (((((x0, x1), y0), y1), y2), y3) in columns {
            let (x0, x1) = (load_i16x16(x0), load_i16x16(x1));
            for ([p0, p1], y) in acc.as_chunks_mut::<2>().0.iter_mut().zip([y0, y1, y2, y3]) {
                let y = load_u8x32(y);
                *p0 = _mm256_add_epi16(*p0, _mm256_mullo_epi16(y, x0));
                *p1 = _mm256_add_epi16(*p1, _mm256_mullo_epi16(y, x1));
            }
        }
        for (row, pair) in sums.iter_mut().zip(acc.as_chunks::<2>().0) {
            copy(row.get_mut(k..).unwrap_or_default(), pair);
        }
    }
    let mut out = [[0; NBAR]; BLOCK_ROWS];
    for (out, row) in out.iter_mut().zip(&sums) {
        *out = sum_lanes(row);
    }
    out
}

/// Each of eight registers' sixteen lanes summed: three rounds of VPHADDW
/// leave register `k`'s sum split across lane `k` of both halves.
#[target_feature(enable = "avx2")]
fn sum_lanes(v: &[__m256i; NBAR]) -> [i16; NBAR] {
    let [v0, v1, v2, v3, v4, v5, v6, v7] = *v;
    let low = _mm256_hadd_epi16(_mm256_hadd_epi16(v0, v1), _mm256_hadd_epi16(v2, v3));
    let high = _mm256_hadd_epi16(_mm256_hadd_epi16(v4, v5), _mm256_hadd_epi16(v6, v7));
    let h = _mm256_hadd_epi16(low, high);
    let lanes = store_i16x16(_mm256_add_epi16(h, _mm256_permute2x128_si256::<0x01>(h, h)));
    let mut out = [0; NBAR];
    copy(&mut out, &lanes);
    out
}

/// Two rows of `S'` per pass, each coefficient against the block's rows
/// broadcast: four loads and two stores per eight products.
#[target_feature(enable = "avx2")]
fn mul_sa_avx2(block: &Block, s: &[[i16; BLOCK_ROWS]; NBAR], acc: &mut Rows, n: usize) {
    let [a0, a1, a2, a3] = chunks(block, n);
    for ([s0, s1], [acc0, acc1]) in s.as_chunks::<2>().0.iter().zip(acc.as_chunks_mut::<2>().0) {
        let [s00, s01, s02, s03] = *s0;
        let [s10, s11, s12, s13] = *s1;
        let c0 = [
            _mm256_set1_epi16(s00),
            _mm256_set1_epi16(s01),
            _mm256_set1_epi16(s02),
            _mm256_set1_epi16(s03),
        ];
        let c1 = [
            _mm256_set1_epi16(s10),
            _mm256_set1_epi16(s11),
            _mm256_set1_epi16(s12),
            _mm256_set1_epi16(s13),
        ];
        let out0 = acc0
            .get_mut(..n)
            .unwrap_or_default()
            .as_chunks_mut::<16>()
            .0;
        let out1 = acc1
            .get_mut(..n)
            .unwrap_or_default()
            .as_chunks_mut::<16>()
            .0;
        let columns = out0.iter_mut().zip(out1).zip(a0).zip(a1).zip(a2).zip(a3);
        for (((((o0, o1), y0), y1), y2), y3) in columns {
            let (mut x0, mut x1) = (load_i16x16(o0), load_i16x16(o1));
            for ((c0, c1), y) in c0.iter().zip(&c1).zip([y0, y1, y2, y3]) {
                let y = load_u8x32(y);
                x0 = _mm256_add_epi16(x0, _mm256_mullo_epi16(*c0, y));
                x1 = _mm256_add_epi16(x1, _mm256_mullo_epi16(*c1, y));
            }
            *o0 = store_i16x16(x0);
            *o1 = store_i16x16(x1);
        }
    }
}
