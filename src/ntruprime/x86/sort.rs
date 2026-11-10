//! `crypto_sort_uint32` with AVX2: a bitonic network, eight lanes a
//! register, on the list padded with `u32::MAX` to a power of two. A sorted
//! list is unique, so this sorts as the reference's Batcher network does.
//!
//! Every comparator is ascending: a merge of `2^s` elements first exchanges
//! `e` with its mirror `e ^ (2^s - 1)`, then each `e` with `e ^ 2^b`, `b`
//! from `s - 2` down. Element `e` sits in lane `e mod 8` of register
//! `e / 8`, so distances of 8 and more pair whole registers, and smaller
//! ones pair lanes of one register.

use crate::ntruprime::P_MAX;
use crate::platform::cpu;
use crate::platform::simd::arch::{
    __m256i, _mm256_blend_epi32, _mm256_max_epu32, _mm256_min_epu32, _mm256_permute2x128_si256,
    _mm256_permutevar8x32_epi32, _mm256_set_epi32, _mm256_setzero_si256, _mm256_shuffle_epi32,
};
use crate::platform::simd::{load_u32x8, store_u32x8};

const ROWS: usize = P_MAX.next_power_of_two() >> 3;

cpu::kernel! { NtruPrimeAvx2 =>
    pub(in crate::ntruprime) fn sort(x: &mut [u32]) {
        sort_avx2(x);
    }
}

#[target_feature(enable = "avx2")]
fn sort_avx2(x: &mut [u32]) {
    let mut len = 8;
    while len < x.len() {
        len <<= 1;
    }
    let mut rows = [_mm256_setzero_si256(); ROWS];
    let rows = rows.get_mut(..len >> 3).unwrap_or_default();
    let (whole, tail) = x.as_chunks::<8>();
    let mut last = [u32::MAX; 8];
    for (l, &v) in last.iter_mut().zip(tail) {
        *l = v;
    }
    let padding = core::iter::repeat([u32::MAX; 8]);
    let chunks = whole.iter().copied().chain([last]).chain(padding);
    for (row, chunk) in rows.iter_mut().zip(chunks) {
        *row = load_u32x8(&chunk);
    }

    for row in rows.iter_mut() {
        *row = lanes::<1, false>(*row);
        *row = lanes::<2, true>(*row);
        *row = lanes::<1, false>(*row);
        *row = lanes::<4, true>(*row);
        *row = lanes::<2, false>(*row);
        *row = lanes::<1, false>(*row);
    }
    let mut block = 2usize;
    while block <= rows.len() {
        mirror(rows, block);
        let mut distance = block >> 2;
        while distance > 0 {
            across(rows, distance);
            distance >>= 1;
        }
        for row in rows.iter_mut() {
            *row = lanes::<4, false>(*row);
            *row = lanes::<2, false>(*row);
            *row = lanes::<1, false>(*row);
        }
        block <<= 1;
    }

    // The padding sorted to the end.
    let (whole, tail) = x.as_chunks_mut::<8>();
    let mut rows = rows.iter();
    for (chunk, row) in whole.iter_mut().zip(rows.by_ref()) {
        *chunk = store_u32x8(*row);
    }
    if let Some(&row) = rows.next() {
        for (t, v) in tail.iter_mut().zip(store_u32x8(row)) {
            *t = v;
        }
    }
}

/// Lane `l` against lane `l ^ D`, or with `MIRROR` against `l ^ (2D - 1)`;
/// the lower lane keeps the minimum.
#[target_feature(enable = "avx2")]
fn lanes<const D: u32, const MIRROR: bool>(a: __m256i) -> __m256i {
    let partner = match (D, MIRROR) {
        (1, _) => _mm256_shuffle_epi32::<0xb1>(a),
        (2, false) => _mm256_shuffle_epi32::<0x4e>(a),
        (2, true) => _mm256_shuffle_epi32::<0x1b>(a),
        (_, false) => _mm256_permute2x128_si256::<0x01>(a, a),
        (_, true) => reverse(a),
    };
    let (low, high) = (_mm256_min_epu32(a, partner), _mm256_max_epu32(a, partner));
    match D {
        1 => _mm256_blend_epi32::<0xaa>(low, high),
        2 => _mm256_blend_epi32::<0xcc>(low, high),
        _ => _mm256_blend_epi32::<0xf0>(low, high),
    }
}

#[target_feature(enable = "avx2")]
fn reverse(a: __m256i) -> __m256i {
    _mm256_permutevar8x32_epi32(a, _mm256_set_epi32(0, 1, 2, 3, 4, 5, 6, 7))
}

/// Each row of the lower half of every `block` rows against its mirror in
/// the upper half, lanes reversed.
#[target_feature(enable = "avx2")]
fn mirror(rows: &mut [__m256i], block: usize) {
    for pair in blocks(rows, block) {
        let (low, high) = pair.split_at_mut(block >> 1);
        for (a, b) in low.iter_mut().zip(high.iter_mut().rev()) {
            let partner = reverse(*b);
            (*a, *b) = (
                _mm256_min_epu32(*a, partner),
                reverse(_mm256_max_epu32(*a, partner)),
            );
        }
    }
}

/// Each row against the row `distance` above, in blocks of `2 distance`.
#[target_feature(enable = "avx2")]
fn across(rows: &mut [__m256i], distance: usize) {
    for pair in blocks(rows, distance << 1) {
        let (low, high) = pair.split_at_mut(distance);
        for (a, b) in low.iter_mut().zip(high.iter_mut()) {
            (*a, *b) = (_mm256_min_epu32(*a, *b), _mm256_max_epu32(*a, *b));
        }
    }
}

/// `rows` in blocks of `size`, a power of two dividing its length: as
/// `chunks_exact_mut`, without its division.
fn blocks(rows: &mut [__m256i], size: usize) -> impl Iterator<Item = &mut [__m256i]> {
    let mut rest = rows;
    core::iter::from_fn(move || {
        let (block, more) = core::mem::take(&mut rest).split_at_mut_checked(size)?;
        rest = more;
        Some(block)
    })
}
