//! Argon2's `G` (RFC 9106 §3.5) on AVX2, laid out as the reference
//! implementation's `blamka-round-opt.h`. A register holds four words of
//! a row, and `P` runs on two states at once: two rows, a register per
//! quarter of each, whose diagonals are lane rotations; or the same two
//! columns of all eight rows, a column's quarter in the 128-bit halves of
//! two registers, whose diagonals are `VPALIGNR`s and a swap.

use super::Block;
use crate::blake2::x86::{rotr16, rotr24, rotr32, rotr63};
use crate::platform::cpu;
use crate::platform::simd::arch::{
    __m256i, _mm256_add_epi64, _mm256_alignr_epi8, _mm256_mul_epu32, _mm256_permute4x64_epi64,
    _mm256_setzero_si256, _mm256_xor_si256,
};
use crate::platform::simd::{load_u64x4, store_u64x4};

cpu::kernel! { Blake2Avx2 =>
    /// `out = G(x, y)`, or `out ^= G(x, y)` if `xor`.
    pub(super) fn compress(x: &Block, y: &Block, out: &mut Block, xor: bool) {
        compress_avx2(x, y, out, xor);
    }
}

#[target_feature(enable = "avx2")]
#[allow(clippy::many_single_char_names, reason = "RFC 9106's names")]
fn compress_avx2(x: &Block, y: &Block, out: &mut Block, xor: bool) {
    let mut r = [[_mm256_setzero_si256(); 4]; 8];
    for ((r, x), y) in r
        .as_flattened_mut()
        .iter_mut()
        .zip(x.0.as_chunks::<4>().0)
        .zip(y.0.as_chunks::<4>().0)
    {
        *r = _mm256_xor_si256(load_u64x4(x), load_u64x4(y));
    }
    let mut q = r;
    for [[a0, b0, c0, d0], [a1, b1, c1, d1]] in q.as_chunks_mut::<2>().0 {
        p_rows([a0, a1, b0, b1, c0, c1, d0, d1]);
    }
    let [r0, r1, r2, r3, r4, r5, r6, r7] = &mut q;
    for (((((((a0, a1), b0), b1), c0), c1), d0), d1) in r0
        .iter_mut()
        .zip(r1.iter_mut())
        .zip(r2.iter_mut())
        .zip(r3.iter_mut())
        .zip(r4.iter_mut())
        .zip(r5.iter_mut())
        .zip(r6.iter_mut())
        .zip(r7.iter_mut())
    {
        p_columns([a0, a1, b0, b1, c0, c1, d0, d1]);
    }
    for ((o, q), r) in out
        .0
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip(q.as_flattened())
        .zip(r.as_flattened())
    {
        let v = _mm256_xor_si256(*q, *r);
        *o = store_u64x4(if xor {
            _mm256_xor_si256(v, load_u64x4(o))
        } else {
            v
        });
    }
}

/// `P` on two rows, `[a0, a1, b0, b1, ..]`: `a0` is the first quarter of
/// the first row.
#[target_feature(enable = "avx2")]
fn p_rows([a0, a1, b0, b1, c0, c1, d0, d1]: [&mut __m256i; 8]) {
    gb(a0, b0, c0, d0);
    gb(a1, b1, c1, d1);
    for b in [&mut *b0, &mut *b1] {
        *b = _mm256_permute4x64_epi64::<0b00_11_10_01>(*b);
    }
    for c in [&mut *c0, &mut *c1] {
        *c = _mm256_permute4x64_epi64::<0b01_00_11_10>(*c);
    }
    for d in [&mut *d0, &mut *d1] {
        *d = _mm256_permute4x64_epi64::<0b10_01_00_11>(*d);
    }
    gb(a0, b0, c0, d0);
    gb(a1, b1, c1, d1);
    for b in [b0, b1] {
        *b = _mm256_permute4x64_epi64::<0b10_01_00_11>(*b);
    }
    for c in [c0, c1] {
        *c = _mm256_permute4x64_epi64::<0b01_00_11_10>(*c);
    }
    for d in [d0, d1] {
        *d = _mm256_permute4x64_epi64::<0b00_11_10_01>(*d);
    }
}

/// `P` on two columns, `[a0, a1, b0, b1, ..]`: `a0` holds words 0 and 1
/// of the first quarter, `a1` words 2 and 3, a column per 128-bit half.
#[target_feature(enable = "avx2")]
fn p_columns([a0, a1, b0, b1, c0, c1, d0, d1]: [&mut __m256i; 8]) {
    gb(a0, b0, c0, d0);
    gb(a1, b1, c1, d1);
    // `(v4, v5), (v6, v7)` to `(v5, v6), (v7, v4)`; `c`'s halves swap;
    // `(v12, v13), (v14, v15)` to `(v15, v12), (v13, v14)`.
    (*b0, *b1) = (
        _mm256_alignr_epi8::<8>(*b1, *b0),
        _mm256_alignr_epi8::<8>(*b0, *b1),
    );
    (*d0, *d1) = (
        _mm256_alignr_epi8::<8>(*d0, *d1),
        _mm256_alignr_epi8::<8>(*d1, *d0),
    );
    gb(a0, b0, c1, d0);
    gb(a1, b1, c0, d1);
    (*b0, *b1) = (
        _mm256_alignr_epi8::<8>(*b0, *b1),
        _mm256_alignr_epi8::<8>(*b1, *b0),
    );
    (*d0, *d1) = (
        _mm256_alignr_epi8::<8>(*d1, *d0),
        _mm256_alignr_epi8::<8>(*d0, *d1),
    );
}

/// §3.6 `GB`, four at a time.
#[target_feature(enable = "avx2")]
#[allow(clippy::many_single_char_names, reason = "RFC 9106's names")]
fn gb(a: &mut __m256i, b: &mut __m256i, c: &mut __m256i, d: &mut __m256i) {
    *a = blamka(*a, *b);
    *d = rotr32(_mm256_xor_si256(*d, *a));
    *c = blamka(*c, *d);
    *b = rotr24(_mm256_xor_si256(*b, *c));
    *a = blamka(*a, *b);
    *d = rotr16(_mm256_xor_si256(*d, *a));
    *c = blamka(*c, *d);
    *b = rotr63(_mm256_xor_si256(*b, *c));
}

/// `x + y + 2 * trunc(x) * trunc(y)`.
#[target_feature(enable = "avx2")]
fn blamka(x: __m256i, y: __m256i) -> __m256i {
    let product = _mm256_mul_epu32(x, y);
    _mm256_add_epi64(_mm256_add_epi64(x, y), _mm256_add_epi64(product, product))
}
