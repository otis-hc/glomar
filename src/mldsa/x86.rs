//! The NTT, its inverse, the inner product, `Decompose`, and the sampling
//! and unpacking loops with AVX2 (Intel Intrinsics Guide): [`super::soft`]'s
//! arithmetic on rows of eight 32-bit coefficients. The last three NTT layers work within a row, so each block
//! of eight rows is transposed around them, which turns those butterflies
//! into butterflies between rows with a zeta per lane.

use super::poly::{GAMMA2_32, HALF_Q, Poly, Q, QINV, ZETAS};
use super::soft::rej_ntt_candidates;
use crate::keccak::sponge::RATE_128;
use crate::platform::array::copy;
use crate::platform::buffer;
use crate::platform::cpu;
use crate::platform::ct::opaque;
use crate::platform::simd::arch::{
    __m256i, _mm256_add_epi32, _mm256_add_epi64, _mm256_and_si256, _mm256_andnot_si256,
    _mm256_blend_epi32, _mm256_cmpgt_epi32, _mm256_movemask_epi8, _mm256_mul_epi32,
    _mm256_mullo_epi32, _mm256_or_si256, _mm256_permute2x128_si256, _mm256_permutevar8x32_epi32,
    _mm256_set1_epi32, _mm256_setzero_si256, _mm256_shuffle_epi8, _mm256_shuffle_epi32,
    _mm256_srai_epi32, _mm256_srlv_epi32, _mm256_sub_epi32, _mm256_sub_epi64,
    _mm256_unpackhi_epi32, _mm256_unpackhi_epi64, _mm256_unpacklo_epi32, _mm256_unpacklo_epi64,
};
use crate::platform::simd::{load_i32x8, load_u8x32, load256, store_i32x8};
use crate::platform::zeroize::overwrite;

type Rows = [__m256i; 32];
/// Eight coefficients, a register's worth.
type Row = [i32; 8];

/// `ZETAS[k]` in a const context, where indexing is linted.
const fn zeta(k: usize) -> i32 {
    match ZETAS.split_at_checked(k) {
        Some((_, [z, ..])) => *z,
        _ => 0,
    }
}

/// `ZETAS[first + step * t]` in lane `t`; `step` wraps to count down.
const fn zeta_row(first: usize, step: usize) -> Row {
    let mut row = [0; 8];
    let (mut k, mut lanes) = (first, row.as_mut_slice());
    while let [lane, rest @ ..] = lanes {
        *lane = zeta(k);
        k = k.wrapping_add(step);
        lanes = rest;
    }
    row
}

/// [`ntt`]'s zetas for one block of eight rows, transposed: a row for the
/// layer with one block a row, two for two, four for four.
const fn ntt_block_zetas(block: usize) -> [Row; 7] {
    let (b1, b2, b4) = (block << 3, block << 4, block << 5);
    [
        zeta_row(32usize.wrapping_add(b1), 1),
        zeta_row(64usize.wrapping_add(b2), 2),
        zeta_row(65usize.wrapping_add(b2), 2),
        zeta_row(128usize.wrapping_add(b4), 4),
        zeta_row(129usize.wrapping_add(b4), 4),
        zeta_row(130usize.wrapping_add(b4), 4),
        zeta_row(131usize.wrapping_add(b4), 4),
    ]
}

/// [`inverse_ntt`]'s, the same blocks counted from the end, layers reversed.
const fn inverse_block_zetas(block: usize) -> [Row; 7] {
    let (b1, b2, b4) = (block << 3, block << 4, block << 5);
    let (down1, down2, down4) = (
        1usize.wrapping_neg(),
        2usize.wrapping_neg(),
        4usize.wrapping_neg(),
    );
    [
        zeta_row(255usize.wrapping_sub(b4), down4),
        zeta_row(254usize.wrapping_sub(b4), down4),
        zeta_row(253usize.wrapping_sub(b4), down4),
        zeta_row(252usize.wrapping_sub(b4), down4),
        zeta_row(127usize.wrapping_sub(b2), down2),
        zeta_row(126usize.wrapping_sub(b2), down2),
        zeta_row(63usize.wrapping_sub(b1), down1),
    ]
}

static NTT_ZETAS: [[Row; 7]; 4] = [
    ntt_block_zetas(0),
    ntt_block_zetas(1),
    ntt_block_zetas(2),
    ntt_block_zetas(3),
];
static INVERSE_ZETAS: [[Row; 7]; 4] = [
    inverse_block_zetas(0),
    inverse_block_zetas(1),
    inverse_block_zetas(2),
    inverse_block_zetas(3),
];

cpu::kernel! { MlDsaAvx2 =>
    pub(super) fn ntt(f: &mut Poly) {
        ntt_avx2(f);
    }
}

cpu::kernel! { MlDsaAvx2 =>
    pub(super) fn inverse_ntt(f: &mut Poly) {
        inverse_ntt_avx2(f);
    }
}

cpu::kernel! { MlDsaAvx2 =>
    pub(super) fn inner_product(out: &mut Poly, f: &[Poly], g: &[Poly]) {
        inner_product_avx2(out, f, g);
    }
}

cpu::kernel! { MlDsaAvx2 =>
    pub(super) fn decompose(f: &Poly, gamma2: i32, high: &mut Poly, low: &mut Poly) {
        decompose_avx2(f, gamma2, high, low);
    }
}

cpu::kernel! { MlDsaAvx2 =>
    pub(super) fn add_assign(f: &mut Poly, g: &Poly) {
        add_assign_avx2(f, g);
    }
}

cpu::kernel! { MlDsaAvx2 =>
    pub(super) fn rsub_assign(f: &mut Poly, g: &Poly) {
        rsub_assign_avx2(f, g);
    }
}

cpu::kernel! { MlDsaAvx2 =>
    pub(super) fn all_below(v: &[Poly], bound: i32, centre: bool) -> u8 {
        all_below_avx2(v, bound, centre)
    }
}

cpu::kernel! { MlDsaAvx2 =>
    pub(super) fn rej_ntt_block(f: &mut Poly, filled: usize, block: &[u8; RATE_128]) -> usize {
        rej_ntt_block_avx2(f, filled, block)
    }
}

cpu::kernel! { MlDsaAvx2 =>
    pub(super) fn unpack_mask(out: &mut Poly, bytes: &[u8], gamma1_bits: u32) {
        unpack_mask_avx2(out, bytes, gamma1_bits);
    }
}

/// Rows `c`, `c + 4`, ..., `c + 28`, the first three layers' working set.
#[target_feature(enable = "avx2")]
fn column(r: &Rows, c: usize) -> [__m256i; 8] {
    core::array::from_fn(|k| {
        r.get(c.wrapping_add(k << 2))
            .copied()
            .unwrap_or_else(|| _mm256_setzero_si256())
    })
}

#[target_feature(enable = "avx2")]
fn set_column(r: &mut Rows, c: usize, x: &[__m256i; 8]) {
    for (k, &x) in x.iter().enumerate() {
        if let Some(row) = r.get_mut(c.wrapping_add(k << 2)) {
            *row = x;
        }
    }
}

/// Three layers at a time on eight registers, to stay out of memory. Then
/// the rest on each block of eight rows.
#[target_feature(enable = "avx2")]
fn ntt_avx2(f: &mut Poly) {
    let mut r = load(f);
    for c in 0..4 {
        let mut x = column(&r, c);
        ntt_layer::<4>(&mut x, splat(&ZETAS[1..2]));
        ntt_layer::<2>(&mut x, splat(&ZETAS[2..4]));
        ntt_layer::<1>(&mut x, splat(&ZETAS[4..8]));
        set_column(&mut r, c, &x);
    }
    let z8 = ZETAS[8..16].as_chunks::<2>().0.iter();
    let z16 = ZETAS[16..32].as_chunks::<4>().0.iter();
    for (((block, zetas), z8), z16) in r
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .zip(&NTT_ZETAS)
        .zip(z8)
        .zip(z16)
    {
        let mut x = *block;
        ntt_layer::<2>(&mut x, splat(z8));
        ntt_layer::<1>(&mut x, splat(z16));
        transpose8(&mut x);
        ntt_layer::<4>(&mut x, lanes(&zetas[..1]));
        ntt_layer::<2>(&mut x, lanes(&zetas[1..3]));
        ntt_layer::<1>(&mut x, lanes(&zetas[3..]));
        transpose8(&mut x);
        *block = x;
    }
    store(&r, f);
    overwrite(&mut r, [_mm256_setzero_si256(); 32]);
}

#[target_feature(enable = "avx2")]
fn inverse_ntt_avx2(f: &mut Poly) {
    let mut r = load(f);
    let z8 = ZETAS[8..16].as_chunks::<2>().0.iter().rev();
    let z16 = ZETAS[16..32].as_chunks::<4>().0.iter().rev();
    for (((block, zetas), z8), z16) in r
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .zip(&INVERSE_ZETAS)
        .zip(z8)
        .zip(z16)
    {
        let mut x = *block;
        transpose8(&mut x);
        inverse_ntt_layer::<1>(&mut x, lanes(&zetas[..4]));
        inverse_ntt_layer::<2>(&mut x, lanes(&zetas[4..6]));
        inverse_ntt_layer::<4>(&mut x, lanes(&zetas[6..]));
        transpose8(&mut x);
        inverse_ntt_layer::<1>(&mut x, splat(z16).rev());
        inverse_ntt_layer::<2>(&mut x, splat(z8).rev());
        *block = x;
    }
    for c in 0..4 {
        let mut x = column(&r, c);
        inverse_ntt_layer::<1>(&mut x, splat(&ZETAS[4..8]).rev());
        inverse_ntt_layer::<2>(&mut x, splat(&ZETAS[2..4]).rev());
        inverse_ntt_layer::<4>(&mut x, splat(&ZETAS[1..2]));
        set_column(&mut r, c, &x);
    }
    let f_scale = _mm256_set1_epi32(41978);
    let f_scale_qinv = times_qinv(f_scale);
    for row in &mut r {
        *row = caddq(fqmul(*row, f_scale, f_scale_qinv));
    }
    store(&r, f);
    overwrite(&mut r, [_mm256_setzero_si256(); 32]);
}

/// Sums the 64-bit products of the even and of the odd lanes separately,
/// and reduces once.
#[target_feature(enable = "avx2")]
fn inner_product_avx2(out: &mut Poly, f: &[Poly], g: &[Poly]) {
    for (i, row) in out.as_chunks_mut::<8>().0.iter_mut().enumerate() {
        let (mut even, mut odd) = (_mm256_setzero_si256(), _mm256_setzero_si256());
        for (f, g) in f.iter().zip(g) {
            let (a, b) = (load_row(f, i), load_row(g, i));
            even = _mm256_add_epi64(even, _mm256_mul_epi32(a, b));
            odd = _mm256_add_epi64(odd, _mm256_mul_epi32(high(a), high(b)));
        }
        *row = store_i32x8(montgomery_reduce(even, odd));
    }
}

/// [`super::soft::decompose`], a row at a time.
#[target_feature(enable = "avx2")]
fn decompose_avx2(f: &Poly, gamma2: i32, high: &mut Poly, low: &mut Poly) {
    let two_gamma2 = _mm256_set1_epi32(gamma2.wrapping_mul(2));
    let half_q = _mm256_set1_epi32(HALF_Q);
    let q = _mm256_set1_epi32(Q);
    let rows = f.as_chunks::<8>().0.iter();
    let out = high
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .zip(low.as_chunks_mut::<8>().0);
    for (row, (r1_out, r0_out)) in rows.zip(out) {
        let r = load_i32x8(row);
        let r1 = _mm256_srai_epi32::<7>(_mm256_add_epi32(r, _mm256_set1_epi32(127)));
        let r1 = if gamma2 == GAMMA2_32 {
            let scaled = _mm256_mullo_epi32(r1, _mm256_set1_epi32(1025));
            let rounded = _mm256_add_epi32(scaled, _mm256_set1_epi32(1 << 21));
            _mm256_and_si256(_mm256_srai_epi32::<22>(rounded), _mm256_set1_epi32(15))
        } else {
            let scaled = _mm256_mullo_epi32(r1, _mm256_set1_epi32(11275));
            let rounded = _mm256_add_epi32(scaled, _mm256_set1_epi32(1 << 23));
            let r1 = _mm256_srai_epi32::<24>(rounded);
            _mm256_andnot_si256(_mm256_cmpgt_epi32(r1, _mm256_set1_epi32(43)), r1)
        };
        let r0 = _mm256_sub_epi32(r, _mm256_mullo_epi32(r1, two_gamma2));
        let over = sign_mask(_mm256_sub_epi32(half_q, r0));
        *r1_out = store_i32x8(r1);
        *r0_out = store_i32x8(_mm256_sub_epi32(r0, _mm256_and_si256(over, q)));
    }
}

#[target_feature(enable = "avx2")]
fn add_assign_avx2(f: &mut Poly, g: &Poly) {
    let q = _mm256_set1_epi32(Q);
    for (f, g) in f
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .zip(g.as_chunks::<8>().0)
    {
        let sum = _mm256_add_epi32(load_i32x8(f), load_i32x8(g));
        *f = store_i32x8(caddq(_mm256_sub_epi32(sum, q)));
    }
}

#[target_feature(enable = "avx2")]
fn rsub_assign_avx2(f: &mut Poly, g: &Poly) {
    for (f, g) in f
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .zip(g.as_chunks::<8>().0)
    {
        *f = store_i32x8(caddq(_mm256_sub_epi32(load_i32x8(g), load_i32x8(f))));
    }
}

/// [`super::soft::all_below`]: the two margins' sign bits, gathered over
/// `v`, tested once.
#[target_feature(enable = "avx2")]
fn all_below_avx2(v: &[Poly], bound: i32, centre: bool) -> u8 {
    let limit = _mm256_set1_epi32(bound.wrapping_sub(1));
    let half_q = _mm256_set1_epi32(HALF_Q);
    let q = _mm256_set1_epi32(Q);
    let mut outside = _mm256_setzero_si256();
    for row in v.as_flattened().as_chunks::<8>().0 {
        let mut c = load_i32x8(row);
        if centre {
            let over = sign_mask(_mm256_sub_epi32(half_q, c));
            c = _mm256_sub_epi32(c, _mm256_and_si256(over, q));
        }
        let margins = _mm256_or_si256(_mm256_sub_epi32(limit, c), _mm256_add_epi32(c, limit));
        outside = _mm256_or_si256(outside, margins);
    }
    u8::from(!any_top_bit(sign_mask(outside)))
}

/// Eight candidates a row, of which all are accepted but about once in 125
/// rows; a row with a rejection goes through [`super::soft`]'s loop.
#[target_feature(enable = "avx2")]
fn rej_ntt_block_avx2(f: &mut Poly, mut filled: usize, block: &[u8; RATE_128]) -> usize {
    let spread = load_i32x8(&[0, 1, 2, 2, 3, 4, 5, 5]);
    let triples = load_u8x32(&TRIPLES);
    let mask = _mm256_set1_epi32(0x7f_ffff);
    let top = _mm256_set1_epi32(Q - 1);
    for group in block.as_chunks::<24>().0 {
        let mut bytes = [0; 32];
        copy(&mut bytes, group);
        let row = _mm256_permutevar8x32_epi32(load_u8x32(&bytes), spread);
        let z = _mm256_and_si256(_mm256_shuffle_epi8(row, triples), mask);
        let rejected = any_top_bit(_mm256_cmpgt_epi32(z, top));
        let end = filled.wrapping_add(8);
        match f
            .get_mut(filled..end)
            .and_then(|f| f.first_chunk_mut::<8>())
        {
            Some(out) if !rejected => {
                *out = store_i32x8(z);
                filled = end;
            }
            _ => filled = rej_ntt_candidates(f, filled, group),
        }
    }
    filled
}

/// Two 128-bit lanes of twelve bytes each, widened to four 32-bit lanes.
static TRIPLES: [u8; 32] = {
    const Z: u8 = 0x80;
    [
        0, 1, 2, Z, 3, 4, 5, Z, 6, 7, 8, Z, 9, 10, 11, Z, 0, 1, 2, Z, 3, 4, 5, Z, 6, 7, 8, Z, 9,
        10, 11, Z,
    ]
};

/// `ExpandMask`'s `BitUnpack`: `γ1 - x` for the `gamma1_bits + 1`-bit `x`.
/// Two loads give each 128-bit lane the bytes of its four values, VPSHUFB
/// four 32-bit lanes around them, and VPSRLVD aligns them.
#[target_feature(enable = "avx2")]
fn unpack_mask_avx2(out: &mut Poly, bytes: &[u8], gamma1_bits: u32) {
    let gamma1 = _mm256_set1_epi32(1i32.wrapping_shl(gamma1_bits));
    let wide = gamma1_bits == 19;
    let (bytes_per_row, shuffle, shifts) = if wide {
        (20, &UNPACK_20, &SHIFTS_20)
    } else {
        (18, &UNPACK_18, &SHIFTS_18)
    };
    let (shuffle, shifts) = (load_u8x32(shuffle), load_i32x8(shifts));
    let mask = _mm256_set1_epi32(
        1i32.wrapping_shl(gamma1_bits.wrapping_add(1))
            .wrapping_sub(1),
    );
    for (row, group) in out
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .zip(buffer::blocks(bytes, bytes_per_row))
    {
        let mut window = [[0; 16]; 2];
        let [low, high] = &mut window;
        copy(low, group);
        copy(high, group.get(8..).unwrap_or_default());
        let spread = load256(&window);
        let x = _mm256_srlv_epi32(_mm256_shuffle_epi8(spread, shuffle), shifts);
        *row = store_i32x8(caddq(_mm256_sub_epi32(gamma1, _mm256_and_si256(x, mask))));
    }
}

/// Bytes 0-15 in the low lane and 8-23 in the high one. Eight 18-bit values
/// start at bytes 0, 2, 4, 6, 9, 11, 13 and 15.
static UNPACK_18: [u8; 32] = [
    0, 1, 2, 3, 2, 3, 4, 5, 4, 5, 6, 7, 6, 7, 8, 9, 1, 2, 3, 4, 3, 4, 5, 6, 5, 6, 7, 8, 7, 8, 9, 10,
];
/// Eight 20-bit values start at bytes 0, 2, 5, 7, 10, 12, 15 and 17.
static UNPACK_20: [u8; 32] = [
    0, 1, 2, 3, 2, 3, 4, 5, 5, 6, 7, 8, 7, 8, 9, 10, 2, 3, 4, 5, 4, 5, 6, 7, 7, 8, 9, 10, 9, 10,
    11, 12,
];

static SHIFTS_18: Row = [0, 2, 4, 6, 0, 2, 4, 6];
static SHIFTS_20: Row = [0, 4, 0, 4, 0, 4, 0, 4];

/// Each zeta in every lane.
#[target_feature(enable = "avx2")]
fn splat(zetas: &[i32]) -> impl DoubleEndedIterator<Item = __m256i> {
    #[target_feature(enable = "avx2")]
    fn row(zeta: i32) -> __m256i {
        _mm256_set1_epi32(zeta)
    }
    zetas.iter().map(|&zeta| row(zeta))
}

#[target_feature(enable = "avx2")]
fn lanes(zetas: &[Row]) -> impl Iterator<Item = __m256i> {
    #[target_feature(enable = "avx2")]
    fn row(zeta: &Row) -> __m256i {
        load_i32x8(zeta)
    }
    zetas.iter().map(|zeta| row(zeta))
}

/// Cooley-Tukey butterflies between rows `D` apart, a zeta row per block.
#[target_feature(enable = "avx2")]
fn ntt_layer<const D: usize>(r: &mut [__m256i], zetas: impl Iterator<Item = __m256i>) {
    for ([lo, hi], zeta) in blocks::<D>(r).zip(zetas) {
        let zeta_qinv = times_qinv(zeta);
        for (a, b) in lo.iter_mut().zip(hi) {
            let t = fqmul(*b, zeta, zeta_qinv);
            *b = _mm256_sub_epi32(*a, t);
            *a = _mm256_add_epi32(*a, t);
        }
    }
}

/// Gentleman-Sande butterflies between rows `D` apart, a zeta row per block.
#[target_feature(enable = "avx2")]
fn inverse_ntt_layer<const D: usize>(r: &mut [__m256i], zetas: impl Iterator<Item = __m256i>) {
    for ([lo, hi], zeta) in blocks::<D>(r).zip(zetas) {
        let zeta_qinv = times_qinv(zeta);
        for (a, b) in lo.iter_mut().zip(hi) {
            let t = *a;
            *a = _mm256_add_epi32(t, *b);
            *b = fqmul(_mm256_sub_epi32(*b, t), zeta, zeta_qinv);
        }
    }
}

/// The rows in blocks of `2D`, each split into halves.
fn blocks<const D: usize>(r: &mut [__m256i]) -> impl Iterator<Item = &mut [[__m256i; D]; 2]> {
    r.as_chunks_mut::<D>().0.as_chunks_mut::<2>().0.iter_mut()
}

/// Rows interleaved by 32 and 64 bits within the 128-bit lanes, which
/// VPERM2I128 then swaps into place.
#[target_feature(enable = "avx2")]
fn transpose8(r: &mut [__m256i; 8]) {
    let (lo32, hi32) = (_mm256_unpacklo_epi32, _mm256_unpackhi_epi32);
    let (lo64, hi64) = (_mm256_unpacklo_epi64, _mm256_unpackhi_epi64);
    let [r0, r1, r2, r3, r4, r5, r6, r7] = *r;
    let (a0, a1, a2, a3) = (lo32(r0, r1), hi32(r0, r1), lo32(r2, r3), hi32(r2, r3));
    let (a4, a5, a6, a7) = (lo32(r4, r5), hi32(r4, r5), lo32(r6, r7), hi32(r6, r7));
    let (b0, b1, b2, b3) = (lo64(a0, a2), hi64(a0, a2), lo64(a1, a3), hi64(a1, a3));
    let (b4, b5, b6, b7) = (lo64(a4, a6), hi64(a4, a6), lo64(a5, a7), hi64(a5, a7));
    *r = [
        _mm256_permute2x128_si256::<0x20>(b0, b4),
        _mm256_permute2x128_si256::<0x20>(b1, b5),
        _mm256_permute2x128_si256::<0x20>(b2, b6),
        _mm256_permute2x128_si256::<0x20>(b3, b7),
        _mm256_permute2x128_si256::<0x31>(b0, b4),
        _mm256_permute2x128_si256::<0x31>(b1, b5),
        _mm256_permute2x128_si256::<0x31>(b2, b6),
        _mm256_permute2x128_si256::<0x31>(b3, b7),
    ];
}

/// The odd 32-bit lanes copied down, for VPMULDQ. VPSHUFD, not VPSRLQ:
/// shifts compete with the multiplications for the same ports on Intel.
#[target_feature(enable = "avx2")]
fn high(x: __m256i) -> __m256i {
    _mm256_shuffle_epi32::<0xf5>(x)
}

/// `a b 2^-32 mod q`, lane by lane, for `b_qinv = b q^-1 mod 2^32`: `t`
/// comes from it directly, with one multiplication for all eight lanes.
#[target_feature(enable = "avx2")]
fn fqmul(a: __m256i, b: __m256i, b_qinv: __m256i) -> __m256i {
    let q = _mm256_set1_epi32(Q);
    let t = _mm256_mullo_epi32(a, b_qinv);
    let even = _mm256_sub_epi64(_mm256_mul_epi32(a, b), _mm256_mul_epi32(t, q));
    let odd = _mm256_sub_epi64(
        _mm256_mul_epi32(high(a), high(b)),
        _mm256_mul_epi32(high(t), q),
    );
    _mm256_blend_epi32::<0xaa>(high(even), odd)
}

/// [`fqmul`]'s second factor, from the first.
#[target_feature(enable = "avx2")]
fn times_qinv(b: __m256i) -> __m256i {
    _mm256_mullo_epi32(b, _mm256_set1_epi32(QINV))
}

/// [`super::poly::montgomery_reduce`] of the 64-bit lanes of `even` and
/// `odd`, into the even and odd 32-bit lanes of the result.
#[target_feature(enable = "avx2")]
fn montgomery_reduce(even: __m256i, odd: __m256i) -> __m256i {
    let (q, qinv) = (_mm256_set1_epi32(Q), _mm256_set1_epi32(QINV));
    let reduced = |x| _mm256_sub_epi64(x, _mm256_mul_epi32(_mm256_mul_epi32(x, qinv), q));
    _mm256_blend_epi32::<0xaa>(high(reduced(even)), reduced(odd))
}

/// All ones in each negative lane. The result passes a barrier: LLVM
/// otherwise folds the masks into VBLENDVPS, which is not in Intel's DOIT
/// list.
#[target_feature(enable = "avx2")]
fn sign_mask(a: __m256i) -> __m256i {
    #[cfg_attr(miri, expect(unused_mut))]
    let mut mask = _mm256_srai_epi32::<31>(a);
    #[cfg(not(miri))]
    #[allow(
        unsafe_code,
        reason = "the optimisation barrier is an empty inline asm block"
    )]
    // SAFETY: an empty asm block that only claims to read and write one
    // register; it touches no memory, stack or flags.
    unsafe {
        core::arch::asm!("/* {0} */", inout(ymm_reg) mask, options(pure, nomem, nostack, preserves_flags));
    }
    mask
}

/// Whether any byte of `x` has its top bit set. The mask passes a barrier,
/// or LLVM tests it with VTESTPS, which is not in Intel's DOIT list.
#[target_feature(enable = "avx2")]
fn any_top_bit(x: __m256i) -> bool {
    opaque(u64::from(_mm256_movemask_epi8(x).cast_unsigned())) != 0
}

/// [`super::poly::caddq`].
#[target_feature(enable = "avx2")]
fn caddq(a: __m256i) -> __m256i {
    _mm256_add_epi32(a, _mm256_and_si256(sign_mask(a), _mm256_set1_epi32(Q)))
}

#[target_feature(enable = "avx2")]
fn load_row(f: &Poly, i: usize) -> __m256i {
    f.as_chunks::<8>()
        .0
        .get(i)
        .map_or_else(|| _mm256_setzero_si256(), |row| load_i32x8(row))
}

#[target_feature(enable = "avx2")]
fn load(f: &Poly) -> Rows {
    let mut r = [_mm256_setzero_si256(); 32];
    for (r, row) in r.iter_mut().zip(f.as_chunks::<8>().0) {
        *r = load_i32x8(row);
    }
    r
}

#[target_feature(enable = "avx2")]
fn store(r: &Rows, f: &mut Poly) {
    for (row, &r) in f.as_chunks_mut::<8>().0.iter_mut().zip(r) {
        *row = store_i32x8(r);
    }
}
