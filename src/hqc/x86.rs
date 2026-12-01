//! HQC with AVX2 and PCLMULQDQ (Intel Intrinsics Guide): Karatsuba's leaves
//! 128 bits at a time, and fixed-weight vectors four words per register.

use super::{MAX_N1, MAX_OMEGA_R};
use crate::platform::array::copy;
use crate::platform::cpu;
use crate::platform::simd::arch::{
    __m128i, __m256i, _mm_clmulepi64_si128, _mm_cvtsi128_si32, _mm_max_epu16, _mm_min_epu16,
    _mm_or_si128, _mm_setzero_si128, _mm_shuffle_epi32, _mm_slli_si128, _mm_srli_epi32,
    _mm_srli_si128, _mm_unpackhi_epi64, _mm_xor_si128, _mm256_add_epi16, _mm256_add_epi64,
    _mm256_and_si256, _mm256_andnot_si256, _mm256_blend_epi16, _mm256_blend_epi32,
    _mm256_broadcastw_epi16, _mm256_castsi256_si128, _mm256_cmpeq_epi16, _mm256_cmpeq_epi64,
    _mm256_cmpgt_epi16, _mm256_extracti128_si256, _mm256_max_epu16, _mm256_min_epu16,
    _mm256_or_si256, _mm256_permute4x64_epi64, _mm256_set1_epi16, _mm256_set1_epi64x,
    _mm256_setr_epi8, _mm256_setr_epi16, _mm256_setr_epi64x, _mm256_setzero_si256,
    _mm256_shuffle_epi8, _mm256_shuffle_epi32, _mm256_srai_epi16, _mm256_sub_epi16,
    _mm256_xor_si256,
};
use crate::platform::simd::{
    load_i16x16, load_u64x2, load_u64x4, opaque256, store_u64x2, store_u64x4,
};

/// The most words a leaf takes.
pub(super) const LEAF: usize = 18;

cpu::kernel! { HqcAvx2 =>
    /// `r = a b`, `2 len` words, for `a` and `b` of up to [`LEAF`] words.
    pub(super) fn mul_leaf(r: &mut [u64], a: &[u64], b: &[u64]) {
        match a.len().wrapping_add(1) >> 1 {
            0..=5 => mul_leaf_avx2::<5>(r, a, b),
            6 => mul_leaf_avx2::<6>(r, a, b),
            7 => mul_leaf_avx2::<7>(r, a, b),
            8 => mul_leaf_avx2::<8>(r, a, b),
            _ => mul_leaf_avx2::<9>(r, a, b),
        }
    }
}

cpu::kernel! { HqcAvx2 =>
    /// Adds the vector with ones at `support` to `v`.
    pub(super) fn add_support(v: &mut [u64], support: &[u32]) {
        add_support_avx2(v, support);
    }
}

/// Schoolbook over `N` 128-bit chunks, each chunk product Karatsuba's:
/// `lo`, `hi`, and `(x0 + x1)(y0 + y1)`, whose sum with `lo` and `hi` is the
/// middle term. Sums are linear, so terms are summed per output chunk first.
#[target_feature(enable = "pclmulqdq,avx2")]
fn mul_leaf_avx2<const N: usize>(out: &mut [u64], a: &[u64], b: &[u64]) {
    const OUT: usize = 2 * LEAF.div_ceil(2);
    let (mut left, mut right) = ([[0; 2]; N], [[0; 2]; N]);
    copy(left.as_flattened_mut(), a);
    copy(right.as_flattened_mut(), b);
    let (left, right) = (left.map(|c| load_u64x2(&c)), right.map(|c| load_u64x2(&c)));
    let fold = |v: __m128i| _mm_xor_si128(v, _mm_unpackhi_epi64(v, v));
    let (left_sums, right_sums) = (left.map(fold), right.map(fold));

    let mut lo = [_mm_setzero_si128(); OUT];
    let (mut hi, mut mid) = (lo, lo);
    for (i, (&x, &x_sum)) in (0..N).zip(left.iter().zip(&left_sums)) {
        let (Some(lo), Some(hi), Some(mid)) = (lo.get_mut(i..), hi.get_mut(i..), mid.get_mut(i..))
        else {
            continue;
        };
        let terms = lo.iter_mut().zip(hi.iter_mut()).zip(mid.iter_mut());
        for ((&y, &y_sum), ((lo, hi), mid)) in right.iter().zip(&right_sums).zip(terms) {
            *lo = _mm_xor_si128(*lo, _mm_clmulepi64_si128::<0x00>(x, y));
            *hi = _mm_xor_si128(*hi, _mm_clmulepi64_si128::<0x11>(x, y));
            *mid = _mm_xor_si128(*mid, _mm_clmulepi64_si128::<0x00>(x_sum, y_sum));
        }
    }
    let mut carry = _mm_setzero_si128();
    for (k, ((&lo, &hi), &mid)) in (0..N.wrapping_mul(2)).zip(lo.iter().zip(&hi).zip(&mid)) {
        let mid = _mm_xor_si128(mid, _mm_xor_si128(lo, hi));
        let chunk = _mm_xor_si128(carry, _mm_xor_si128(lo, _mm_slli_si128::<8>(mid)));
        copy(
            out.get_mut(k.wrapping_mul(2)..).unwrap_or_default(),
            &store_u64x2(chunk),
        );
        carry = _mm_xor_si128(hi, _mm_srli_si128::<8>(mid));
    }
}

/// Each support position as its word and bit, broadcast and compared with
/// four word indices at a time.
#[target_feature(enable = "avx2")]
fn add_support_avx2(v: &mut [u64], support: &[u32]) {
    let (mut words, mut bits) = ([0; MAX_OMEGA_R], [0; MAX_OMEGA_R]);
    for ((w, b), &s) in words.iter_mut().zip(&mut bits).zip(support) {
        *w = u64::from(s >> 6).cast_signed();
        *b = 1u64.wrapping_shl(s).cast_signed();
    }
    let len = support.len().min(MAX_OMEGA_R);
    let (words, bits) = (
        words.get(..len).unwrap_or_default(),
        bits.get(..len).unwrap_or_default(),
    );
    let mut lanes = _mm256_setr_epi64x(0, 1, 2, 3);
    let mut add = |chunk: &mut [u64; 4]| {
        let mut acc = _mm256_setzero_si256();
        for (&w, &b) in words.iter().zip(bits) {
            let hit = _mm256_cmpeq_epi64(lanes, _mm256_set1_epi64x(w));
            acc = _mm256_or_si256(acc, _mm256_and_si256(hit, _mm256_set1_epi64x(b)));
        }
        *chunk = store_u64x4(_mm256_xor_si256(load_u64x4(chunk), acc));
        lanes = _mm256_add_epi64(lanes, _mm256_set1_epi64x(4));
    };
    let (chunks, tail) = v.as_chunks_mut::<4>();
    chunks.iter_mut().for_each(&mut add);
    if !tail.is_empty() {
        let mut last = [0; 4];
        copy(&mut last, tail);
        add(&mut last);
        copy(tail, &last);
    }
}

cpu::kernel! { HqcAvx2 =>
    /// [`super::rm::decode`]: each symbol's bit counts and transform in
    /// eight registers of sixteen 16-bit entries, entry `16 q + l` in lane
    /// `l` of register `q`.
    pub(super) fn rm_decode(v: &[u64], n1: usize, copies: usize) -> [u8; MAX_N1] {
        rm_decode_avx2(v, n1, copies)
    }
}

#[target_feature(enable = "avx2")]
fn rm_decode_avx2(v: &[u64], n1: usize, copies: usize) -> [u8; MAX_N1] {
    let mut cdw = [0; MAX_N1];
    // Entry `i` counts bit `i ^ 7` of the codeword, as in `rm::decode`.
    let masks: [i16; 16] = core::array::from_fn(|l| {
        1u16.wrapping_shl(u32::try_from(l ^ 7).unwrap_or(0))
            .cast_signed()
    });
    let masks = load_i16x16(&masks);
    let offset = i16::try_from(copies << 6).unwrap_or_default();
    let offset = _mm256_setr_epi16(offset, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    let group = copies << 1;
    for (i, byte) in (0..n1).zip(cdw.iter_mut()) {
        let Some(words) = v.get(i.wrapping_mul(group)..).and_then(|w| w.get(..group)) else {
            break;
        };
        let mut sums = [_mm256_setzero_si256(); 8];
        for &[low, high] in words.as_chunks::<2>().0 {
            let mut bytes = [0; 16];
            copy(&mut bytes, &low.to_le_bytes());
            copy(bytes.get_mut(8..).unwrap_or_default(), &high.to_le_bytes());
            for (sum, pair) in sums.iter_mut().zip(bytes.as_chunks::<2>().0) {
                let word = _mm256_set1_epi16(i16::from_le_bytes(*pair));
                let set = _mm256_cmpeq_epi16(_mm256_and_si256(word, masks), masks);
                *sum = _mm256_sub_epi16(*sum, set);
            }
        }
        let mut transform = hadamard(sums);
        transform[0] = _mm256_sub_epi16(transform[0], offset);
        *byte = peak(&transform);
    }
    cdw
}

/// `(a, b)` to `(a + b, a - b)`.
#[target_feature(enable = "avx2")]
fn butterfly(a: &mut __m256i, b: &mut __m256i) {
    (*a, *b) = (_mm256_add_epi16(*a, *b), _mm256_sub_epi16(*a, *b));
}

/// The Walsh-Hadamard transform in natural order, as the reference's seven
/// passes: a butterfly on each index bit, the four in a register by
/// swapping lanes and blending the sums and differences.
#[target_feature(enable = "avx2")]
fn hadamard(mut t: [__m256i; 8]) -> [__m256i; 8] {
    let swap_pairs = _mm256_setr_epi8(
        2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13, 2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9,
        14, 15, 12, 13,
    );
    for x in &mut t {
        let s = _mm256_shuffle_epi8(*x, swap_pairs);
        *x = _mm256_blend_epi16::<0xaa>(_mm256_add_epi16(*x, s), _mm256_sub_epi16(s, *x));
        let s = _mm256_shuffle_epi32::<0xb1>(*x);
        *x = _mm256_blend_epi16::<0xcc>(_mm256_add_epi16(*x, s), _mm256_sub_epi16(s, *x));
        let s = _mm256_shuffle_epi32::<0x4e>(*x);
        *x = _mm256_blend_epi16::<0xf0>(_mm256_add_epi16(*x, s), _mm256_sub_epi16(s, *x));
        let s = _mm256_permute4x64_epi64::<0x4e>(*x);
        *x = _mm256_blend_epi32::<0xf0>(_mm256_add_epi16(*x, s), _mm256_sub_epi16(s, *x));
    }
    let [r0, r1, r2, r3, r4, r5, r6, r7] = &mut t;
    for (a, b) in [(&mut *r0, &mut *r1), (r2, r3), (r4, r5), (r6, r7)] {
        butterfly(a, b);
    }
    let [r0, r1, r2, r3, r4, r5, r6, r7] = &mut t;
    for (a, b) in [(r0, r2), (r1, r3), (r4, r6), (r5, r7)] {
        butterfly(a, b);
    }
    let [r0, r1, r2, r3, r4, r5, r6, r7] = &mut t;
    for (a, b) in [(r0, r4), (r1, r5), (r2, r6), (r3, r7)] {
        butterfly(a, b);
    }
    t
}

/// `rm::peak`: the first entry of largest magnitude, plus 128 if it is
/// positive. Magnitudes are at most `128 copies`, so unsigned.
#[target_feature(enable = "avx2")]
fn peak(t: &[__m256i; 8]) -> u8 {
    let lanes = _mm256_setr_epi16(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
    let mut index = [lanes; 8];
    for (first, i) in (0..128).step_by(16).zip(&mut index) {
        *i = _mm256_add_epi16(lanes, _mm256_set1_epi16(first));
    }
    let abs = t.map(|x| {
        // Else LLVM fuses these into VPABSW, outside the DOIT list.
        let sign = opaque256(_mm256_srai_epi16::<15>(x));
        _mm256_sub_epi16(_mm256_xor_si256(x, sign), sign)
    });
    let largest = abs
        .iter()
        .fold(_mm256_setzero_si256(), |m, &a| _mm256_max_epu16(m, a));
    let largest = across(largest, |a, b| _mm_max_epu16(a, b));
    let ones = _mm256_cmpeq_epi16(largest, largest);
    let mut first = ones;
    for (&a, &i) in abs.iter().zip(&index) {
        let other = _mm256_andnot_si256(_mm256_cmpeq_epi16(a, largest), ones);
        first = _mm256_min_epu16(first, _mm256_or_si256(i, other));
    }
    let first = across(first, |a, b| _mm_min_epu16(a, b));
    let mut positive = _mm256_setzero_si256();
    for (&x, &i) in t.iter().zip(&index) {
        let here = _mm256_cmpeq_epi16(i, first);
        let above = _mm256_cmpgt_epi16(x, _mm256_setzero_si256());
        positive = _mm256_or_si256(positive, _mm256_and_si256(here, above));
    }
    let positive = across(positive, |a, b| _mm_or_si128(a, b));
    let [position, ..] = _mm_cvtsi128_si32(_mm256_castsi256_si128(first)).to_le_bytes();
    let [sign, ..] = _mm_cvtsi128_si32(_mm256_castsi256_si128(positive)).to_le_bytes();
    position | (sign & 0x80)
}

/// `op` over the sixteen 16-bit entries of `x`, in every entry.
#[target_feature(enable = "avx2")]
fn across(x: __m256i, op: impl Fn(__m128i, __m128i) -> __m128i) -> __m256i {
    let x = op(_mm256_castsi256_si128(x), _mm256_extracti128_si256::<1>(x));
    let x = op(x, _mm_shuffle_epi32::<0x4e>(x));
    let x = op(x, _mm_shuffle_epi32::<0xb1>(x));
    let x = op(x, _mm_srli_epi32::<16>(x));
    _mm256_broadcastw_epi16(x)
}
