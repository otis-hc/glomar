//! Poly1305 on four blocks at once in AVX2 registers (Goll and Gueron,
//! "Vectorization of Poly1305 Message Authentication Code", 2015): each
//! 64-bit lane runs Horner's rule by `r^4` over every fourth block, in five
//! 26-bit limbs that VPMULUDQ multiplies 32 x 32 bits. The last group is
//! multiplied by `r^4, r^3, r^2, r` instead, so the lanes sum to `h`.
//!
//! The powers of `r` come from fiat-crypto's arithmetic; only the four-lane
//! products are written by hand.

use super::Block;
use crate::fiat::poly1305::{
    fiat_poly1305_carry, fiat_poly1305_carry_mul, fiat_poly1305_carry_square,
    fiat_poly1305_loose_field_element as Loose, fiat_poly1305_relax,
    fiat_poly1305_tight_field_element as Tight, fiat_poly1305_to_bytes,
};
use crate::platform::cpu;
use crate::platform::simd::arch::{
    __m256i, _mm256_add_epi64, _mm256_and_si256, _mm256_mul_epu32, _mm256_or_si256,
    _mm256_set1_epi64x, _mm256_setr_epi64x, _mm256_slli_epi64, _mm256_srli_epi64,
    _mm256_unpackhi_epi64, _mm256_unpacklo_epi64,
};
use crate::platform::simd::{load256, store_u64x4};
use crate::platform::zeroize::overwrite;

/// A value modulo `2^130 - 5` in radix `2^26`.
type Limbs = [u64; 5];

/// Limbs `0..5` of four values, one per 64-bit lane.
type Lanes = [__m256i; 5];

const MASK: u64 = (1 << 26) - 1;

cpu::kernel! { Poly1305Avx2 =>
    /// Absorbs `groups` of four blocks into `h`, with `r` the clamped key.
    pub(super) fn absorb(h: &mut Tight, r: &Loose, groups: &[[Block; 4]]) {
        absorb4(h, r, groups);
    }
}

/// A multiplier per lane: limbs `r` and `5 * r[1..]`, which the limbs above
/// `2^130` wrap around to.
struct Multiplier {
    r: Lanes,
    r5: [__m256i; 4],
}

#[target_feature(enable = "avx2")]
fn absorb4(h: &mut Tight, r: &Loose, groups: &[[Block; 4]]) {
    let Some((first, rest)) = groups.split_first() else {
        return;
    };
    // Arrays are wiped here; vectors are left to the stack scrub and the
    // register clearing around every public call, as in POLYVAL's kernels.
    let mut powers = powers(r);
    let [r1, r2, r3, r4] = &powers;
    let step = multiplier(per_lane([r4, r4, r4, r4]));
    let mut start = to_limbs(h);
    let mut h4 = add(
        message(first),
        per_lane([&start, &[0; 5], &[0; 5], &[0; 5]]),
    );
    // The loop carries unreduced products, so the carry that bounds each
    // multiplier input is in the same block: LLVM's instruction selection
    // only then keeps one VPMULUDQ per product, not a 64-bit emulation.
    if let Some((last_group, middle)) = rest.split_last() {
        let mut d = products(h4, &step);
        for group in middle {
            d = products(add(carry(d), message(group)), &step);
        }
        h4 = add(carry(d), message(last_group));
    }
    // `message` puts blocks 0, 2, 1 and 3 in lanes 0 to 3.
    let last = multiplier(per_lane([r4, r2, r3, r1]));
    let mut sum = sum_lanes(carry(products(h4, &last)));
    *h = from_limbs(&sum);
    overwrite(&mut powers, [[0; 5]; 4]);
    overwrite(&mut start, [0; 5]);
    overwrite(&mut sum, [0; 5]);
}

/// `r`, `r^2`, `r^3` and `r^4`, fully reduced.
fn powers(r: &Loose) -> [Limbs; 4] {
    let [mut r1, mut r2, mut r3, mut r4] = [const { Tight([0; 3]) }; 4];
    let mut r2_loose = Loose([0; 3]);
    fiat_poly1305_carry(&mut r1, r);
    fiat_poly1305_carry_square(&mut r2, r);
    fiat_poly1305_relax(&mut r2_loose, &r2);
    fiat_poly1305_carry_mul(&mut r3, &r2_loose, r);
    fiat_poly1305_carry_square(&mut r4, &r2_loose);
    let powers = [&r1, &r2, &r3, &r4].map(to_limbs);
    for p in [&mut r1, &mut r2, &mut r3, &mut r4] {
        overwrite(&mut p.0, [0; 3]);
    }
    overwrite(&mut r2_loose.0, [0; 3]);
    powers
}

/// `x`, fully reduced, in radix `2^26`.
fn to_limbs(x: &Tight) -> Limbs {
    let mut bytes = [0; 17];
    fiat_poly1305_to_bytes(&mut bytes, x);
    let word = |b: Option<&[u8; 8]>| u64::from_le_bytes(*b.unwrap_or(&[0; 8]));
    let (lo, hi) = (word(bytes.first_chunk()), word(bytes[8..].first_chunk()));
    let top = u64::from(bytes[16]);
    overwrite(&mut bytes, [0; 17]);
    [
        lo & MASK,
        (lo >> 26) & MASK,
        (lo >> 52 | hi << 12) & MASK,
        (hi >> 14) & MASK,
        hi >> 40 | top << 24,
    ]
}

/// `l`, limbs below `2^28`, carried into fiat's representation.
fn from_limbs(l: &Limbs) -> Tight {
    let [mut l0, mut l1, mut l2, mut l3, mut l4] = *l;
    l1 = l1.wrapping_add(l0 >> 26);
    l0 &= MASK;
    l2 = l2.wrapping_add(l1 >> 26);
    l1 &= MASK;
    l3 = l3.wrapping_add(l2 >> 26);
    l2 &= MASK;
    l4 = l4.wrapping_add(l3 >> 26);
    l3 &= MASK;
    l0 = l0.wrapping_add((l4 >> 26).wrapping_mul(5));
    l4 &= MASK;
    l1 = l1.wrapping_add(l0 >> 26);
    l0 &= MASK;
    // Fiat's 44, 43 and 43-bit limbs; the middle one may pass 43 bits,
    // which loose bounds allow and `carry` brings back.
    let mut loose = Loose([
        l0 | (l1 & ((1 << 18) - 1)) << 26,
        (l1 >> 18)
            .wrapping_add(l2 << 8)
            .wrapping_add((l3 & ((1 << 9) - 1)) << 34),
        (l3 >> 9).wrapping_add(l4 << 17),
    ]);
    let mut tight = Tight([0; 3]);
    fiat_poly1305_carry(&mut tight, &loose);
    overwrite(&mut loose.0, [0; 3]);
    tight
}

/// Value `i` of `values` in lane `i`.
#[inline]
#[target_feature(enable = "avx2")]
fn per_lane(values: [&Limbs; 4]) -> Lanes {
    let [l0, l1, l2, l3] = values;
    let mut out = [_mm256_set1_epi64x(0); 5];
    for ((((o, x0), x1), x2), x3) in out.iter_mut().zip(l0).zip(l1).zip(l2).zip(l3) {
        *o = _mm256_setr_epi64x(
            x0.cast_signed(),
            x1.cast_signed(),
            x2.cast_signed(),
            x3.cast_signed(),
        );
    }
    out
}

#[inline]
#[target_feature(enable = "avx2")]
fn multiplier(r: Lanes) -> Multiplier {
    let [_, r1, r2, r3, r4] = r;
    let times5 = |x| _mm256_add_epi64(x, _mm256_slli_epi64::<2>(x));
    Multiplier {
        r,
        r5: [times5(r1), times5(r2), times5(r3), times5(r4)],
    }
}

/// Blocks 0, 2, 1 and 3 of `group`, plus `2^128` each, one per lane.
#[inline]
#[target_feature(enable = "avx2")]
fn message(group: &[Block; 4]) -> Lanes {
    let [b0, b1, b2, b3] = group;
    let (a, b) = (load256(&[*b0, *b1]), load256(&[*b2, *b3]));
    let (lo, hi) = (_mm256_unpacklo_epi64(a, b), _mm256_unpackhi_epi64(a, b));
    let mask = _mm256_set1_epi64x(MASK.cast_signed());
    [
        _mm256_and_si256(lo, mask),
        _mm256_and_si256(_mm256_srli_epi64::<26>(lo), mask),
        _mm256_and_si256(
            _mm256_or_si256(_mm256_srli_epi64::<52>(lo), _mm256_slli_epi64::<12>(hi)),
            mask,
        ),
        _mm256_and_si256(_mm256_srli_epi64::<14>(hi), mask),
        _mm256_or_si256(_mm256_srli_epi64::<40>(hi), _mm256_set1_epi64x(1 << 24)),
    ]
}

#[inline]
#[target_feature(enable = "avx2")]
fn add(a: Lanes, b: Lanes) -> Lanes {
    let ([a0, a1, a2, a3, a4], [b0, b1, b2, b3, b4]) = (a, b);
    [
        _mm256_add_epi64(a0, b0),
        _mm256_add_epi64(a1, b1),
        _mm256_add_epi64(a2, b2),
        _mm256_add_epi64(a3, b3),
        _mm256_add_epi64(a4, b4),
    ]
}

/// `h * m` per lane, unreduced: `h` below `2^28`, so each of the five
/// products summed per limb stays below `2^28 * 5 * 2^26`.
#[inline]
#[target_feature(enable = "avx2")]
fn products(h: Lanes, m: &Multiplier) -> Lanes {
    let [r0, r1, r2, r3, r4] = m.r;
    let [s1, s2, s3, s4] = m.r5;
    [
        dot(h, [r0, s4, s3, s2, s1]),
        dot(h, [r1, r0, s4, s3, s2]),
        dot(h, [r2, r1, r0, s4, s3]),
        dot(h, [r3, r2, r1, r0, s4]),
        dot(h, [r4, r3, r2, r1, r0]),
    ]
}

/// The sum of the five products `a[i] * b[i]`.
#[inline]
#[target_feature(enable = "avx2")]
fn dot(a: Lanes, b: Lanes) -> __m256i {
    let ([a0, a1, a2, a3, a4], [b0, b1, b2, b3, b4]) = (a, b);
    _mm256_add_epi64(
        _mm256_add_epi64(
            _mm256_add_epi64(_mm256_mul_epu32(a0, b0), _mm256_mul_epu32(a1, b1)),
            _mm256_add_epi64(_mm256_mul_epu32(a2, b2), _mm256_mul_epu32(a3, b3)),
        ),
        _mm256_mul_epu32(a4, b4),
    )
}

/// Carries products `d` down to 26-bit limbs, but limb 1 may pass `2^26` by
/// up to `2^10`; `2^130` wraps around as 5.
#[inline]
#[target_feature(enable = "avx2")]
fn carry(d: Lanes) -> Lanes {
    let [mut d0, mut d1, mut d2, mut d3, mut d4] = d;
    let mask = _mm256_set1_epi64x(MASK.cast_signed());
    d1 = _mm256_add_epi64(d1, _mm256_srli_epi64::<26>(d0));
    d0 = _mm256_and_si256(d0, mask);
    d2 = _mm256_add_epi64(d2, _mm256_srli_epi64::<26>(d1));
    d1 = _mm256_and_si256(d1, mask);
    d3 = _mm256_add_epi64(d3, _mm256_srli_epi64::<26>(d2));
    d2 = _mm256_and_si256(d2, mask);
    d4 = _mm256_add_epi64(d4, _mm256_srli_epi64::<26>(d3));
    d3 = _mm256_and_si256(d3, mask);
    let c = _mm256_srli_epi64::<26>(d4);
    d4 = _mm256_and_si256(d4, mask);
    d0 = _mm256_add_epi64(d0, _mm256_add_epi64(c, _mm256_slli_epi64::<2>(c)));
    d1 = _mm256_add_epi64(d1, _mm256_srli_epi64::<26>(d0));
    d0 = _mm256_and_si256(d0, mask);
    [d0, d1, d2, d3, d4]
}

/// The four lanes of each limb, added.
#[inline]
#[target_feature(enable = "avx2")]
fn sum_lanes(h: Lanes) -> Limbs {
    let mut out = [0; 5];
    for (o, limb) in out.iter_mut().zip(h) {
        let mut lanes = store_u64x4(limb);
        *o = lanes.iter().fold(0u64, |s, l| s.wrapping_add(*l));
        overwrite(&mut lanes, [0; 4]);
    }
    out
}
