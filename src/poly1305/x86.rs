//! Poly1305 on eight blocks at once in AVX-512 registers, four in AVX2 ones
//! or two in SSE2 ones (Goll and Gueron, "Vectorization of Poly1305 Message Authentication
//! Code", 2015): each 64-bit lane runs Horner's rule by `r^n`, for `n`
//! lanes, over every `n`th block, in five 26-bit limbs that PMULUDQ
//! multiplies 32 x 32 bits. The last group is multiplied by `r^n` down to
//! `r` instead, so the lanes sum to `h`.
//!
//! The powers of `r` come from fiat-crypto's arithmetic; only the lane
//! products are written by hand, once for both widths.

use super::Block;
use crate::fiat::poly1305::{
    fiat_poly1305_carry, fiat_poly1305_carry_mul, fiat_poly1305_carry_square,
    fiat_poly1305_loose_field_element as Loose, fiat_poly1305_relax,
    fiat_poly1305_tight_field_element as Tight, fiat_poly1305_to_bytes,
};
use crate::platform::cpu;
use crate::platform::zeroize::overwrite;

/// A value modulo `2^130 - 5` in radix `2^26`.
type Limbs = [u64; 5];

const MASK: u64 = (1 << 26) - 1;

/// Absorbs `groups` of eight blocks into `h`, with `r` the clamped key and
/// `r2` its square.
#[inline(never)]
pub(super) fn absorb_avx512(
    cpu: impl cpu::Token,
    h: &mut Tight,
    r: &Loose,
    r2: &Loose,
    groups: &[[Block; 8]],
) {
    absorb_avx512_powers(cpu, h, &mut powers_to_16(r, r2), groups);
}

cpu::kernel! { Poly1305Avx512 =>
    fn absorb_avx512_powers(h: &mut Tight, powers: &mut [Limbs; 9], groups: &[[Block; 8]]) {
        avx512::absorb(h, powers, groups);
    }
}

/// `r` to `r^8`, then `r^16`. Never inlined, so its scratch and the
/// kernel's spills are not on the stack at once.
#[inline(never)]
fn powers_to_16(r: &Loose, r2: &Loose) -> [Limbs; 9] {
    let [mut t1, mut t2, mut t3] = [const { Tight([0; 3]) }; 3];
    fiat_poly1305_carry(&mut t1, r);
    fiat_poly1305_carry(&mut t2, r2);
    fiat_poly1305_carry_mul(&mut t3, r2, r);
    let t4 = square(&t2);
    let [t5, t7] = [&t1, &t3].map(|t| product(&t4, t));
    let [t6, t8] = [&t3, &t4].map(square);
    let t16 = square(&t8);
    to_limbs_wiped([t1, t2, t3, t4, t5, t6, t7, t8, t16])
}

cpu::kernel! { Poly1305Avx2 =>
    /// Absorbs `groups` of four blocks into `h`, with `r` the clamped key
    /// and `r2` its square.
    pub(super) fn absorb_avx2(h: &mut Tight, r: &Loose, r2: &Loose, groups: &[[Block; 4]]) {
        let [mut t1, mut t2, mut t3] = [const { Tight([0; 3]) }; 3];
        fiat_poly1305_carry(&mut t1, r);
        fiat_poly1305_carry(&mut t2, r2);
        fiat_poly1305_carry_mul(&mut t3, r2, r);
        let t4 = square(&t2);
        let t8 = square(&t4);
        avx2::absorb(h, &mut to_limbs_wiped([t1, t2, t3, t4, t8]), groups);
    }
}

cpu::kernel! { Poly1305Sse2 =>
    /// Absorbs `pairs` of blocks into `h`, with `r` the clamped key and `r2`
    /// its square.
    // SSE2 is baseline on x86-64, so this would inline, under AVX2's frame.
    #[inline(never)]
    pub(super) fn absorb_sse2(h: &mut Tight, r: &Loose, r2: &Loose, pairs: &[[Block; 2]]) {
        let [mut t1, mut t2] = [const { Tight([0; 3]) }; 2];
        fiat_poly1305_carry(&mut t1, r);
        fiat_poly1305_carry(&mut t2, r2);
        let t4 = square(&t2);
        sse2::absorb(h, &mut to_limbs_wiped([t1, t2, t4]), pairs);
    }
}

/// `powers`, fully reduced, in radix `2^26`; wipes them.
fn to_limbs_wiped<const N: usize>(mut powers: [Tight; N]) -> [Limbs; N] {
    let limbs = powers.each_ref().map(to_limbs);
    for p in &mut powers {
        overwrite(&mut p.0, [0; 3]);
    }
    limbs
}

/// Wipes `powers` one value at a time: one volatile store of the whole
/// array is a `memcpy` from a zeroed copy, which takes as much stack again.
fn wipe(powers: &mut [Limbs]) {
    for p in powers {
        overwrite(p, [0; 5]);
    }
}

/// `x^2`, with `x` loose; wipes the tight copy.
fn square(x: &Tight) -> Tight {
    let mut loose = Loose([0; 3]);
    let mut out = Tight([0; 3]);
    fiat_poly1305_relax(&mut loose, x);
    fiat_poly1305_carry_square(&mut out, &loose);
    overwrite(&mut loose.0, [0; 3]);
    out
}

/// `x * y`, both tight; wipes the loose copies.
fn product(x: &Tight, y: &Tight) -> Tight {
    let mut loose = [Loose([0; 3]), Loose([0; 3])];
    let mut out = Tight([0; 3]);
    fiat_poly1305_relax(&mut loose[0], x);
    fiat_poly1305_relax(&mut loose[1], y);
    fiat_poly1305_carry_mul(&mut out, &loose[0], &loose[1]);
    overwrite(&mut loose, [const { Loose([0; 3]) }; 2]);
    out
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

/// `l`, limbs below `2^29`, carried into fiat's representation.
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

/// The arithmetic on `Lanes`, limbs `0..5` of one value per 64-bit lane of
/// `$v`, under `$feature`; the same for every width. `message`, defined
/// beside it, loads a group of blocks, one per lane.
macro_rules! lanes {
    ($feature:literal, $v:ty, $lanes:literal, $add:ident, $and:ident, $or:ident, $mul:ident,
     $slli:ident, $srli:ident, $set1:ident) => {
        use super::{Limbs, MASK, from_limbs, to_limbs, wipe};
        use crate::platform::zeroize::overwrite;

        type Lanes = [$v; 5];

        /// A multiplier per lane: limbs `r` and `5 * r[1..]`, which the
        /// limbs above `2^130` wrap around to.
        struct Multiplier {
            r: Lanes,
            r5: [$v; 4],
        }

        /// `start` begins the lanes, which then run Horner's rule by
        /// `step`, two groups a round by `step2`, its square; `last` are
        /// the powers that finish the sum, by which the lanes' last blocks
        /// are multiplied, in the order `message` puts them. Its lanes are
        /// built after the loop, which keeps them off the stack the loop
        /// spills to.
        #[target_feature(enable = $feature)]
        fn horner(
            h: &mut Tight,
            groups: &[[Block; $lanes]],
            start: Lanes,
            [step, step2]: [&Multiplier; 2],
            last: [&Limbs; $lanes],
        ) {
            let Some((first, rest)) = groups.split_first() else {
                return;
            };
            let mut acc = add(message(first), start);
            let (pairs, single) = rest.as_chunks::<2>();
            // `acc * step2 + g1 * step` sums two products before one carry.
            // The loop carries them unreduced, so the carry that bounds each
            // multiplier input is in the same block: LLVM's instruction
            // selection only then keeps one PMULUDQ per product, not a
            // 64-bit emulation.
            if let Some(([g1, g2], more)) = pairs.split_first() {
                let mut d = add(products(acc, step2), products(message(g1), step));
                let mut pending = g2;
                for [g1, g2] in more {
                    let acc = add(carry(d), message(pending));
                    d = add(products(acc, step2), products(message(g1), step));
                    pending = g2;
                }
                acc = add(carry(d), message(pending));
            }
            if let [g] = single {
                acc = add(carry(products(acc, step)), message(g));
            }
            let mut sum = sum_lanes(&carry(products(acc, &multiplier(per_lane(last)))));
            *h = from_limbs(&sum);
            overwrite(&mut sum, [0; 5]);
        }

        #[inline]
        #[target_feature(enable = $feature)]
        fn multiplier(r: Lanes) -> Multiplier {
            let [_, r1, r2, r3, r4] = r;
            let times5 = |x| $add(x, $slli::<2>(x));
            Multiplier {
                r,
                r5: [times5(r1), times5(r2), times5(r3), times5(r4)],
            }
        }

        /// Limbs below `2^26`, the top one with `2^128` added.
        #[inline]
        #[target_feature(enable = $feature)]
        fn split(lo: $v, hi: $v) -> Lanes {
            let mask = $set1(MASK.cast_signed());
            [
                $and(lo, mask),
                $and($srli::<26>(lo), mask),
                $and($or($srli::<52>(lo), $slli::<12>(hi)), mask),
                $and($srli::<14>(hi), mask),
                $or($srli::<40>(hi), $set1(1 << 24)),
            ]
        }

        #[inline]
        #[target_feature(enable = $feature)]
        fn add(a: Lanes, b: Lanes) -> Lanes {
            let ([a0, a1, a2, a3, a4], [b0, b1, b2, b3, b4]) = (a, b);
            [
                $add(a0, b0),
                $add(a1, b1),
                $add(a2, b2),
                $add(a3, b3),
                $add(a4, b4),
            ]
        }

        /// `h * m` per lane, unreduced: `h` below `2^28`, so each limb, five
        /// products below `2^28 * 5 * 2^26`, stays below `2^59`.
        #[inline]
        #[target_feature(enable = $feature)]
        fn products(h: Lanes, m: &Multiplier) -> Lanes {
            let h = h.map(|x| opaque(x));
            let [r0, r1, r2, r3, r4] = m.r.map(|r| opaque(r));
            let [s1, s2, s3, s4] = m.r5.map(|s| opaque(s));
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
        #[target_feature(enable = $feature)]
        fn dot(a: Lanes, b: Lanes) -> $v {
            let ([a0, a1, a2, a3, a4], [b0, b1, b2, b3, b4]) = (a, b);
            $add(
                $add(
                    $add($mul(a0, b0), $mul(a1, b1)),
                    $add($mul(a2, b2), $mul(a3, b3)),
                ),
                $mul(a4, b4),
            )
        }

        /// Carries `d`, limbs below `2^60` (two sums of products), down to
        /// 26-bit limbs, but limb 1 may pass `2^26` by up to `2^11`; `2^130`
        /// wraps around as 5.
        #[inline]
        #[target_feature(enable = $feature)]
        fn carry(d: Lanes) -> Lanes {
            let [mut d0, mut d1, mut d2, mut d3, mut d4] = d;
            let mask = $set1(MASK.cast_signed());
            d1 = $add(d1, $srli::<26>(d0));
            d0 = $and(d0, mask);
            d2 = $add(d2, $srli::<26>(d1));
            d1 = $and(d1, mask);
            d3 = $add(d3, $srli::<26>(d2));
            d2 = $and(d2, mask);
            d4 = $add(d4, $srli::<26>(d3));
            d3 = $and(d3, mask);
            let c = $srli::<26>(d4);
            d4 = $and(d4, mask);
            d0 = $add(d0, $add(c, $slli::<2>(c)));
            d1 = $add(d1, $srli::<26>(d0));
            d0 = $and(d0, mask);
            [d0, d1, d2, d3, d4]
        }
    };
}

mod avx512 {
    use super::{Block, Tight};
    use crate::platform::ct;
    use crate::platform::simd::arch::{
        __m512i, _mm512_add_epi64, _mm512_and_si512, _mm512_mul_epu32, _mm512_or_si512,
        _mm512_reduce_add_epi64, _mm512_set1_epi64, _mm512_setr_epi64, _mm512_slli_epi64,
        _mm512_srli_epi64, _mm512_unpackhi_epi64, _mm512_unpacklo_epi64,
    };
    use crate::platform::simd::{load512, opaque512 as opaque};

    lanes!(
        "avx512f",
        __m512i,
        8,
        _mm512_add_epi64,
        _mm512_and_si512,
        _mm512_or_si512,
        _mm512_mul_epu32,
        _mm512_slli_epi64,
        _mm512_srli_epi64,
        _mm512_set1_epi64
    );

    /// `powers` are `r` to `r^8`, then `r^16`; wiped after.
    #[target_feature(enable = "avx512f")]
    pub(super) fn absorb(h: &mut Tight, powers: &mut [Limbs; 9], groups: &[[Block; 8]]) {
        // Lanes are built in registers: through arrays, each costs 320 bytes
        // of frame and eight stores that one load waits on.
        let [r1, r2, r3, r4, r5, r6, r7, r8, r16] = &*powers;
        let mut start = to_limbs(h);
        horner(
            h,
            groups,
            start.map(|l| _mm512_setr_epi64(ct::opaque(l).cast_signed(), 0, 0, 0, 0, 0, 0, 0)),
            [
                &multiplier(r8.map(|l| _mm512_set1_epi64(l.cast_signed()))),
                &multiplier(r16.map(|l| _mm512_set1_epi64(l.cast_signed()))),
            ],
            // `message` puts blocks 0, 4, 1, 5, 2, 6, 3 and 7 in lanes 0 to 7.
            [r8, r4, r7, r3, r6, r2, r5, r1],
        );
        wipe(powers);
        overwrite(&mut start, [0; 5]);
    }

    /// Value `i` of `values` in lane `i`.
    #[inline]
    #[target_feature(enable = "avx512f")]
    fn per_lane(values: [&Limbs; 8]) -> Lanes {
        // Through general registers, as in `sse2::per_lane`.
        let mut columns = values.map(|v| v.iter().map(|l| ct::opaque(*l).cast_signed()));
        // `from_fn` runs in index order, so row `i` takes limb `i` of each.
        core::array::from_fn(|_| {
            let [l0, l1, l2, l3, l4, l5, l6, l7] =
                columns.each_mut().map(|c| c.next().unwrap_or(0));
            _mm512_setr_epi64(l0, l1, l2, l3, l4, l5, l6, l7)
        })
    }

    /// Blocks 0, 4, 1, 5, 2, 6, 3 and 7 of `group`, one per lane.
    #[inline]
    #[target_feature(enable = "avx512f")]
    fn message(group: &[Block; 8]) -> Lanes {
        let [b0, b1, b2, b3, b4, b5, b6, b7] = group;
        let a = load512(&[*b0, *b1, *b2, *b3]);
        let b = load512(&[*b4, *b5, *b6, *b7]);
        split(_mm512_unpacklo_epi64(a, b), _mm512_unpackhi_epi64(a, b))
    }

    /// The eight lanes of each limb, added.
    #[inline]
    #[target_feature(enable = "avx512f")]
    fn sum_lanes(h: &Lanes) -> Limbs {
        h.map(|limb| _mm512_reduce_add_epi64(limb).cast_unsigned())
    }
}

mod avx2 {
    use super::{Block, Tight};
    use crate::platform::simd::arch::{
        __m256i, _mm256_add_epi64, _mm256_and_si256, _mm256_mul_epu32, _mm256_or_si256,
        _mm256_set1_epi64x, _mm256_setr_epi64x, _mm256_slli_epi64, _mm256_srli_epi64,
        _mm256_unpackhi_epi64, _mm256_unpacklo_epi64,
    };
    use crate::platform::simd::{load256, opaque256 as opaque, store_u64x4};

    lanes!(
        "avx2",
        __m256i,
        4,
        _mm256_add_epi64,
        _mm256_and_si256,
        _mm256_or_si256,
        _mm256_mul_epu32,
        _mm256_slli_epi64,
        _mm256_srli_epi64,
        _mm256_set1_epi64x
    );

    /// `powers` are `r`, `r^2`, `r^3`, `r^4` and `r^8`; wiped after.
    #[target_feature(enable = "avx2")]
    pub(super) fn absorb(h: &mut Tight, powers: &mut [Limbs; 5], groups: &[[Block; 4]]) {
        // Arrays are wiped here; vectors are left to the stack scrub and the
        // register clearing around every public call, as in POLYVAL's kernels.
        let [r1, r2, r3, r4, r8] = &*powers;
        let mut start = to_limbs(h);
        let zero = [0; 5];
        horner(
            h,
            groups,
            per_lane([&start, &zero, &zero, &zero]),
            [
                &multiplier(per_lane([r4; 4])),
                &multiplier(per_lane([r8; 4])),
            ],
            // `message` puts blocks 0, 2, 1 and 3 in lanes 0 to 3.
            [r4, r2, r3, r1],
        );
        wipe(powers);
        overwrite(&mut start, [0; 5]);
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

    /// Blocks 0, 2, 1 and 3 of `group`, one per lane.
    #[inline]
    #[target_feature(enable = "avx2")]
    fn message(group: &[Block; 4]) -> Lanes {
        let [b0, b1, b2, b3] = group;
        let (a, b) = (load256(&[*b0, *b1]), load256(&[*b2, *b3]));
        split(_mm256_unpacklo_epi64(a, b), _mm256_unpackhi_epi64(a, b))
    }

    /// The four lanes of each limb, added.
    #[inline]
    #[target_feature(enable = "avx2")]
    fn sum_lanes(h: &Lanes) -> Limbs {
        let mut out = [0; 5];
        for (o, limb) in out.iter_mut().zip(h) {
            let mut lanes = store_u64x4(*limb);
            *o = lanes.iter().fold(0u64, |s, l| s.wrapping_add(*l));
            overwrite(&mut lanes, [0; 4]);
        }
        out
    }
}

mod sse2 {
    use super::{Block, Tight};
    use crate::platform::ct;
    use crate::platform::simd::arch::{
        __m128i, _mm_add_epi64, _mm_and_si128, _mm_mul_epu32, _mm_or_si128, _mm_set_epi64x,
        _mm_set1_epi64x, _mm_slli_epi64, _mm_srli_epi64, _mm_unpackhi_epi64, _mm_unpacklo_epi64,
    };
    use crate::platform::simd::{load128, opaque128 as opaque, store_u64x2};

    lanes!(
        "sse2",
        __m128i,
        2,
        _mm_add_epi64,
        _mm_and_si128,
        _mm_or_si128,
        _mm_mul_epu32,
        _mm_slli_epi64,
        _mm_srli_epi64,
        _mm_set1_epi64x
    );

    /// `powers` are `r`, `r^2` and `r^4`; wiped after.
    #[target_feature(enable = "sse2")]
    pub(super) fn absorb(h: &mut Tight, powers: &mut [Limbs; 3], pairs: &[[Block; 2]]) {
        let [r1, r2, r4] = &*powers;
        let mut start = to_limbs(h);
        horner(
            h,
            pairs,
            per_lane([&start, &[0; 5]]),
            [
                &multiplier(per_lane([r2; 2])),
                &multiplier(per_lane([r4; 2])),
            ],
            [r2, r1],
        );
        wipe(powers);
        overwrite(&mut start, [0; 5]);
    }

    /// Value `i` of `values` in lane `i`.
    #[inline]
    #[target_feature(enable = "sse2")]
    fn per_lane(values: [&Limbs; 2]) -> Lanes {
        let [l0, l1] = values;
        let mut out = [_mm_set1_epi64x(0); 5];
        // Through registers: LLVM otherwise merges the loads with MOVLPD,
        // which Intel's DOIT list leaves out.
        for ((o, x0), x1) in out.iter_mut().zip(l0).zip(l1) {
            *o = _mm_set_epi64x(ct::opaque(*x1).cast_signed(), ct::opaque(*x0).cast_signed());
        }
        out
    }

    /// Blocks 0 and 1 of `pair`, one per lane.
    #[inline]
    #[target_feature(enable = "sse2")]
    fn message(pair: &[Block; 2]) -> Lanes {
        let [b0, b1] = pair;
        let (a, b) = (load128(b0), load128(b1));
        split(_mm_unpacklo_epi64(a, b), _mm_unpackhi_epi64(a, b))
    }

    /// The two lanes of each limb, added.
    #[inline]
    #[target_feature(enable = "sse2")]
    fn sum_lanes(h: &Lanes) -> Limbs {
        let mut out = [0; 5];
        for (o, limb) in out.iter_mut().zip(h) {
            let mut lanes = store_u64x2(*limb);
            *o = lanes.iter().fold(0u64, |s, l| s.wrapping_add(*l));
            overwrite(&mut lanes, [0; 2]);
        }
        out
    }
}
