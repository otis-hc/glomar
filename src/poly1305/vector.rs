//! What the vector tiers share: values in five 26-bit limbs, the lanes'
//! multiplier products and carries, written once for every register width
//! (Goll and Gueron, "Vectorization of Poly1305 Message Authentication
//! Code", 2015). Each 64-bit lane runs Horner's rule by `r^n`, for `n`
//! lanes, over every `n`th block; the last group is multiplied by `r^n`
//! down to `r` instead, so the lanes sum to `h`.
//!
//! The powers of `r` come from fiat-crypto's arithmetic; only the lane
//! products are written by hand.

use crate::fiat::poly1305::{
    fiat_poly1305_carry, fiat_poly1305_carry_square, fiat_poly1305_loose_field_element as Loose,
    fiat_poly1305_relax, fiat_poly1305_tight_field_element as Tight, fiat_poly1305_to_bytes,
};
use crate::platform::zeroize::overwrite;

/// A value modulo `2^130 - 5` in radix `2^26`.
pub(super) type Limbs = [u64; 5];

pub(super) const MASK: u64 = (1 << 26) - 1;

/// `powers`, fully reduced, in radix `2^26`; wipes them.
pub(super) fn to_limbs_wiped<const N: usize>(mut powers: [Tight; N]) -> [Limbs; N] {
    let limbs = powers.each_ref().map(to_limbs);
    for p in &mut powers {
        overwrite(&mut p.0, [0; 3]);
    }
    limbs
}

/// Wipes `powers` one value at a time: one volatile store of the whole
/// array is a `memcpy` from a zeroed copy, which takes as much stack again.
pub(super) fn wipe(powers: &mut [Limbs]) {
    for p in powers {
        overwrite(p, [0; 5]);
    }
}

/// `x^2`, with `x` loose; wipes the tight copy.
pub(super) fn square(x: &Tight) -> Tight {
    let mut loose = Loose([0; 3]);
    let mut out = Tight([0; 3]);
    fiat_poly1305_relax(&mut loose, x);
    fiat_poly1305_carry_square(&mut out, &loose);
    overwrite(&mut loose.0, [0; 3]);
    out
}

/// `x`, fully reduced, in radix `2^26`.
pub(super) fn to_limbs(x: &Tight) -> Limbs {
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
pub(super) fn from_limbs(l: &Limbs) -> Tight {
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
/// `$v`, under `$feature`; the same for every width. Defined beside it:
/// `message` loads a group of blocks, one per lane; `per_lane` and
/// `sum_lanes` move limbs in and out; `opaque` hides `$mul`'s operands.
macro_rules! lanes {
    ($feature:literal, $v:ty, $lanes:literal, $add:ident, $and:ident, $or:ident, $mul:ident,
     $slli:ident, $srli:ident, $set1:ident) => {
        use crate::platform::zeroize::overwrite;
        use $crate::hazmat::poly1305::vector::{Limbs, MASK, from_limbs, to_limbs, wipe};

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

pub(super) use lanes;
