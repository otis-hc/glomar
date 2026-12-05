//! Poly1305 on eight blocks at once in AVX-512 registers, four in AVX2 ones
//! or two in SSE2 ones, in five 26-bit limbs per 64-bit lane that PMULUDQ
//! multiplies 32 x 32 bits (see [`super::vector`]).

use super::Block;
use super::vector::{Limbs, lanes, square, to_limbs_wiped};
use crate::fiat::poly1305::{
    fiat_poly1305_carry, fiat_poly1305_carry_mul, fiat_poly1305_loose_field_element as Loose,
    fiat_poly1305_relax, fiat_poly1305_tight_field_element as Tight,
};
use crate::platform::cpu;
use crate::platform::zeroize::overwrite;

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

mod avx512 {
    use super::{Block, Tight};
    use crate::platform::ct;
    use crate::platform::simd::arch::{
        __m512i, _mm512_add_epi64, _mm512_and_si512, _mm512_mul_epu32, _mm512_or_si512,
        _mm512_reduce_add_epi64, _mm512_set1_epi64, _mm512_setr_epi64, _mm512_slli_epi64,
        _mm512_srli_epi64, _mm512_unpackhi_epi64, _mm512_unpacklo_epi64,
    };
    use crate::platform::simd::{load512, opaque512 as opaque};

    super::lanes!(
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

    super::lanes!(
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

    super::lanes!(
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
