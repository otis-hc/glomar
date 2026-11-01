//! The portable NTT, its inverse, the inner product, `Decompose`, and the
//! sampling and unpacking loops.

use super::poly::{GAMMA2_32, HALF_Q, N, Poly, Q, ZETAS, caddq, centered, montgomery_reduce};
use crate::bits;
use crate::keccak::sponge::RATE_128;
use crate::platform::buffer::{blocks, blocks_mut};
use crate::platform::ct::opaque;

pub(super) fn ntt(f: &mut Poly) {
    let mut zetas = ZETAS.iter().skip(1);
    for len in [128, 64, 32, 16, 8, 4, 2, 1] {
        for (chunk, &zeta) in blocks_mut(f, len << 1).zip(&mut zetas) {
            let Some((lo, hi)) = chunk.split_at_mut_checked(len) else {
                continue;
            };
            for (a, b) in lo.iter_mut().zip(hi) {
                let t = montgomery_reduce(i64::from(zeta).wrapping_mul(i64::from(*b)));
                *b = a.wrapping_sub(t);
                *a = a.wrapping_add(t);
            }
        }
    }
}

pub(super) fn inverse_ntt(f: &mut Poly) {
    // Algorithm 42 walks `m` down from 255, chunk by chunk.
    let mut zetas = ZETAS.iter().rev();
    for len in [1, 2, 4, 8, 16, 32, 64, 128] {
        for (chunk, &zeta) in blocks_mut(f, len << 1).zip(&mut zetas) {
            let Some((lo, hi)) = chunk.split_at_mut_checked(len) else {
                continue;
            };
            for (a, b) in lo.iter_mut().zip(hi) {
                let t = *a;
                *a = t.wrapping_add(*b);
                let diff = i64::from(t.wrapping_sub(*b));
                *b = montgomery_reduce(i64::from(zeta.wrapping_neg()).wrapping_mul(diff));
            }
        }
    }
    // 2^64 / 256 mod q: the `2^32` for `pointwise`, and `256^-1`.
    for a in f.iter_mut() {
        *a = caddq(montgomery_reduce(41978i64.wrapping_mul(i64::from(*a))));
    }
}

pub(super) fn inner_product(out: &mut Poly, f: &[Poly], g: &[Poly]) {
    let mut acc = [0i64; N];
    for (f, g) in f.iter().zip(g) {
        for ((acc, &a), &b) in acc.iter_mut().zip(f).zip(g) {
            *acc = acc.wrapping_add(i64::from(a).wrapping_mul(i64::from(b)));
        }
    }
    for (out, acc) in out.iter_mut().zip(acc) {
        *out = montgomery_reduce(acc);
    }
}

pub(super) fn decompose(f: &Poly, gamma2: i32, high: &mut Poly, low: &mut Poly) {
    for ((&r, r1), r0) in f.iter().zip(high).zip(low) {
        (*r1, *r0) = decompose_coefficient(r, gamma2);
    }
}

/// The reference implementation's division-free form of Algorithm 36.
fn decompose_coefficient(r: i32, gamma2: i32) -> (i32, i32) {
    let mut r1 = r.wrapping_add(127) >> 7;
    if gamma2 == GAMMA2_32 {
        r1 = (r1.wrapping_mul(1025).wrapping_add(1 << 21) >> 22) & 15;
    } else {
        r1 = r1.wrapping_mul(11275).wrapping_add(1 << 23) >> 24;
        // 0 if `r1 > 43`. The bit passes a barrier: at opt-level 1, LLVM
        // turns the mask into a branch.
        let over = (43i32.wrapping_sub(r1) >> 31).cast_unsigned() & 1;
        let [over, ..] = opaque(u64::from(over)).to_le_bytes();
        r1 &= i32::from(over).wrapping_sub(1);
    }
    let mut r0 = r.wrapping_sub(r1.wrapping_mul(gamma2).wrapping_mul(2));
    r0 = r0.wrapping_sub(HALF_Q.wrapping_sub(r0) >> 31 & Q);
    (r1, r0)
}

pub(super) fn add_assign(f: &mut Poly, g: &Poly) {
    for (a, &b) in f.iter_mut().zip(g) {
        *a = caddq(a.wrapping_add(b).wrapping_sub(Q));
    }
}

pub(super) fn rsub_assign(f: &mut Poly, g: &Poly) {
    for (a, &b) in f.iter_mut().zip(g) {
        *a = caddq(b.wrapping_sub(*a));
    }
}

/// Whether both margins keep their sign bit clear. Not `max`, which
/// vectorises to `vpmaxsd`, nor an OR, which LLVM may emit as `orps`; neither
/// is in Intel's DOIT list.
pub(super) fn all_below(v: &[Poly], bound: i32, centre: bool) -> u8 {
    let limit = bound.wrapping_sub(1);
    let inside = v.as_flattened().iter().fold(-1, |acc, &c| {
        let c = if centre { centered(c) } else { c };
        acc & !limit.wrapping_sub(c) & !c.wrapping_add(limit)
    });
    u8::from(inside < 0)
}

pub(super) fn rej_ntt_block(f: &mut Poly, filled: usize, block: &[u8; RATE_128]) -> usize {
    rej_ntt_candidates(f, filled, block)
}

/// Algorithm 14, `CoeffFromThreeBytes`, on every three bytes.
pub(super) fn rej_ntt_candidates(f: &mut Poly, mut filled: usize, bytes: &[u8]) -> usize {
    // `blocks`, not `as_chunks`: dividing by 3 stays a `div` at opt-level z.
    for triple in blocks(bytes, 3) {
        let &[b0, b1, b2] = triple else { continue };
        let z = i32::from_le_bytes([b0, b1, b2 & 0x7f, 0]);
        // A rejected value is written too, then overwritten.
        if let Some(c) = f.get_mut(filled) {
            *c = z;
            filled = filled.wrapping_add(usize::from(z < Q));
        }
    }
    filled
}

pub(super) fn unpack_mask(out: &mut Poly, bytes: &[u8], gamma1_bits: u32) {
    let gamma1 = 1i32.wrapping_shl(gamma1_bits);
    let mut values = bits::unpack(bytes, gamma1_bits.wrapping_add(1));
    for c in out {
        *c = caddq(gamma1.wrapping_sub(values.next().unwrap_or(0).cast_signed()));
    }
}
