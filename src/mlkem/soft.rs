//! The portable NTT, its inverse, the base case products and the
//! transpose, row by row as [`super::poly`] describes, in arrays LLVM
//! vectorises.

use super::poly::{
    GAMMA_ROWS, INVERSE_LANE_ZETAS, N, NTT_LANE_ZETAS, Poly, Q, Row, SPLAT_ZETAS, barrett_reduce,
    fqmul, montgomery_reduce,
};
use crate::keccak::sponge::RATE_128;
#[cfg(any(target_feature = "avxvnni", target_feature = "avx512vnni"))]
use crate::platform::ct::opaque;

pub(super) fn ntt(f: &mut Poly) {
    ntt_layer::<8>(f, SPLAT_ZETAS[..1].iter());
    ntt_layer::<4>(f, SPLAT_ZETAS[1..3].iter());
    ntt_layer::<2>(f, SPLAT_ZETAS[3..7].iter());
    ntt_layer::<1>(f, SPLAT_ZETAS[7..].iter());
    transpose(f);
    ntt_layer::<8>(f, NTT_LANE_ZETAS[..1].iter());
    ntt_layer::<4>(f, NTT_LANE_ZETAS[1..3].iter());
    ntt_layer::<2>(f, NTT_LANE_ZETAS[3..].iter());
    for a in f.iter_mut() {
        *a = barrett_reduce(*a);
    }
}

pub(super) fn inverse_ntt(f: &mut Poly) {
    inverse_ntt_layer::<2>(f, INVERSE_LANE_ZETAS[..4].iter());
    inverse_ntt_layer::<4>(f, INVERSE_LANE_ZETAS[4..6].iter());
    inverse_ntt_layer::<8>(f, INVERSE_LANE_ZETAS[6..].iter());
    transpose(f);
    inverse_ntt_layer::<1>(f, SPLAT_ZETAS[7..].iter().rev());
    inverse_ntt_layer::<2>(f, SPLAT_ZETAS[3..7].iter().rev());
    inverse_ntt_layer::<4>(f, SPLAT_ZETAS[1..3].iter().rev());
    inverse_ntt_layer::<8>(f, SPLAT_ZETAS[..1].iter());
    // R^2 / 128 mod q.
    for a in f.iter_mut() {
        *a = fqmul(*a, 1441);
    }
}

/// Cooley-Tukey butterflies between rows `D` apart, a zeta row per block.
fn ntt_layer<'a, const D: usize>(f: &mut Poly, zetas: impl Iterator<Item = &'a Row>) {
    for ([lo, hi], zeta) in blocks::<D>(f).zip(zetas) {
        for (lo, hi) in lo.iter_mut().zip(hi) {
            for ((a, b), &zeta) in lo.iter_mut().zip(hi).zip(zeta) {
                let t = fqmul(zeta, *b);
                *b = a.wrapping_sub(t);
                *a = a.wrapping_add(t);
            }
        }
    }
}

/// Gentleman-Sande butterflies between rows `D` apart, a zeta row per block.
fn inverse_ntt_layer<'a, const D: usize>(f: &mut Poly, zetas: impl Iterator<Item = &'a Row>) {
    for ([lo, hi], zeta) in blocks::<D>(f).zip(zetas) {
        for (lo, hi) in lo.iter_mut().zip(hi) {
            for ((a, b), &zeta) in lo.iter_mut().zip(hi).zip(zeta) {
                let t = *a;
                *a = barrett_reduce(t.wrapping_add(*b));
                *b = fqmul(zeta, b.wrapping_sub(t));
            }
        }
    }
}

/// The rows of `f` in blocks of `2D`, each split into halves.
fn blocks<const D: usize>(f: &mut Poly) -> impl Iterator<Item = &mut [[Row; D]; 2]> {
    let rows = f.as_chunks_mut::<16>().0;
    rows.as_chunks_mut::<D>()
        .0
        .as_chunks_mut::<2>()
        .0
        .iter_mut()
}

pub(super) fn transpose(f: &mut Poly) {
    swap_quadrants::<8>(f);
    swap_quadrants::<4>(f);
    swap_quadrants::<2>(f);
    swap_quadrants::<1>(f);
}

/// In each block of `2H x 2H`, the two off-diagonal quadrants swap.
fn swap_quadrants<const H: usize>(f: &mut Poly) {
    for [top, bottom] in blocks::<H>(f) {
        for (top, bottom) in top.iter_mut().zip(bottom) {
            let top = top.as_chunks_mut::<H>().0.as_chunks_mut::<2>().0;
            let bottom = bottom.as_chunks_mut::<H>().0.as_chunks_mut::<2>().0;
            for ([_, upper], [lower, _]) in top.iter_mut().zip(bottom) {
                core::mem::swap(upper, lower);
            }
        }
    }
}

pub(super) fn inner_product(a: &[Poly], b: &[Poly]) -> Poly {
    let row_pair = |f: &Poly, j: usize| {
        let pairs = f.as_chunks::<16>().0.as_chunks::<2>().0;
        pairs.get(j).copied().unwrap_or_default()
    };
    let mut f = [0; N];
    let pairs = f.as_chunks_mut::<16>().0.as_chunks_mut::<2>().0;
    for (j, (out, gammas)) in (0..GAMMA_ROWS.len()).zip(pairs.iter_mut().zip(&GAMMA_ROWS)) {
        let mut acc = [[0i32; 16]; 2];
        for (a, b) in a.iter().zip(b) {
            let ([a0, a1], [b0, b1]) = (row_pair(a, j), row_pair(b, j));
            let [c0, c1] = &mut acc;
            let lanes = (c0.iter_mut().zip(c1))
                .zip(a0.iter().zip(&a1))
                .zip(b0.iter().zip(&b1))
                .zip(gammas);
            for ((((c0, c1), (&a0, &a1)), (&b0, &b1)), &gamma) in lanes {
                let b1_gamma = i32::from(fqmul(b1, gamma));
                let [a0, a1, b0, b1] = [a0, a1, b0, b1].map(i32::from);
                *c0 = c0
                    .wrapping_add(unfused(a0.wrapping_mul(b0)))
                    .wrapping_add(unfused(a1.wrapping_mul(b1_gamma)));
                *c1 = c1
                    .wrapping_add(unfused(a0.wrapping_mul(b1)))
                    .wrapping_add(unfused(a1.wrapping_mul(b0)));
            }
        }
        for (out, acc) in out.as_flattened_mut().iter_mut().zip(acc.as_flattened()) {
            *out = montgomery_reduce(*acc);
        }
    }
    f
}

/// `x`, through a barrier on VNNI targets, where LLVM fuses
/// [`inner_product`]'s products into VPDPWSSD, which is not in Intel's DOIT
/// list. Those CPUs all run the AVX2 tier, so the barrier costs nothing.
#[cfg(any(target_feature = "avxvnni", target_feature = "avx512vnni"))]
fn unfused(x: i32) -> i32 {
    let [b0, b1, b2, b3, ..] = opaque(u64::from(x.cast_unsigned())).to_le_bytes();
    i32::from_le_bytes([b0, b1, b2, b3])
}

#[cfg(not(any(target_feature = "avxvnni", target_feature = "avx512vnni")))]
const fn unfused(x: i32) -> i32 {
    x
}

pub(super) fn sample_ntt(f: &mut Poly, mut filled: usize, bytes: &[u8; RATE_128]) -> usize {
    for &[b0, b1, b2, b3, b4, b5] in bytes.as_chunks().0 {
        if filled >= N {
            break;
        }
        let mut candidates = u64::from_le_bytes([b0, b1, b2, b3, b4, b5, 0, 0]);
        for _ in 0..4 {
            let [d0, d1, ..] = (candidates & 0xfff).to_le_bytes();
            let d = i16::from_le_bytes([d0, d1]);
            // A rejected value is written too, then overwritten.
            if let Some(c) = f.get_mut(filled) {
                *c = d;
            }
            filled = filled.wrapping_add(usize::from(d < Q));
            candidates >>= 12;
        }
    }
    filled
}
