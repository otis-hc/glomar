//! The NTT, its inverse, the inner product and `Decompose` with Advanced
//! SIMD (Arm A64 ISA), laid out as [`super::lanes4`] describes.
//!
//! The Montgomery product takes SQDMULH's doubled high halves: for
//! `m = a b q^-1 mod 2^32`, `a b - m q` is a multiple of `2^32`, so
//! `⌊2ab / 2^32⌋ - ⌊2mq / 2^32⌋` is exactly twice `(a b - m q) / 2^32`,
//! which SHSUB halves. That is the value `x86::fqmul` computes. SQDMULH
//! saturates only on two `i32::MIN` operands, and every operand here is
//! below `2^31` in absolute value.

use super::lanes4::ntt4;
use super::poly::{GAMMA2_32, HALF_Q, Poly, Q, QINV};
use crate::platform::cpu;
use crate::platform::neon::{load_i32, store_i32, transpose_u32};
use core::arch::aarch64::{
    int32x4_t, vaddq_s32, vandq_s32, vbicq_s32, vcgtq_s32, vcombine_s32, vdup_n_s32, vdupq_n_s32,
    vdupq_n_s64, vget_low_s32, vhsubq_s32, vmlal_high_s32, vmlal_s32, vmovn_s64, vmul_s32,
    vmull_s32, vmulq_s32, vqdmulhq_s32, vreinterpretq_s32_u32, vreinterpretq_u32_s32, vshrn_n_s64,
    vshrq_n_s32, vsubq_s32, vsubq_s64,
};

type V = int32x4_t;

cpu::kernel! { MlDsaNeon =>
    pub(super) fn ntt(f: &mut Poly) {
        ntt4(f);
    }
}

cpu::kernel! { MlDsaNeon =>
    pub(super) fn inverse_ntt(f: &mut Poly) {
        inverse_ntt4(f);
    }
}

cpu::kernel! { MlDsaNeon =>
    pub(super) fn inner_product(out: &mut Poly, f: &[Poly], g: &[Poly]) {
        inner_product_neon(out, f, g);
    }
}

cpu::kernel! { MlDsaNeon =>
    pub(super) fn decompose(f: &Poly, gamma2: i32, high: &mut Poly, low: &mut Poly) {
        decompose_neon(f, gamma2, high, low);
    }
}

ntt4!("neon");

#[target_feature(enable = "neon")]
fn load(row: &[i32; 4]) -> V {
    load_i32(row)
}

#[target_feature(enable = "neon")]
fn store(x: V) -> [i32; 4] {
    store_i32(x)
}

#[target_feature(enable = "neon")]
fn splat(x: i32) -> V {
    vdupq_n_s32(x)
}

#[target_feature(enable = "neon")]
fn add(a: V, b: V) -> V {
    vaddq_s32(a, b)
}

#[target_feature(enable = "neon")]
fn sub(a: V, b: V) -> V {
    vsubq_s32(a, b)
}

/// `a b 2^-32 mod q`, lane by lane, for `b_qinv = b q^-1 mod 2^32`.
#[target_feature(enable = "neon")]
fn fqmul(a: V, b: V, b_qinv: V) -> V {
    let high = vqdmulhq_s32(a, b);
    let m = vmulq_s32(a, b_qinv);
    vhsubq_s32(high, vqdmulhq_s32(m, vdupq_n_s32(Q)))
}

#[target_feature(enable = "neon")]
fn times_qinv(b: V) -> V {
    vmulq_s32(b, vdupq_n_s32(QINV))
}

/// All ones in each negative lane.
#[target_feature(enable = "neon")]
fn sign_mask(a: V) -> V {
    vshrq_n_s32::<31>(a)
}

#[target_feature(enable = "neon")]
fn caddq(a: V) -> V {
    vaddq_s32(a, vandq_s32(sign_mask(a), vdupq_n_s32(Q)))
}

#[target_feature(enable = "neon")]
fn transpose(r: &mut [V; 4]) {
    let words = transpose_u32(r.map(|x| vreinterpretq_u32_s32(x)));
    *r = words.map(|x| vreinterpretq_s32_u32(x));
}

/// Sums the 64-bit products of the low and of the high two lanes
/// separately, and reduces once.
#[target_feature(enable = "neon")]
fn inner_product_neon(out: &mut Poly, f: &[Poly], g: &[Poly]) {
    for (i, row) in (0..64usize).zip(out.as_chunks_mut::<4>().0) {
        let (mut low, mut high) = (vdupq_n_s64(0), vdupq_n_s64(0));
        for (f, g) in f.iter().zip(g) {
            let (a, b) = (load_row(f, i), load_row(g, i));
            low = vmlal_s32(low, vget_low_s32(a), vget_low_s32(b));
            high = vmlal_high_s32(high, a, b);
        }
        let reduce = |x| {
            let m = vmul_s32(vmovn_s64(x), vdup_n_s32(QINV));
            vshrn_n_s64::<32>(vsubq_s64(x, vmull_s32(m, vdup_n_s32(Q))))
        };
        *row = store(vcombine_s32(reduce(low), reduce(high)));
    }
}

#[target_feature(enable = "neon")]
fn load_row(f: &Poly, i: usize) -> V {
    f.as_chunks::<4>()
        .0
        .get(i)
        .map_or_else(|| splat(0), |row| load(row))
}

/// As `x86::decompose_avx2`.
#[target_feature(enable = "neon")]
fn decompose_neon(f: &Poly, gamma2: i32, high: &mut Poly, low: &mut Poly) {
    let two_gamma2 = splat(gamma2.wrapping_mul(2));
    let rows = f.as_chunks::<4>().0.iter();
    let out = high
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip(low.as_chunks_mut::<4>().0);
    for (row, (r1_out, r0_out)) in rows.zip(out) {
        let r = load(row);
        let r1 = vshrq_n_s32::<7>(vaddq_s32(r, splat(127)));
        let r1 = if gamma2 == GAMMA2_32 {
            let rounded = vaddq_s32(vmulq_s32(r1, splat(1025)), splat(1 << 21));
            vandq_s32(vshrq_n_s32::<22>(rounded), splat(15))
        } else {
            let rounded = vaddq_s32(vmulq_s32(r1, splat(11275)), splat(1 << 23));
            let r1 = vshrq_n_s32::<24>(rounded);
            vbicq_s32(r1, vreinterpretq_s32_u32(vcgtq_s32(r1, splat(43))))
        };
        let r0 = vsubq_s32(r, vmulq_s32(r1, two_gamma2));
        let over = sign_mask(vsubq_s32(splat(HALF_Q), r0));
        *r1_out = store(r1);
        *r0_out = store(vsubq_s32(r0, vandq_s32(over, splat(Q))));
    }
}
