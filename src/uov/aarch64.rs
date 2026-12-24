//! UOV's vector products on `AArch64` Advanced SIMD (Arm ARM, A64): TBL
//! tables, 16 bytes per register (see [`super::vector`]).

use super::gf::Field;
use super::vector::bit_masks;
use crate::platform::cpu;
use crate::platform::neon::{load_u8, store_u8};
use core::arch::aarch64::{uint8x16_t, vandq_u8, vdupq_n_u8, veorq_u8, vqtbl1q_u8, vshrq_n_u8};

cpu::kernel! { UovNeon =>
    pub(super) fn axpy_neon(field: Field, y: &mut [u8], x: &[u8], c: u8) {
        axpy(field, y, x, c);
    }
}

cpu::kernel! { UovNeon =>
    pub(super) fn outer_neon(field: Field, ys: &mut [u8], x: &[u8], cs: &[u8]) {
        outer(field, ys, x, cs);
    }
}

cpu::kernel! { UovNeon =>
    pub(super) fn combine_neon(field: Field, y: &mut [u8], xs: &[u8], cs: &[u8]) {
        combine(field, y, xs, cs);
    }
}

type V = uint8x16_t;
const W: usize = 16;

#[target_feature(enable = "neon")]
fn load(bytes: &[u8; W]) -> V {
    load_u8(bytes)
}

#[target_feature(enable = "neon")]
fn store(v: V) -> [u8; W] {
    store_u8(v)
}

#[target_feature(enable = "neon")]
fn zero() -> V {
    vdupq_n_u8(0)
}

#[target_feature(enable = "neon")]
fn xor(a: V, b: V) -> V {
    veorq_u8(a, b)
}

#[target_feature(enable = "neon")]
fn and(a: V, b: V) -> V {
    vandq_u8(a, b)
}

#[target_feature(enable = "neon")]
fn splat(x: u8) -> V {
    vdupq_n_u8(x)
}

#[target_feature(enable = "neon")]
fn lookup(table: V, index: V) -> V {
    vqtbl1q_u8(table, index)
}

#[target_feature(enable = "neon")]
fn low(x: V) -> V {
    and(x, splat(0x0f))
}

#[target_feature(enable = "neon")]
fn high(x: V) -> V {
    vshrq_n_u8::<4>(x)
}

#[target_feature(enable = "neon")]
fn masks() -> [V; 4] {
    const MASKS: [[u8; W]; 4] = bit_masks();
    let [m0, m1, m2, m3] = &MASKS;
    [load(m0), load(m1), load(m2), load(m3)]
}

mod generated {
    use super::super::vector::kernels;
    use super::{V, W, and, high, load, lookup, low, masks, splat, store, xor, zero};
    kernels!("neon");
}
use generated::{axpy, combine, outer};
