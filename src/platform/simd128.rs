//! WebAssembly SIMD128: the token its tiers take, and moves between arrays
//! and `v128`.
//!
//! Wasm has no feature detection: an engine without SIMD rejects the whole
//! module once it holds one SIMD instruction. So these tiers are compiled in
//! where the target or the `wasm-simd` feature enables `simd128`, and their
//! token then always exists. Each kernel enables `simd128` itself, so the
//! feature needs no global flag; on wasm a `#[target_feature]` function is
//! safe to call.

use core::arch::wasm32::{u32x4, u64x2, u64x2_extract_lane, v128};

/// SIMD128 is compiled in.
#[derive(Clone, Copy)]
pub(crate) struct Simd128(());

/// The token, which exists wherever this module is compiled.
const TOKEN: Option<Simd128> = Some(Simd128(()));

impl Simd128 {
    #[cfg(any(test, not(glomar_static_dispatch)))]
    pub(crate) const fn get() -> Option<Self> {
        TOKEN
    }

    #[cfg(glomar_static_dispatch)]
    pub(crate) const fn target() -> Option<Self> {
        TOKEN
    }
}

/// Safe code has no `v128.load`; LLVM fuses the two lanes into one.
#[inline]
#[target_feature(enable = "simd128")]
pub(crate) const fn load(bytes: &[u8; 16]) -> v128 {
    let [
        b0,
        b1,
        b2,
        b3,
        b4,
        b5,
        b6,
        b7,
        b8,
        b9,
        b10,
        b11,
        b12,
        b13,
        b14,
        b15,
    ] = *bytes;
    u64x2(
        u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]),
        u64::from_le_bytes([b8, b9, b10, b11, b12, b13, b14, b15]),
    )
}

/// As [`load`], for `v128.store`.
#[inline]
#[target_feature(enable = "simd128")]
pub(crate) fn store(v: v128) -> [u8; 16] {
    let [b0, b1, b2, b3, b4, b5, b6, b7] = u64x2_extract_lane::<0>(v).to_le_bytes();
    let [b8, b9, b10, b11, b12, b13, b14, b15] = u64x2_extract_lane::<1>(v).to_le_bytes();
    [
        b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15,
    ]
}

/// Four words, one per lane.
#[inline]
#[target_feature(enable = "simd128")]
pub(crate) const fn load_u32(&[a, b, c, d]: &[u32; 4]) -> v128 {
    u32x4(a, b, c, d)
}
