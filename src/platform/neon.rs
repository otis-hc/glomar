//! Loads and stores between arrays and `AArch64` Advanced SIMD registers:
//! the only raw-pointer accesses of the Arm SIMD code.

use core::arch::aarch64::{
    uint8x16_t, uint32x4_t, uint64x2_t, vld1q_u8, vld1q_u32, vld1q_u64, vst1q_u8, vst1q_u32,
    vst1q_u64,
};

#[target_feature(enable = "neon")]
pub(crate) fn load_u8(bytes: &[u8; 16]) -> uint8x16_t {
    #[allow(unsafe_code, reason = "Advanced SIMD load")]
    // SAFETY: reads the 16 bytes of `bytes`; LD1 needs no alignment.
    unsafe {
        vld1q_u8(bytes.as_ptr())
    }
}

#[target_feature(enable = "neon")]
pub(crate) fn store_u8(v: uint8x16_t) -> [u8; 16] {
    let mut out = [0; 16];
    #[allow(unsafe_code, reason = "Advanced SIMD store")]
    // SAFETY: writes the 16 bytes of `out`.
    unsafe {
        vst1q_u8(out.as_mut_ptr(), v);
    }
    out
}

#[target_feature(enable = "neon")]
pub(crate) fn load_u32(words: &[u32; 4]) -> uint32x4_t {
    #[allow(unsafe_code, reason = "Advanced SIMD load")]
    // SAFETY: reads the 16 bytes of `words`.
    unsafe {
        vld1q_u32(words.as_ptr())
    }
}

#[target_feature(enable = "neon")]
pub(crate) fn store_u32(v: uint32x4_t) -> [u32; 4] {
    let mut out = [0; 4];
    #[allow(unsafe_code, reason = "Advanced SIMD store")]
    // SAFETY: writes the 16 bytes of `out`.
    unsafe {
        vst1q_u32(out.as_mut_ptr(), v);
    }
    out
}

#[target_feature(enable = "neon")]
pub(crate) fn load_u64(lanes: &[u64; 2]) -> uint64x2_t {
    #[allow(unsafe_code, reason = "Advanced SIMD load")]
    // SAFETY: reads the 16 bytes of `lanes`.
    unsafe {
        vld1q_u64(lanes.as_ptr())
    }
}

#[target_feature(enable = "neon")]
pub(crate) fn store_u64(v: uint64x2_t) -> [u64; 2] {
    let mut out = [0; 2];
    #[allow(unsafe_code, reason = "Advanced SIMD store")]
    // SAFETY: writes the 16 bytes of `out`.
    unsafe {
        vst1q_u64(out.as_mut_ptr(), v);
    }
    out
}
