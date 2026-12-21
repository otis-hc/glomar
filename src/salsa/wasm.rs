//! `Salsa20` on four blocks at once in WebAssembly SIMD128, a block per
//! 32-bit lane, with `ChaCha20`'s lane operations. As on x86, a last single
//! block goes through the scalar code.

use super::{
    BLOCK_LEN, advance, apply_scalar, counter, counter_words, quarter_round, salsa_rounds,
    xor_lanes,
};
use crate::hazmat::chacha::wasm::{add, load1, rotl, splat, store1, transpose, xor};
use crate::hazmat::chacha::{xor_chunks, xor_keystream};
use crate::platform::cpu::ChaChaSimd128;
use crate::platform::simd128::load_u32;
use crate::platform::zeroize::overwrite;

#[target_feature(enable = "simd128")]
pub(super) fn apply_simd128(_: ChaChaSimd128, state: &mut [u32; 16], in_out: &mut [u8]) {
    let rest = xor_lanes!(
        state, in_out, BLOCK_LEN, 1, splat, load_u32, add, xor, rotl, transpose, load1, store1
    );
    if !rest.is_empty() {
        apply_scalar(state, rest);
    }
}
