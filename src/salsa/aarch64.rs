//! `Salsa20` on four blocks at once in 128-bit Advanced SIMD registers, a
//! block per 32-bit lane, with `ChaCha20`'s lane operations. As on x86, a
//! last single block goes through the scalar code.

use super::{
    BLOCK_LEN, advance, apply_scalar, counter, counter_words, quarter_round, salsa_rounds,
    xor_lanes,
};
use crate::hazmat::chacha::aarch64::{add, load1, rotl, splat, store1, transpose, xor};
use crate::hazmat::chacha::{xor_chunks, xor_keystream};
use crate::platform::cpu;
use crate::platform::neon::load_u32;
use crate::platform::zeroize::overwrite;

cpu::kernel! { ChaChaNeon =>
    pub(super) fn apply_neon(state: &mut [u32; 16], in_out: &mut [u8]) {
        apply4(state, in_out);
    }
}

#[target_feature(enable = "neon")]
fn apply4(state: &mut [u32; 16], in_out: &mut [u8]) {
    let rest = xor_lanes!(
        state, in_out, BLOCK_LEN, 1, splat, load_u32, add, xor, rotl, transpose, load1, store1
    );
    apply_scalar(state, rest);
}
