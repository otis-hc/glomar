//! AEGIS on the Armv8 AES instructions: `AESRound(x, k)` is `AESE` with a
//! zero key, `AESMC`, then XOR with the round key.

use crate::platform::cpu;
use crate::platform::neon::{load_u8, store_u8};
use core::arch::aarch64::{uint8x16_t, vaeseq_u8, vaesmcq_u8, vandq_u8, vdupq_n_u8, veorq_u8};

aegis! {
    #[target_feature(enable = "aes")]
    lane: uint8x16_t, load: load_u8, store: store_u8, xor: veorq_u8, and: vandq_u8,
    rounds: rounds,
}

#[target_feature(enable = "aes")]
fn rounds<const N: usize>(mut x: [uint8x16_t; N], k: [uint8x16_t; N]) -> [uint8x16_t; N] {
    for (x, k) in x.iter_mut().zip(k) {
        *x = veorq_u8(vaesmcq_u8(vaeseq_u8(*x, vdupq_n_u8(0))), k);
    }
    x
}

cpu::kernel! { ArmAes =>
    pub(super) fn run_arm<const K: usize, const D: usize>(
        key: &[u8; K],
        nonce: &[u8; K],
        aad: &[u8],
        data: &mut [u8],
        direction: Direction,
    ) -> Block {
        run::<K, D>(key, nonce, aad, data, direction)
    }
}
