//! SM3 with the Armv8.2 SM3 instructions (Arm ARM, A64).
//!
//! `ABCD` and `EFGH` sit with A and E in lane 3. Each round is SM3SS1 for
//! `SS1`, then SM3TT1 and SM3TT2, which take `W'_j` and `W_j` as a lane of
//! the current group of four words. `T_j <<< j` stays in lane 3 of `t`,
//! rotated by one each round. Message words four at a time follow §5.3.2:
//! SM3PARTW1 gives `P1(W_{j-16} ^ W_{j-9} ^ (W_{j-3} <<< 15))` (its last
//! lane from the not yet finished `W_j`), and SM3PARTW2 adds
//! `(W_{j-13} <<< 7) ^ W_{j-6}` and corrects that lane.

use super::{T_EARLY, T_LATE};
use crate::platform::asm::sm::{sm3partw1, sm3partw2, sm3ss1, sm3tt1a, sm3tt1b, sm3tt2a, sm3tt2b};
use crate::platform::cpu;
use crate::platform::neon::{load_u8, load_u32, store_u32};
use core::arch::aarch64::{
    uint32x4_t, vdupq_n_u32, veorq_u32, vextq_u32, vorrq_u32, vreinterpretq_u32_u8, vrev32q_u8,
    vshlq_n_u32, vshrq_n_u32,
};

cpu::kernel! { ArmSm3 =>
    pub(super) fn compress(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
        compress_arm(state, blocks);
    }
}

#[target_feature(enable = "sm4")]
#[allow(clippy::many_single_char_names, reason = "the standard's names")]
fn compress_arm(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
    let [a, b, c, d, e, f, g, h] = *state;
    let mut abcd = load_u32(&[d, c, b, a]);
    let mut efgh = load_u32(&[h, g, f, e]);
    for block in blocks {
        let (abcd_in, efgh_in) = (abcd, efgh);
        let mut w = [vdupq_n_u32(0); 4];
        for (word, bytes) in w.iter_mut().zip(block.as_chunks::<16>().0) {
            *word = vreinterpretq_u32_u8(vrev32q_u8(load_u8(bytes)));
        }
        let mut t = load_u32(&[0, 0, 0, T_EARLY]);

        /// Four rounds on `w[0]`, then the next group of words.
        macro_rules! group {
            ($tt1:ident, $tt2:ident, $schedule:expr) => {{
                let [w0, w1, w2, w3] = w;
                let w_prime = veorq_u32(w0, w1);
                round!($tt1, $tt2, w0, w_prime, 0);
                round!($tt1, $tt2, w0, w_prime, 1);
                round!($tt1, $tt2, w0, w_prime, 2);
                round!($tt1, $tt2, w0, w_prime, 3);
                let next = if $schedule { schedule(w) } else { w0 };
                w = [w1, w2, w3, next];
            }};
        }
        macro_rules! round {
            ($tt1:ident, $tt2:ident, $w:ident, $w_prime:ident, $i:literal) => {
                let ss1 = sm3ss1(abcd, efgh, t);
                abcd = $tt1::<$i>(abcd, ss1, $w_prime);
                efgh = $tt2::<$i>(efgh, ss1, $w);
                t = rotl1(t);
            };
        }

        for _ in 0..4 {
            group!(sm3tt1a, sm3tt2a, true);
        }
        // `T_16 <<< 16`.
        t = load_u32(&[0, 0, 0, T_LATE.rotate_left(16)]);
        // Groups 4 to 15; only the words up to `W_67` are needed.
        for g in 4..16 {
            group!(sm3tt1b, sm3tt2b, g < 13);
        }
        abcd = veorq_u32(abcd, abcd_in);
        efgh = veorq_u32(efgh, efgh_in);
    }
    let [d, c, b, a] = store_u32(abcd);
    let [h, g, f, e] = store_u32(efgh);
    *state = [a, b, c, d, e, f, g, h];
}

/// `W_{j+16..j+19}` from `W_j..W_{j+15}`.
#[target_feature(enable = "sm4")]
fn schedule([w0, w1, w2, w3]: [uint32x4_t; 4]) -> uint32x4_t {
    let w_minus_9 = vextq_u32::<3>(w1, w2);
    let w_minus_13 = vextq_u32::<3>(w0, w1);
    let w_minus_6 = vextq_u32::<2>(w2, w3);
    sm3partw2(sm3partw1(w_minus_9, w0, w3), w_minus_6, w_minus_13)
}

#[target_feature(enable = "neon")]
fn rotl1(x: uint32x4_t) -> uint32x4_t {
    vorrq_u32(vshlq_n_u32::<1>(x), vshrq_n_u32::<31>(x))
}
