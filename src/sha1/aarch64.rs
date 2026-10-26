//! SHA-1 with the Armv8 SHA-1 instructions (Arm ARM, A64): SHA1C, SHA1P and
//! SHA1M run four rounds with Ch, parity and Maj on `ABCD` (A in element 0)
//! and `E`; SHA1H derives the next `E` from `A`. Message words four at a
//! time follow FIPS 180-4 §6.1.2:
//! `W_g = SHA1SU1(SHA1SU0(W_{g-4}, W_{g-3}, W_{g-2}), W_{g-1})`.

use super::K;
#[cfg(miri)]
use super::aarch64_miri::{
    vsha1cq_u32, vsha1h_u32, vsha1mq_u32, vsha1pq_u32, vsha1su0q_u32, vsha1su1q_u32,
};
use crate::platform::cpu;
use crate::platform::neon::{load_u8, load_u32, store_u32};
use core::arch::aarch64::{
    vaddq_u32, vdupq_n_u32, vgetq_lane_u32, vreinterpretq_u32_u8, vrev32q_u8,
};
#[cfg(not(miri))]
use core::arch::aarch64::{
    vsha1cq_u32, vsha1h_u32, vsha1mq_u32, vsha1pq_u32, vsha1su0q_u32, vsha1su1q_u32,
};

pub(super) fn sha1(_: cpu::ArmSha1, state: &mut [u32; 5], blocks: &[[u8; 64]]) {
    #[allow(unsafe_code, reason = "calls a SHA-1 extension function")]
    // SAFETY: the token proves the SHA-1 instructions (`sha2`) are available.
    unsafe {
        sha1_arm(state, blocks);
    }
}

#[target_feature(enable = "sha2")]
fn sha1_arm(state: &mut [u32; 5], blocks: &[[u8; 64]]) {
    let (head, tail) = state.split_first_chunk::<4>().unwrap_or((&[0; 4], &[]));
    let mut abcd = load_u32(head);
    let mut e = tail.first().copied().unwrap_or(0);
    for block in blocks {
        let (abcd_in, e_in) = (abcd, e);
        let mut w = [vdupq_n_u32(0); 4];
        for (word, bytes) in w.iter_mut().zip(block.as_chunks::<16>().0) {
            *word = vreinterpretq_u32_u8(vrev32q_u8(load_u8(bytes)));
        }
        for group in 0..20u8 {
            let [w0, w1, w2, w3] = w;
            let [k0, k1, k2, k3] = K.map(|k| vdupq_n_u32(k));
            let next_e = vsha1h_u32(vgetq_lane_u32::<0>(abcd));
            // Rounds 20i to 20i + 19: Ch, parity, Maj, parity.
            abcd = match group {
                0..5 => vsha1cq_u32(abcd, e, vaddq_u32(w0, k0)),
                5..10 => vsha1pq_u32(abcd, e, vaddq_u32(w0, k1)),
                10..15 => vsha1mq_u32(abcd, e, vaddq_u32(w0, k2)),
                _ => vsha1pq_u32(abcd, e, vaddq_u32(w0, k3)),
            };
            e = next_e;
            let next = if group < 16 {
                vsha1su1q_u32(vsha1su0q_u32(w0, w1, w2), w3)
            } else {
                w0
            };
            w = [w1, w2, w3, next];
        }
        abcd = vaddq_u32(abcd, abcd_in);
        e = e.wrapping_add(e_in);
    }
    if let Some((head, [tail])) = state.split_first_chunk_mut::<4>() {
        *head = store_u32(abcd);
        *tail = e;
    }
}
