//! SHA-256 with the Armv8 SHA-256 instructions and SHA-512 with
//! `FEAT_SHA512` (Arm ARM, A64).
//!
//! SHA-256 keeps `ABCD` and `EFGH` (A and E in element 0): SHA256H and
//! SHA256H2 each return one half after four rounds. Message words four at
//! a time follow FIPS 180-4 §6.2.2:
//! `W_g = SHA256SU1(SHA256SU0(W_{g-4}, W_{g-3}), W_{g-2}, W_{g-1})`.
//!
//! SHA-512 runs two rounds per SHA512H and SHA512H2 on the pairs `{a, b}`,
//! `{c, d}`, `{e, f}`, `{g, h}` (the first in element 0), renaming them
//! after each pair of rounds; SHA512H takes `{f, g}`, `{d, e}` and
//! `{g, h} + {K, W}` swapped, and its output plus `{c, d}` is the new
//! `{e, f}`. Message words two at a time:
//! `W_g = SHA512SU1(SHA512SU0(W_{g-8}, W_{g-7}), W_{g-1}, {W_{g-4}[1], W_{g-3}[0]})`.

#[cfg(miri)]
use super::aarch64_miri::{vsha512h2q_u64, vsha512hq_u64, vsha512su0q_u64, vsha512su1q_u64};
use super::{K256, K512};
use crate::platform::cpu;
use crate::platform::neon::{load_u8, load_u32, load_u64, store_u32, store_u64};
use core::arch::aarch64::{
    vaddq_u32, vaddq_u64, vdupq_n_u32, vdupq_n_u64, vextq_u64, vreinterpretq_u32_u8,
    vreinterpretq_u64_u8, vrev32q_u8, vrev64q_u8, vsha256h2q_u32, vsha256hq_u32, vsha256su0q_u32,
    vsha256su1q_u32,
};
#[cfg(not(miri))]
use core::arch::aarch64::{vsha512h2q_u64, vsha512hq_u64, vsha512su0q_u64, vsha512su1q_u64};

pub(super) fn sha256(_: cpu::ArmSha256, state: &mut [u32; 8], blocks: &[[u8; 64]]) {
    #[allow(unsafe_code, reason = "calls a SHA-256 extension function")]
    // SAFETY: the token proves the SHA-256 instructions (`sha2`) are available.
    unsafe {
        sha256_arm(state, blocks);
    }
}

pub(super) fn sha512(_: cpu::ArmSha512, state: &mut [u64; 8], blocks: &[[u8; 128]]) {
    #[allow(unsafe_code, reason = "calls a SHA-512 extension function")]
    // SAFETY: the token proves the SHA-512 instructions (`sha3`) are available.
    unsafe {
        sha512_arm(state, blocks);
    }
}

#[target_feature(enable = "sha2")]
fn sha256_arm(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
    let [abcd, efgh] = halves(state);
    let (mut abcd, mut efgh) = (load_u32(&abcd), load_u32(&efgh));
    for block in blocks {
        let (abcd_in, efgh_in) = (abcd, efgh);
        let mut w = [vdupq_n_u32(0); 4];
        for (word, bytes) in w.iter_mut().zip(block.as_chunks::<16>().0) {
            *word = vreinterpretq_u32_u8(vrev32q_u8(load_u8(bytes)));
        }
        for (group, k) in (0..).zip(K256.as_chunks::<4>().0) {
            let [w0, w1, w2, w3] = w;
            let wk = vaddq_u32(w0, load_u32(k));
            let abcd_old = abcd;
            abcd = vsha256hq_u32(abcd, efgh, wk);
            efgh = vsha256h2q_u32(efgh, abcd_old, wk);
            let next = if group < 12 {
                vsha256su1q_u32(vsha256su0q_u32(w0, w1), w2, w3)
            } else {
                w0
            };
            w = [w1, w2, w3, next];
        }
        abcd = vaddq_u32(abcd, abcd_in);
        efgh = vaddq_u32(efgh, efgh_in);
    }
    for (half, v) in state.as_chunks_mut::<4>().0.iter_mut().zip([abcd, efgh]) {
        *half = store_u32(v);
    }
}

#[target_feature(enable = "sha3")]
fn sha512_arm(state: &mut [u64; 8], blocks: &[[u8; 128]]) {
    let [mut ab, mut cd, mut ef, mut gh] = pairs(state).map(|pair| load_u64(&pair));
    for block in blocks {
        let input = (ab, cd, ef, gh);
        let mut w = [vdupq_n_u64(0); 8];
        for (pair, bytes) in w.iter_mut().zip(block.as_chunks::<16>().0) {
            *pair = vreinterpretq_u64_u8(vrev64q_u8(load_u8(bytes)));
        }
        for (pair, k) in (0..).zip(K512.as_chunks::<2>().0) {
            let [w0, w1, w2, w3, w4, w5, w6, w7] = w;
            let kw = vaddq_u64(w0, load_u64(k));
            let gh_kw = vaddq_u64(gh, vextq_u64::<1>(kw, kw));
            let t1 = vsha512hq_u64(gh_kw, vextq_u64::<1>(ef, gh), vextq_u64::<1>(cd, ef));
            let ef_next = vaddq_u64(cd, t1);
            let ab_next = vsha512h2q_u64(t1, cd, ab);
            (ab, cd, ef, gh) = (ab_next, ab, ef_next, ef);
            let next = if pair < 32 {
                let w9_w10 = vextq_u64::<1>(w4, w5);
                vsha512su1q_u64(vsha512su0q_u64(w0, w1), w7, w9_w10)
            } else {
                w0
            };
            w = [w1, w2, w3, w4, w5, w6, w7, next];
        }
        ab = vaddq_u64(ab, input.0);
        cd = vaddq_u64(cd, input.1);
        ef = vaddq_u64(ef, input.2);
        gh = vaddq_u64(gh, input.3);
    }
    for (pair, v) in state
        .as_chunks_mut::<2>()
        .0
        .iter_mut()
        .zip([ab, cd, ef, gh])
    {
        *pair = store_u64(v);
    }
}

/// `[a, b, c, d]` and `[e, f, g, h]`.
fn halves(state: &[u32; 8]) -> [[u32; 4]; 2] {
    core::array::from_fn(|i| *state.as_chunks::<4>().0.get(i).unwrap_or(&[0; 4]))
}

/// `[a, b]`, `[c, d]`, `[e, f]` and `[g, h]`.
fn pairs(state: &[u64; 8]) -> [[u64; 2]; 4] {
    core::array::from_fn(|i| *state.as_chunks::<2>().0.get(i).unwrap_or(&[0; 2]))
}
