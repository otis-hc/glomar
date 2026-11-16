//! SHA-256 with SHA-NI: SHA256RNDS2, SHA256MSG1 and SHA256MSG2, as the Intel
//! Intrinsics Guide (Cryptography) defines them.
//!
//! The working variables are kept as `ABEF` and `CDGH` (A in the top word).
//! Each pair of `RNDS2` runs four rounds; the first leaves the new `ABEF` in
//! the `CDGH` register and the old `ABEF` becomes `CDGH`, so the second
//! swaps them back. Message words four at a time follow FIPS 180-4 §6.2.2:
//! `W_g = MSG2(MSG1(W_{g-4}, W_{g-3}) + W[t-7..t-4], W_{g-1})`.

use super::K256;
use crate::platform::cpu;
use crate::platform::simd::arch::{
    __m128i, _mm_add_epi32, _mm_alignr_epi8, _mm_set_epi32, _mm_set_epi64x, _mm_sha256msg1_epu32,
    _mm_sha256msg2_epu32, _mm_sha256rnds2_epu32, _mm_shuffle_epi8, _mm_shuffle_epi32,
};
use crate::platform::simd::{load128, store128};

cpu::kernel! { ShaNi =>
    pub(super) fn sha256(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
        sha256_ni(state, blocks);
    }
}

#[target_feature(enable = "sha,sse4.1")]
fn sha256_ni(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
    let s = state.map(u32::cast_signed);
    let mut abef = _mm_set_epi32(s[0], s[1], s[4], s[5]);
    let mut cdgh = _mm_set_epi32(s[2], s[3], s[6], s[7]);
    // Big-endian words.
    let swap = _mm_set_epi64x(0x0c0d_0e0f_0809_0a0b, 0x0405_0607_0001_0203);

    for block in blocks {
        let (abef_in, cdgh_in) = (abef, cdgh);
        let mut w = [_mm_set_epi32(0, 0, 0, 0); 4];
        for (word, bytes) in w.iter_mut().zip(block.as_chunks::<16>().0) {
            *word = _mm_shuffle_epi8(load128(bytes), swap);
        }
        for (group, k) in (0..).zip(K256.as_chunks::<4>().0) {
            let [w0, w1, w2, w3] = w;
            let [k0, k1, k2, k3] = k.map(u32::cast_signed);
            let wk = _mm_add_epi32(w0, _mm_set_epi32(k3, k2, k1, k0));
            cdgh = _mm_sha256rnds2_epu32(cdgh, abef, wk);
            abef = _mm_sha256rnds2_epu32(abef, cdgh, _mm_shuffle_epi32::<0x0e>(wk));
            let next = if group < 12 {
                let w7_to_w4 = _mm_alignr_epi8::<4>(w3, w2);
                _mm_sha256msg2_epu32(_mm_add_epi32(_mm_sha256msg1_epu32(w0, w1), w7_to_w4), w3)
            } else {
                w0
            };
            w = [w1, w2, w3, next];
        }
        abef = _mm_add_epi32(abef, abef_in);
        cdgh = _mm_add_epi32(cdgh, cdgh_in);
    }

    let (abef, cdgh) = (dwords(abef), dwords(cdgh));
    *state = [
        abef[3], abef[2], cdgh[3], cdgh[2], abef[1], abef[0], cdgh[1], cdgh[0],
    ];
}

/// The four 32-bit lanes, lowest first.
#[target_feature(enable = "sse2")]
fn dwords(v: __m128i) -> [u32; 4] {
    let mut out = [0; 4];
    for (o, bytes) in out.iter_mut().zip(store128(v).as_chunks::<4>().0) {
        *o = u32::from_le_bytes(*bytes);
    }
    out
}
