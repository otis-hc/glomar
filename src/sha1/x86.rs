//! SHA-1 with SHA-NI: SHA1RNDS4, SHA1NEXTE, SHA1MSG1 and SHA1MSG2, as the
//! Intel Intrinsics Guide (Cryptography) defines them.
//!
//! The working variables are `ABCD` (A in the top word) and `E`, which rides
//! in the top word of the four message words each `RNDS4` consumes. `NEXTE`
//! derives the next group's `E` from the `ABCD` four rounds back. Message
//! words four at a time follow FIPS 180-4 §6.1.2:
//! `W_g = MSG2(MSG1(W_{g-4}, W_{g-3}) ^ W_{g-2}, W_{g-1})`.

#[cfg(miri)]
use super::x86_miri::{
    _mm_sha1msg1_epu32, _mm_sha1msg2_epu32, _mm_sha1nexte_epu32, _mm_sha1rnds4_epu32,
};
use crate::platform::cpu;
use crate::platform::simd::arch::{
    __m128i, _mm_add_epi32, _mm_set_epi32, _mm_set_epi64x, _mm_shuffle_epi8, _mm_xor_si128,
};
#[cfg(not(miri))]
use crate::platform::simd::arch::{
    _mm_sha1msg1_epu32, _mm_sha1msg2_epu32, _mm_sha1nexte_epu32, _mm_sha1rnds4_epu32,
};
use crate::platform::simd::{load128, store128};

pub(super) fn sha1(_: cpu::Sha1Ni, state: &mut [u32; 5], blocks: &[[u8; 64]]) {
    #[allow(unsafe_code, reason = "calls a SHA-NI function")]
    // SAFETY: the token proves SHA-NI and SSE4.1 are available.
    unsafe {
        sha1_ni(state, blocks);
    }
}

#[target_feature(enable = "sha,sse4.1")]
fn sha1_ni(state: &mut [u32; 5], blocks: &[[u8; 64]]) {
    let s = state.map(u32::cast_signed);
    let mut abcd = _mm_set_epi32(s[0], s[1], s[2], s[3]);
    let mut e = _mm_set_epi32(s[4], 0, 0, 0);
    // Big-endian words, W_0 in the top lane.
    let reverse = _mm_set_epi64x(0x0001_0203_0405_0607, 0x0809_0a0b_0c0d_0e0f);

    for block in blocks {
        let (abcd_in, e_in) = (abcd, e);
        let mut w = [_mm_set_epi32(0, 0, 0, 0); 4];
        for (word, bytes) in w.iter_mut().zip(block.as_chunks::<16>().0) {
            *word = _mm_shuffle_epi8(load128(bytes), reverse);
        }
        let mut previous = abcd;
        for group in 0..20u8 {
            let [w0, w1, w2, w3] = w;
            let we = if group == 0 {
                _mm_add_epi32(e, w0)
            } else {
                _mm_sha1nexte_epu32(previous, w0)
            };
            previous = abcd;
            // The immediate picks f and K for rounds 20i to 20i + 19.
            abcd = match group {
                0..5 => _mm_sha1rnds4_epu32::<0>(abcd, we),
                5..10 => _mm_sha1rnds4_epu32::<1>(abcd, we),
                10..15 => _mm_sha1rnds4_epu32::<2>(abcd, we),
                _ => _mm_sha1rnds4_epu32::<3>(abcd, we),
            };
            let next = if group < 16 {
                _mm_sha1msg2_epu32(_mm_xor_si128(_mm_sha1msg1_epu32(w0, w1), w2), w3)
            } else {
                w0
            };
            w = [w1, w2, w3, next];
        }
        e = _mm_sha1nexte_epu32(previous, e_in);
        abcd = _mm_add_epi32(abcd, abcd_in);
    }

    let (abcd, e) = (dwords(abcd), dwords(e));
    *state = [abcd[3], abcd[2], abcd[1], abcd[0], e[3]];
}

/// The four 32-bit lanes, lowest first.
#[target_feature(enable = "sse2")]
pub(super) fn dwords(v: __m128i) -> [u32; 4] {
    let mut out = [0; 4];
    for (o, bytes) in out.iter_mut().zip(store128(v).as_chunks::<4>().0) {
        *o = u32::from_le_bytes(*bytes);
    }
    out
}
