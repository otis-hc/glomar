//! SHA-256 with SHA-NI and SHA-512 with the SHA512 extension: SHA256RNDS2,
//! SHA256MSG1, SHA256MSG2, VSHA512RNDS2, VSHA512MSG1 and VSHA512MSG2, as the
//! Intel Intrinsics Guide (Cryptography) defines them.
//!
//! Both keep the working variables as `ABEF` and `CDGH` (A in the top word).
//! Each pair of `RNDS2` runs four rounds; the first leaves the new `ABEF` in
//! the `CDGH` register and the old `ABEF` becomes `CDGH`, so the second
//! swaps them back. Message words four at a time follow FIPS 180-4 §6.2.2:
//! `W_g = MSG2(MSG1(W_{g-4}, W_{g-3}) + W[t-7..t-4], W_{g-1})`.

#[cfg(miri)]
use super::x86_miri::{_mm256_sha512msg1_epi64, _mm256_sha512msg2_epi64, _mm256_sha512rnds2_epi64};
use super::{K256, K512};
use crate::platform::cpu;
use crate::platform::simd::arch::{
    __m128i, __m256i, _mm_add_epi32, _mm_alignr_epi8, _mm_set_epi32, _mm_set_epi64x,
    _mm_sha256msg1_epu32, _mm_sha256msg2_epu32, _mm_sha256rnds2_epu32, _mm_shuffle_epi8,
    _mm_shuffle_epi32, _mm256_add_epi64, _mm256_blend_epi32, _mm256_castsi256_si128,
    _mm256_extracti128_si256, _mm256_permute4x64_epi64, _mm256_set_epi64x, _mm256_shuffle_epi8,
};
#[cfg(not(miri))]
use crate::platform::simd::arch::{
    _mm256_sha512msg1_epi64, _mm256_sha512msg2_epi64, _mm256_sha512rnds2_epi64,
};
use crate::platform::simd::{load128, load256, store128, store256};

pub(super) fn sha256(_: cpu::ShaNi, state: &mut [u32; 8], blocks: &[[u8; 64]]) {
    #[allow(unsafe_code, reason = "calls a SHA-NI function")]
    // SAFETY: the token proves SHA-NI and SSE4.1 are available.
    unsafe {
        sha256_ni(state, blocks);
    }
}

pub(super) fn sha512(_: cpu::Sha512Ni, state: &mut [u64; 8], blocks: &[[u8; 128]]) {
    #[allow(unsafe_code, reason = "calls a SHA512-extension function")]
    // SAFETY: the token proves the SHA512 extension and AVX2 are available.
    unsafe {
        sha512_ni(state, blocks);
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

#[target_feature(enable = "sha512,avx2")]
fn sha512_ni(state: &mut [u64; 8], blocks: &[[u8; 128]]) {
    let s = state.map(u64::cast_signed);
    let mut abef = _mm256_set_epi64x(s[0], s[1], s[4], s[5]);
    let mut cdgh = _mm256_set_epi64x(s[2], s[3], s[6], s[7]);
    // Big-endian words, in each 128-bit lane.
    let swap = _mm256_set_epi64x(
        0x0809_0a0b_0c0d_0e0f,
        0x0001_0203_0405_0607,
        0x0809_0a0b_0c0d_0e0f,
        0x0001_0203_0405_0607,
    );

    for block in blocks {
        let (abef_in, cdgh_in) = (abef, cdgh);
        let mut w = [_mm256_set_epi64x(0, 0, 0, 0); 4];
        for (word, pair) in w
            .iter_mut()
            .zip(block.as_chunks::<16>().0.as_chunks::<2>().0)
        {
            *word = _mm256_shuffle_epi8(load256(pair), swap);
        }
        for (group, k) in (0..).zip(K512.as_chunks::<4>().0) {
            let [w0, w1, w2, w3] = w;
            let [k0, k1, k2, k3] = k.map(u64::cast_signed);
            let wk = _mm256_add_epi64(w0, _mm256_set_epi64x(k3, k2, k1, k0));
            cdgh = _mm256_sha512rnds2_epi64(cdgh, abef, _mm256_castsi256_si128(wk));
            abef = _mm256_sha512rnds2_epi64(abef, cdgh, _mm256_extracti128_si256::<1>(wk));
            let next = if group < 16 {
                // [w2[1], w2[2], w2[3], w3[0]]
                let w7_to_w4 = _mm256_permute4x64_epi64::<0x39>(_mm256_blend_epi32::<0x03>(w2, w3));
                let partial = _mm256_sha512msg1_epi64(w0, _mm256_castsi256_si128(w1));
                _mm256_sha512msg2_epi64(_mm256_add_epi64(partial, w7_to_w4), w3)
            } else {
                w0
            };
            w = [w1, w2, w3, next];
        }
        abef = _mm256_add_epi64(abef, abef_in);
        cdgh = _mm256_add_epi64(cdgh, cdgh_in);
    }

    let (abef, cdgh) = (qwords(abef), qwords(cdgh));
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

/// The four 64-bit lanes, lowest first.
#[target_feature(enable = "avx")]
pub(super) fn qwords(v: __m256i) -> [u64; 4] {
    let mut out = [0; 4];
    for (o, bytes) in out
        .iter_mut()
        .zip(store256(v).as_flattened().as_chunks::<8>().0)
    {
        *o = u64::from_le_bytes(*bytes);
    }
    out
}
