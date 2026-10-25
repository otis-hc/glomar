//! `_mm256_sha512msg1_epi64`, `_mm256_sha512msg2_epi64` and
//! `_mm256_sha512rnds2_epi64` for Miri, which cannot execute them: line by
//! line transcriptions of their Operation sections in the Intel Intrinsics
//! Guide (version 3.6.9). There, `+` is modulo 2^64 (`wrapping_add`) and a
//! shift by 64 or more gives 0 (`checked_shl`). Compiled only under Miri,
//! never into a binary.

#![allow(non_snake_case, reason = "the guide's names")]

use super::x86::qwords;
use crate::platform::simd::arch::{__m128i, __m256i, _mm256_set_epi64x};
use crate::platform::simd::store128;

/// `.qword[0..=1]` of a 128-bit operand.
#[target_feature(enable = "sse2")]
fn qwords128(v: __m128i) -> [u64; 2] {
    let mut out = [0; 2];
    for (o, bytes) in out.iter_mut().zip(store128(v).as_chunks::<8>().0) {
        *o = u64::from_le_bytes(*bytes);
    }
    out
}

#[target_feature(enable = "avx")]
fn from_qwords(qword: [u64; 4]) -> __m256i {
    let [q0, q1, q2, q3] = qword.map(u64::cast_signed);
    _mm256_set_epi64x(q3, q2, q1, q0)
}

fn ROR64(qword: u64, n: u32) -> u64 {
    let count = n % 64;
    let dest = (qword >> count) | qword.checked_shl(64 - count).unwrap_or(0);
    dest
}

fn SHR64(qword: u64, n: u32) -> u64 {
    qword >> n
}

fn s0(qword: u64) -> u64 {
    ROR64(qword, 1) ^ ROR64(qword, 8) ^ SHR64(qword, 7)
}

fn s1(qword: u64) -> u64 {
    ROR64(qword, 19) ^ ROR64(qword, 61) ^ SHR64(qword, 6)
}

fn cap_sigma0(qword: u64) -> u64 {
    ROR64(qword, 28) ^ ROR64(qword, 34) ^ ROR64(qword, 39)
}

fn cap_sigma1(qword: u64) -> u64 {
    ROR64(qword, 14) ^ ROR64(qword, 18) ^ ROR64(qword, 41)
}

fn MAJ(a: u64, b: u64, c: u64) -> u64 {
    (a & b) ^ (a & c) ^ (b & c)
}

fn CH(a: u64, b: u64, c: u64) -> u64 {
    (a & b) ^ (c & !a)
}

#[target_feature(enable = "avx")]
pub(super) fn _mm256_sha512msg1_epi64(__A: __m256i, __B: __m128i) -> __m256i {
    let (__A, __B) = (qwords(__A), qwords128(__B));
    let mut W = [0u64; 5];
    let mut dst = [0u64; 4];
    W[4] = __B[0];
    W[3] = __A[3];
    W[2] = __A[2];
    W[1] = __A[1];
    W[0] = __A[0];
    dst[3] = W[3].wrapping_add(s0(W[4]));
    dst[2] = W[2].wrapping_add(s0(W[3]));
    dst[1] = W[1].wrapping_add(s0(W[2]));
    dst[0] = W[0].wrapping_add(s0(W[1]));
    from_qwords(dst)
}

#[target_feature(enable = "avx")]
pub(super) fn _mm256_sha512msg2_epi64(__A: __m256i, __B: __m256i) -> __m256i {
    let (__A, __B) = (qwords(__A), qwords(__B));
    let mut W = [0u64; 20];
    let mut dst = [0u64; 4];
    W[14] = __B[2];
    W[15] = __B[3];
    W[16] = __A[0].wrapping_add(s1(W[14]));
    W[17] = __A[1].wrapping_add(s1(W[15]));
    W[18] = __A[2].wrapping_add(s1(W[16]));
    W[19] = __A[3].wrapping_add(s1(W[17]));
    dst[3] = W[19];
    dst[2] = W[18];
    dst[1] = W[17];
    dst[0] = W[16];
    from_qwords(dst)
}

#[target_feature(enable = "avx")]
pub(super) fn _mm256_sha512rnds2_epi64(__A: __m256i, __B: __m256i, __C: __m128i) -> __m256i {
    let (__A, __B, __C) = (qwords(__A), qwords(__B), qwords128(__C));
    let (mut A, mut B, mut C, mut D) = ([0u64; 3], [0u64; 3], [0u64; 3], [0u64; 3]);
    let (mut E, mut F, mut G, mut H) = ([0u64; 3], [0u64; 3], [0u64; 3], [0u64; 3]);
    let mut WK = [0u64; 2];
    let mut dst = [0u64; 4];
    A[0] = __B[3];
    B[0] = __B[2];
    C[0] = __A[3];
    D[0] = __A[2];
    E[0] = __B[1];
    F[0] = __B[0];
    G[0] = __A[1];
    H[0] = __A[0];
    WK[0] = __C[0];
    WK[1] = __C[1];
    for i in 0..=1 {
        A[i + 1] = CH(E[i], F[i], G[i])
            .wrapping_add(cap_sigma1(E[i]))
            .wrapping_add(WK[i])
            .wrapping_add(H[i])
            .wrapping_add(MAJ(A[i], B[i], C[i]))
            .wrapping_add(cap_sigma0(A[i]));
        B[i + 1] = A[i];
        C[i + 1] = B[i];
        D[i + 1] = C[i];
        E[i + 1] = CH(E[i], F[i], G[i])
            .wrapping_add(cap_sigma1(E[i]))
            .wrapping_add(WK[i])
            .wrapping_add(H[i])
            .wrapping_add(D[i]);
        F[i + 1] = E[i];
        G[i + 1] = F[i];
        H[i + 1] = G[i];
    }
    dst[3] = A[2];
    dst[2] = B[2];
    dst[1] = E[2];
    dst[0] = F[2];
    from_qwords(dst)
}
