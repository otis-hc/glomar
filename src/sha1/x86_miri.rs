//! `_mm_sha1rnds4_epu32`, `_mm_sha1nexte_epu32`, `_mm_sha1msg1_epu32` and
//! `_mm_sha1msg2_epu32` for Miri, which cannot execute them: line by line
//! transcriptions of their Operation sections in the Intel Intrinsics Guide
//! (version 3.6.9). There, `+` is modulo 2^32 (`wrapping_add`), `<<<` is
//! `rotate_left`, and an unindexed `A` is `A[0]`. The guide leaves `f0`-`f3`
//! and `K0`-`K3` to the SDM's SHA1RNDS4 entry (Vol. 2B), transcribed below.
//! Compiled only under Miri, never into a binary.

#![allow(non_snake_case, non_upper_case_globals, reason = "the guide's names")]

use super::x86::dwords;
use crate::platform::simd::arch::{__m128i, _mm_set_epi32};

#[target_feature(enable = "sse2")]
fn from_dwords(dword: [u32; 4]) -> __m128i {
    let [d0, d1, d2, d3] = dword.map(u32::cast_signed);
    _mm_set_epi32(d3, d2, d1, d0)
}

fn f0(B: u32, C: u32, D: u32) -> u32 {
    (B & C) ^ (!B & D)
}

fn f1(B: u32, C: u32, D: u32) -> u32 {
    B ^ C ^ D
}

fn f2(B: u32, C: u32, D: u32) -> u32 {
    (B & C) ^ (B & D) ^ (C & D)
}

fn f3(B: u32, C: u32, D: u32) -> u32 {
    B ^ C ^ D
}

const K0: u32 = 0x5a82_7999;
const K1: u32 = 0x6ed9_eba1;
const K2: u32 = 0x8f1b_bcdc;
const K3: u32 = 0xca62_c1d6;

#[target_feature(enable = "sse2")]
pub(super) fn _mm_sha1rnds4_epu32<const func: i32>(a: __m128i, b: __m128i) -> __m128i {
    let (a, b) = (dwords(a), dwords(b));
    let (mut A, mut B, mut C, mut D, mut E) =
        ([0u32; 5], [0u32; 5], [0u32; 5], [0u32; 5], [0u32; 5]);
    let mut W = [0u32; 4];
    let mut dst = [0u32; 4];
    let (f, K): (fn(u32, u32, u32) -> u32, u32) = if func & 3 == 0 {
        (f0, K0)
    } else if func & 3 == 1 {
        (f1, K1)
    } else if func & 3 == 2 {
        (f2, K2)
    } else {
        (f3, K3)
    };
    A[0] = a[3];
    B[0] = a[2];
    C[0] = a[1];
    D[0] = a[0];
    W[0] = b[3];
    W[1] = b[2];
    W[2] = b[1];
    W[3] = b[0];
    A[1] = f(B[0], C[0], D[0])
        .wrapping_add(A[0].rotate_left(5))
        .wrapping_add(W[0])
        .wrapping_add(K);
    B[1] = A[0];
    C[1] = B[0].rotate_left(30);
    D[1] = C[0];
    E[1] = D[0];
    for i in 1..=3 {
        A[i + 1] = f(B[i], C[i], D[i])
            .wrapping_add(A[i].rotate_left(5))
            .wrapping_add(W[i])
            .wrapping_add(E[i])
            .wrapping_add(K);
        B[i + 1] = A[i];
        C[i + 1] = B[i].rotate_left(30);
        D[i + 1] = C[i];
        E[i + 1] = D[i];
    }
    dst[3] = A[4];
    dst[2] = B[4];
    dst[1] = C[4];
    dst[0] = D[4];
    from_dwords(dst)
}

#[target_feature(enable = "sse2")]
pub(super) fn _mm_sha1nexte_epu32(a: __m128i, b: __m128i) -> __m128i {
    let (a, b) = (dwords(a), dwords(b));
    let mut dst = [0u32; 4];
    let tmp = a[3].rotate_left(30);
    dst[3] = b[3].wrapping_add(tmp);
    dst[2] = b[2];
    dst[1] = b[1];
    dst[0] = b[0];
    from_dwords(dst)
}

#[target_feature(enable = "sse2")]
pub(super) fn _mm_sha1msg1_epu32(a: __m128i, b: __m128i) -> __m128i {
    let (a, b) = (dwords(a), dwords(b));
    let mut dst = [0u32; 4];
    let W0 = a[3];
    let W1 = a[2];
    let W2 = a[1];
    let W3 = a[0];
    let W4 = b[3];
    let W5 = b[2];
    dst[3] = W2 ^ W0;
    dst[2] = W3 ^ W1;
    dst[1] = W4 ^ W2;
    dst[0] = W5 ^ W3;
    from_dwords(dst)
}

#[target_feature(enable = "sse2")]
pub(super) fn _mm_sha1msg2_epu32(a: __m128i, b: __m128i) -> __m128i {
    let (a, b) = (dwords(a), dwords(b));
    let mut dst = [0u32; 4];
    let W13 = b[2];
    let W14 = b[1];
    let W15 = b[0];
    let W16 = (a[3] ^ W13).rotate_left(1);
    let W17 = (a[2] ^ W14).rotate_left(1);
    let W18 = (a[1] ^ W15).rotate_left(1);
    let W19 = (a[0] ^ W16).rotate_left(1);
    dst[3] = W16;
    dst[2] = W17;
    dst[1] = W18;
    dst[0] = W19;
    from_dwords(dst)
}
