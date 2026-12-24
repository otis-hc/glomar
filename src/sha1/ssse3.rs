//! SHA-1 for x86 with SSSE3 but neither SHA-NI nor AVX2: `avx2`'s first
//! block of a pair, on 128-bit registers. The schedule computes `W_t + K_t`
//! four words every four rounds, interleaved with the rounds on general
//! registers.

use super::{K, f, k, round, rounds80};
use crate::platform::cpu;
use crate::platform::simd::arch::{
    __m128i, _mm_add_epi32, _mm_alignr_epi8, _mm_bslli_si128, _mm_bsrli_si128, _mm_or_si128,
    _mm_set_epi64x, _mm_set1_epi32, _mm_setzero_si128, _mm_shuffle_epi8, _mm_slli_epi32,
    _mm_srli_epi32, _mm_xor_si128,
};
use crate::platform::simd::{load128, store_u32x4};
use crate::platform::zeroize::overwrite;

cpu::kernel! { Sha1Ssse3 =>
    pub(super) fn sha1(state: &mut [u32; 5], blocks: &[[u8; 64]]) {
        let mut wk = [[0; 4]; 20];
        for block in blocks {
            compress(state, block, &mut wk);
        }
        overwrite(&mut wk, [[0; 4]; 20]);
    }
}

/// `wk[g]` holds `W_t + K_t` of group `g = t / 4`.
#[target_feature(enable = "ssse3")]
fn compress(state: &mut [u32; 5], block: &[u8; 64], wk: &mut [[u32; 4]; 20]) {
    let swap = _mm_set_epi64x(0x0c0d_0e0f_0809_0a0b, 0x0405_0607_0001_0203);
    // Groups g - 8 to g - 1, the first four empty until g = 8.
    let mut x = [_mm_setzero_si128(); 8];
    for (x, bytes) in x[4..].iter_mut().zip(block.as_chunks::<16>().0) {
        *x = _mm_shuffle_epi8(load128(bytes), swap);
    }
    for (wk, x) in wk.iter_mut().zip(&x[4..]) {
        *wk = add_k(*x, K[0]);
    }

    let mut v = *state;
    macro_rules! step {
        ($t:expr; $($x:literal),+) => {
            round!(v, $t, wk[$t >> 2][$t & 3]; $($x),+);
            if $t & 3 == 3 && $t < 64 {
                const G: usize = ($t >> 2) + 4;
                x = next_group(x, G);
                if let Some(wk) = wk.get_mut(G) {
                    *wk = add_k(x[7], k(G << 2));
                }
            }
        };
    }
    rounds80!(step);
    for (word, add) in state.iter_mut().zip(v) {
        *word = word.wrapping_add(add);
    }
}

/// The window `x` of groups `g - 8` to `g - 1`, moved on by group `g`; as
/// `avx2::next_group`.
#[target_feature(enable = "ssse3")]
fn next_group(x: [__m128i; 8], g: usize) -> [__m128i; 8] {
    let [g8, g7, _, _, g4, g3, g2, g1] = x;
    let next = if g < 8 {
        let w3 = _mm_bsrli_si128::<4>(g1);
        let w14 = _mm_alignr_epi8::<8>(g3, g4);
        let s = _mm_xor_si128(_mm_xor_si128(g4, w14), _mm_xor_si128(g2, w3));
        let fix = rotl::<2, 30>(_mm_bslli_si128::<12>(s));
        _mm_xor_si128(rotl::<1, 31>(s), fix)
    } else {
        let w6 = _mm_alignr_epi8::<8>(g1, g2);
        let s = _mm_xor_si128(_mm_xor_si128(w6, g4), _mm_xor_si128(g7, g8));
        rotl::<2, 30>(s)
    };
    let [_, x7, x6, x5, x4, x3, x2, x1] = x;
    [x7, x6, x5, x4, x3, x2, x1, next]
}

#[target_feature(enable = "sse2")]
fn add_k(w: __m128i, k: u32) -> [u32; 4] {
    store_u32x4(_mm_add_epi32(w, _mm_set1_epi32(k.cast_signed())))
}

/// `ROTL^L` in each 32-bit lane, `R = 32 - L`.
#[target_feature(enable = "sse2")]
fn rotl<const L: i32, const R: i32>(x: __m128i) -> __m128i {
    _mm_or_si128(_mm_slli_epi32::<L>(x), _mm_srli_epi32::<R>(x))
}
