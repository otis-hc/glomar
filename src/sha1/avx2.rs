//! SHA-1 for x86 without SHA-NI, after Locktyukhin, "Improving the
//! Performance of the Secure Hash Algorithm (SHA-1)" (Intel, 2010): AVX2
//! computes `W_t + K_t` for two blocks at once, one per 128-bit lane, and the
//! rounds run on general registers, where BMI2's RORX and BMI1's ANDN serve
//! the rotations and `Ch`. The first block's rounds are interleaved with the
//! schedule, a group of four words every four rounds, so that neither waits
//! on the other; the second's read it back from the stack. A lone block fills
//! both lanes, and the second lane is not run.
//!
//! From `t = 32` on, `W_t = ROTL^2(W_{t-6} ^ W_{t-16} ^ W_{t-28} ^ W_{t-32})`
//! (FIPS 180-4's recurrence applied to itself), so four words never depend
//! on each other; before that, the fourth word of a group needs the first.

use super::dc::{self, forward, saving_step};
use super::{K, f, k, round, rounds80};
use crate::platform::simd::arch::{
    __m256i, _mm256_add_epi32, _mm256_alignr_epi8, _mm256_bslli_epi128, _mm256_bsrli_epi128,
    _mm256_or_si256, _mm256_set_epi64x, _mm256_set_m128i, _mm256_set1_epi32, _mm256_setzero_si256,
    _mm256_shuffle_epi8, _mm256_slli_epi32, _mm256_srli_epi32, _mm256_xor_si256,
};
use crate::platform::simd::{load128, store_u32x8};
use crate::platform::zeroize::overwrite;
use crate::platform::{cpu, ct};

/// `W_t + K_t` of two blocks: group `t / 4` holds four words of each.
type Schedule = [[[u32; 4]; 2]; 20];

cpu::kernel! { Sha1Avx2 =>
    pub(super) fn sha1(state: &mut [u32; 5], blocks: &[[u8; 64]]) {
        sha1_avx2(state, blocks);
    }
}

cpu::kernel! { Sha1Avx2 =>
    pub(super) fn sha1dc(ihv: &mut [u32; 5], blocks: &[[u8; 64]]) -> bool {
        sha1dc_avx2(ihv, blocks)
    }
}

#[target_feature(enable = "avx2,bmi1,bmi2")]
fn sha1_avx2(state: &mut [u32; 5], blocks: &[[u8; 64]]) {
    let mut wk: Schedule = [[[0; 4]; 2]; 20];
    let (pairs, single) = blocks.as_chunks::<2>();
    for [first, second] in pairs {
        first_of_pair(state, &mut wk, [first, second]);
        let mut v = *state;
        macro_rules! step {
            ($t:expr; $($x:literal),+) => {
                round!(v, $t, wk[$t >> 2][1][$t & 3]; $($x),+);
            };
        }
        rounds80!(step);
        for (word, add) in state.iter_mut().zip(v) {
            *word = word.wrapping_add(add);
        }
    }
    if let [block] = single {
        first_of_pair(state, &mut wk, [block, block]);
    }
    overwrite(&mut wk, [[[0; 4]; 2]; 20]);
}

/// [`dc`]'s compression, the messages expanded two blocks at a time.
#[target_feature(enable = "avx2,bmi1,bmi2")]
fn sha1dc_avx2(ihv: &mut [u32; 5], blocks: &[[u8; 64]]) -> bool {
    let mut collision = false;
    let mut expanded = [[0; 80]; 2];
    for pair in blocks.chunks(2) {
        let (Some(first), Some(last)) = (pair.first(), pair.last()) else {
            break;
        };
        expand_pair(&mut expanded, [first, last]);
        for w in expanded.iter().take(pair.len()) {
            let states = forward!(ihv, w);
            collision |= dc::detect(ihv, w, &states);
        }
    }
    collision
}

/// FIPS 180-4 §6.1.2 step 1 on both blocks of `pair`, into `w`.
#[target_feature(enable = "avx2")]
fn expand_pair(w: &mut [[u32; 80]; 2], pair: [&[u8; 64]; 2]) {
    let mut x = load_pair(pair);
    let [first, second] = w.each_mut().map(|w| w.as_chunks_mut::<4>().0);
    let mut groups = first.iter_mut().zip(second);
    for (x, (first, second)) in x[4..].iter().zip(groups.by_ref()) {
        [*first, *second] = lanes(*x);
    }
    for (g, (first, second)) in (4..20).zip(groups) {
        x = next_group(x, g);
        [*first, *second] = lanes(x[7]);
    }
}

/// Compresses `pair[0]` into `state` and leaves `W_t + K_t` of both blocks
/// in `wk`.
#[target_feature(enable = "avx2,bmi1,bmi2")]
fn first_of_pair(state: &mut [u32; 5], wk: &mut Schedule, pair: [&[u8; 64]; 2]) {
    // Groups g - 8 to g - 1, the first four empty until g = 8.
    let mut x = load_pair(pair);
    for (wk, x) in wk.iter_mut().zip(&x[4..]) {
        *wk = add_k(*x, K[0]);
    }

    // Zero, hidden from the optimiser: the rounds then load `wk` back rather
    // than extract each word from a vector register, which costs more.
    let lane = usize::from(ct::opaque(0) != 0);
    let mut v = *state;
    macro_rules! step {
        ($t:expr; $($x:literal),+) => {
            let w = wk[$t >> 2].get(lane).map_or(0, |w| w[$t & 3]);
            round!(v, $t, w; $($x),+);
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

/// Groups 0 to 3 of both blocks of `pair`, at the end of an empty window.
#[target_feature(enable = "avx2")]
fn load_pair(pair: [&[u8; 64]; 2]) -> [__m256i; 8] {
    let swap = _mm256_set_epi64x(
        0x0c0d_0e0f_0809_0a0b,
        0x0405_0607_0001_0203,
        0x0c0d_0e0f_0809_0a0b,
        0x0405_0607_0001_0203,
    );
    let mut x = [_mm256_setzero_si256(); 8];
    for ((x, lo), hi) in x[4..]
        .iter_mut()
        .zip(pair[0].as_chunks::<16>().0)
        .zip(pair[1].as_chunks::<16>().0)
    {
        *x = _mm256_shuffle_epi8(_mm256_set_m128i(load128(hi), load128(lo)), swap);
    }
    x
}

/// The window `x` of groups `g - 8` to `g - 1`, moved on by group `g`.
#[target_feature(enable = "avx2")]
fn next_group(x: [__m256i; 8], g: usize) -> [__m256i; 8] {
    let [g8, g7, _, _, g4, g3, g2, g1] = x;
    let next = if g < 8 {
        // W_{t-3}..W_{t-1} and a zero where W_t goes.
        let w3 = _mm256_bsrli_epi128::<4>(g1);
        let w14 = _mm256_alignr_epi8::<8>(g3, g4);
        let s = _mm256_xor_si256(_mm256_xor_si256(g4, w14), _mm256_xor_si256(g2, w3));
        // The fourth word's missing W_t term is ROTL^1 of the first result.
        let fix = rotl::<2, 30>(_mm256_bslli_epi128::<12>(s));
        _mm256_xor_si256(rotl::<1, 31>(s), fix)
    } else {
        let w6 = _mm256_alignr_epi8::<8>(g1, g2);
        let s = _mm256_xor_si256(_mm256_xor_si256(w6, g4), _mm256_xor_si256(g7, g8));
        rotl::<2, 30>(s)
    };
    let [_, x7, x6, x5, x4, x3, x2, x1] = x;
    [x7, x6, x5, x4, x3, x2, x1, next]
}

#[target_feature(enable = "avx2")]
fn add_k(w: __m256i, k: u32) -> [[u32; 4]; 2] {
    lanes(_mm256_add_epi32(w, _mm256_set1_epi32(k.cast_signed())))
}

#[target_feature(enable = "avx2")]
fn lanes(x: __m256i) -> [[u32; 4]; 2] {
    let [l0, l1, l2, l3, h0, h1, h2, h3] = store_u32x8(x);
    [[l0, l1, l2, l3], [h0, h1, h2, h3]]
}

/// `ROTL^L` in each 32-bit lane, `R = 32 - L`.
#[target_feature(enable = "avx2")]
fn rotl<const L: i32, const R: i32>(x: __m256i) -> __m256i {
    _mm256_or_si256(_mm256_slli_epi32::<L>(x), _mm256_srli_epi32::<R>(x))
}
