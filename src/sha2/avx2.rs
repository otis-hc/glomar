//! SHA-256 and SHA-512 for x86 without the SHA extensions, after Guilford,
//! Yap and Gopal, "Fast SHA-256 Implementations on Intel Architecture
//! Processors" (Intel, 2012): AVX2 computes `W_t + K_t` for two blocks at
//! once, one per 128-bit lane, and the rounds run on general registers, where
//! BMI2's RORX and BMI1's ANDN serve Σ and `Ch`. The first block's rounds are
//! interleaved with the schedule, a group of words every few rounds, so that
//! neither waits on the other; the second's read it back from the stack. A
//! lone block fills both lanes, and the second lane is neither stored nor
//! run.
//!
//! AVX2 has no vector rotate: `ROTR^n` is a shift each way, `XOR`ed.

use super::{K256, K512, round, rounds16, sigma256, sigma512};
use crate::platform::cpu;
use crate::platform::simd::arch::{
    __m256i, _mm_set_epi32, _mm_set_epi64x, _mm256_add_epi32, _mm256_add_epi64, _mm256_alignr_epi8,
    _mm256_broadcastsi128_si256, _mm256_castsi256_si128, _mm256_extracti128_si256,
    _mm256_set_epi64x, _mm256_set_m128i, _mm256_setzero_si256, _mm256_shuffle_epi8,
    _mm256_shuffle_epi32, _mm256_slli_epi32, _mm256_slli_epi64, _mm256_srli_epi32,
    _mm256_srli_epi64, _mm256_xor_si256,
};
use crate::platform::simd::{load128, store_u32x4, store_u64x2};
use crate::platform::zeroize::overwrite;

/// `W_t + K_t` for sixteen rounds, four (SHA-256) or two (SHA-512) words a
/// group.
type Chunk256 = [[u32; 4]; 4];
type Chunk512 = [[u64; 2]; 8];

/// Round `$i` of a chunk on the working variables `$v`, from a `Chunk256` or
/// `Chunk512`; expanded in place, so `$v` stays in registers across chunks.
macro_rules! step256 {
    ($v:ident, $wk:ident, $i:literal; $($x:literal),+) => {
        round!(sigma256, $v, $wk[$i >> 2][$i & 3]; $($x),+)
    };
}
macro_rules! step512 {
    ($v:ident, $wk:ident, $i:literal; $($x:literal),+) => {
        round!(sigma512, $v, $wk[$i >> 1][$i & 1]; $($x),+)
    };
}

/// As `step256` and `step512`, also advancing the schedule `$x` one group
/// per group of rounds while `$more`.
macro_rules! step256_scheduling {
    ($v:ident, $wk:ident, $x:ident, $more:ident, $i:literal; $($idx:literal),+) => {
        step256!($v, $wk, $i; $($idx),+);
        if $i & 3 == 3 && $more {
            $x = next_group256($x);
        }
    };
}
macro_rules! step512_scheduling {
    ($v:ident, $wk:ident, $x:ident, $more:ident, $i:literal; $($idx:literal),+) => {
        step512!($v, $wk, $i; $($idx),+);
        if $i & 1 == 1 && $more {
            $x = next_group512($x);
        }
    };
}

cpu::kernel! { Sha256Avx2 =>
    pub(super) fn sha256(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
        sha256_avx2(state, blocks);
    }
}

cpu::kernel! { Sha512Avx2 =>
    pub(super) fn sha512(state: &mut [u64; 8], blocks: &[[u8; 128]]) {
        sha512_avx2(state, blocks);
    }
}

#[target_feature(enable = "avx2,bmi1,bmi2")]
fn sha256_avx2(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
    let (pairs, single) = blocks.as_chunks::<2>();
    if !pairs.is_empty() {
        let mut second = [[[0; 4]; 4]; 4];
        for pair in pairs {
            first_of_pair256(state, pair.each_ref(), Some(&mut second));
            let mut v = *state;
            for chunk in &second {
                rounds16!(step256, v, chunk);
            }
            for (word, add) in state.iter_mut().zip(v) {
                *word = word.wrapping_add(add);
            }
        }
        overwrite(&mut second, [[[0; 4]; 4]; 4]);
    }
    if let [block] = single {
        first_of_pair256(state, [block, block], None);
    }
}

/// Compresses `pair[0]` into `state` and leaves `W_t + K_t` of `pair[1]` in
/// `second`, if given.
#[target_feature(enable = "avx2,bmi1,bmi2")]
fn first_of_pair256(
    state: &mut [u32; 8],
    pair: [&[u8; 64]; 2],
    second: Option<&mut [Chunk256; 4]>,
) {
    let swap = _mm256_set_epi64x(
        0x0c0d_0e0f_0809_0a0b,
        0x0405_0607_0001_0203,
        0x0c0d_0e0f_0809_0a0b,
        0x0405_0607_0001_0203,
    );
    let mut x = [_mm256_setzero_si256(); 4];
    for ((x, lo), hi) in x
        .iter_mut()
        .zip(pair[0].as_chunks::<16>().0)
        .zip(pair[1].as_chunks::<16>().0)
    {
        *x = _mm256_shuffle_epi8(_mm256_set_m128i(load128(hi), load128(lo)), swap);
    }

    let mut v = *state;
    let mut k = K256.as_chunks::<16>().0.iter();
    let mut wk = add_k256(x, k.next().unwrap_or(&[0; 16]));
    let mut first: Chunk256 = [[0; 4]; 4];
    let slots = second.map_or([const { None }; 4], |s| s.each_mut().map(Some));
    for slot in slots {
        for (lo, wk) in first.iter_mut().zip(wk) {
            *lo = store_u32x4(_mm256_castsi256_si128(wk));
        }
        if let Some(chunk) = slot {
            for (hi, wk) in chunk.iter_mut().zip(wk) {
                *hi = store_u32x4(_mm256_extracti128_si256::<1>(wk));
            }
        }
        let next = k.next();
        let more = next.is_some();
        rounds16!(step256_scheduling, v, first, x, more);
        if let Some(k) = next {
            wk = add_k256(x, k);
        }
    }
    overwrite(&mut first, [[0; 4]; 4]);
    for (word, add) in state.iter_mut().zip(v) {
        *word = word.wrapping_add(add);
    }
}

#[target_feature(enable = "avx2")]
fn add_k256(x: [__m256i; 4], k: &[u32; 16]) -> [__m256i; 4] {
    let mut x = x;
    for (x, k) in x.iter_mut().zip(k.as_chunks::<4>().0) {
        let [k0, k1, k2, k3] = k.map(u32::cast_signed);
        *x = _mm256_add_epi32(
            *x,
            _mm256_broadcastsi128_si256(_mm_set_epi32(k3, k2, k1, k0)),
        );
    }
    x
}

/// The window `x = W_{t-16..t}`, four words a register, moved on to
/// `W_{t-12..t+4}`.
#[target_feature(enable = "avx2")]
fn next_group256(x: [__m256i; 4]) -> [__m256i; 4] {
    let [x0, x1, x2, x3] = x;
    let w15 = _mm256_alignr_epi8::<4>(x1, x0);
    let w7 = _mm256_alignr_epi8::<4>(x3, x2);
    let partial = _mm256_add_epi32(_mm256_add_epi32(x0, w7), small_sigma0_256(w15));
    // W_{t+2} needs W_t: σ1 of W_{t-2}, W_{t-1} first, then of the two new
    // words. PSHUFB moves each result into place and zeroes the other half.
    let to_low = _mm256_set_epi64x(-1, 0x0b0a_0908_0302_0100, -1, 0x0b0a_0908_0302_0100);
    let to_high = _mm256_set_epi64x(0x0b0a_0908_0302_0100, -1, 0x0b0a_0908_0302_0100, -1);
    let low = small_sigma1_256(_mm256_shuffle_epi32::<0b11_11_10_10>(x3));
    let next = _mm256_add_epi32(partial, _mm256_shuffle_epi8(low, to_low));
    let high = small_sigma1_256(_mm256_shuffle_epi32::<0b01_01_00_00>(next));
    let next = _mm256_add_epi32(next, _mm256_shuffle_epi8(high, to_high));
    [x1, x2, x3, next]
}

/// σ0 = ROTR^7 ^ ROTR^18 ^ SHR^3 in each 32-bit lane.
#[target_feature(enable = "avx2")]
fn small_sigma0_256(x: __m256i) -> __m256i {
    let rotr7 = _mm256_xor_si256(_mm256_srli_epi32::<7>(x), _mm256_slli_epi32::<25>(x));
    let rotr18 = _mm256_xor_si256(_mm256_srli_epi32::<18>(x), _mm256_slli_epi32::<14>(x));
    _mm256_xor_si256(_mm256_xor_si256(rotr7, rotr18), _mm256_srli_epi32::<3>(x))
}

/// σ1 = ROTR^17 ^ ROTR^19 ^ SHR^10 of the word `w` in each 64-bit lane
/// `w:w`, left in its low half: a 64-bit shift of `w:w` rotates `w`.
#[target_feature(enable = "avx2")]
fn small_sigma1_256(x: __m256i) -> __m256i {
    let rotr = _mm256_xor_si256(_mm256_srli_epi64::<17>(x), _mm256_srli_epi64::<19>(x));
    _mm256_xor_si256(rotr, _mm256_srli_epi32::<10>(x))
}

#[target_feature(enable = "avx2,bmi1,bmi2")]
fn sha512_avx2(state: &mut [u64; 8], blocks: &[[u8; 128]]) {
    let (pairs, single) = blocks.as_chunks::<2>();
    if !pairs.is_empty() {
        let mut second = [[[0; 2]; 8]; 5];
        for pair in pairs {
            first_of_pair512(state, pair.each_ref(), Some(&mut second));
            let mut v = *state;
            for chunk in &second {
                rounds16!(step512, v, chunk);
            }
            for (word, add) in state.iter_mut().zip(v) {
                *word = word.wrapping_add(add);
            }
        }
        overwrite(&mut second, [[[0; 2]; 8]; 5]);
    }
    if let [block] = single {
        first_of_pair512(state, [block, block], None);
    }
}

/// Compresses `pair[0]` into `state` and leaves `W_t + K_t` of `pair[1]` in
/// `second`, if given.
#[target_feature(enable = "avx2,bmi1,bmi2")]
fn first_of_pair512(
    state: &mut [u64; 8],
    pair: [&[u8; 128]; 2],
    second: Option<&mut [Chunk512; 5]>,
) {
    let swap = _mm256_set_epi64x(
        0x0809_0a0b_0c0d_0e0f,
        0x0001_0203_0405_0607,
        0x0809_0a0b_0c0d_0e0f,
        0x0001_0203_0405_0607,
    );
    let mut x = [_mm256_setzero_si256(); 8];
    for ((x, lo), hi) in x
        .iter_mut()
        .zip(pair[0].as_chunks::<16>().0)
        .zip(pair[1].as_chunks::<16>().0)
    {
        *x = _mm256_shuffle_epi8(_mm256_set_m128i(load128(hi), load128(lo)), swap);
    }

    let mut v = *state;
    let mut k = K512.as_chunks::<16>().0.iter();
    let mut wk = add_k512(x, k.next().unwrap_or(&[0; 16]));
    let mut first: Chunk512 = [[0; 2]; 8];
    let slots = second.map_or([const { None }; 5], |s| s.each_mut().map(Some));
    for slot in slots {
        for (lo, wk) in first.iter_mut().zip(wk) {
            *lo = store_u64x2(_mm256_castsi256_si128(wk));
        }
        if let Some(chunk) = slot {
            for (hi, wk) in chunk.iter_mut().zip(wk) {
                *hi = store_u64x2(_mm256_extracti128_si256::<1>(wk));
            }
        }
        let next = k.next();
        let more = next.is_some();
        rounds16!(step512_scheduling, v, first, x, more);
        if let Some(k) = next {
            wk = add_k512(x, k);
        }
    }
    overwrite(&mut first, [[0; 2]; 8]);
    for (word, add) in state.iter_mut().zip(v) {
        *word = word.wrapping_add(add);
    }
}

#[target_feature(enable = "avx2")]
fn add_k512(x: [__m256i; 8], k: &[u64; 16]) -> [__m256i; 8] {
    let mut x = x;
    for (x, k) in x.iter_mut().zip(k.as_chunks::<2>().0) {
        let [k0, k1] = k.map(u64::cast_signed);
        *x = _mm256_add_epi64(*x, _mm256_broadcastsi128_si256(_mm_set_epi64x(k1, k0)));
    }
    x
}

/// The window `x = W_{t-16..t}`, two words a register, moved on to
/// `W_{t-14..t+2}`. The two words never depend on each other, so each needs
/// one σ1.
#[target_feature(enable = "avx2")]
fn next_group512(x: [__m256i; 8]) -> [__m256i; 8] {
    let [x0, x1, x2, x3, x4, x5, x6, x7] = x;
    let w15 = _mm256_alignr_epi8::<8>(x1, x0);
    let w7 = _mm256_alignr_epi8::<8>(x5, x4);
    let next = _mm256_add_epi64(
        _mm256_add_epi64(x0, w7),
        _mm256_add_epi64(small_sigma0_512(w15), small_sigma1_512(x7)),
    );
    [x1, x2, x3, x4, x5, x6, x7, next]
}

/// σ0 = ROTR^1 ^ ROTR^8 ^ SHR^7 in each 64-bit lane.
#[target_feature(enable = "avx2")]
fn small_sigma0_512(x: __m256i) -> __m256i {
    let rotr1 = _mm256_xor_si256(_mm256_srli_epi64::<1>(x), _mm256_slli_epi64::<63>(x));
    let rotr8 = _mm256_xor_si256(_mm256_srli_epi64::<8>(x), _mm256_slli_epi64::<56>(x));
    _mm256_xor_si256(_mm256_xor_si256(rotr1, rotr8), _mm256_srli_epi64::<7>(x))
}

/// σ1 = ROTR^19 ^ ROTR^61 ^ SHR^6 in each 64-bit lane.
#[target_feature(enable = "avx2")]
fn small_sigma1_512(x: __m256i) -> __m256i {
    let rotr19 = _mm256_xor_si256(_mm256_srli_epi64::<19>(x), _mm256_slli_epi64::<45>(x));
    let rotr61 = _mm256_xor_si256(_mm256_srli_epi64::<61>(x), _mm256_slli_epi64::<3>(x));
    _mm256_xor_si256(_mm256_xor_si256(rotr19, rotr61), _mm256_srli_epi64::<6>(x))
}
