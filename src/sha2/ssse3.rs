//! SHA-256 and SHA-512 for x86 with SSSE3 but neither the SHA extensions nor
//! AVX2: `avx2`'s first block of a pair, on 128-bit registers. The schedule
//! computes `W_t + K_t` four (SHA-256) or two (SHA-512) words at a time,
//! interleaved with the rounds on general registers.

use super::{K256, K512, round, rounds16, sigma256, step256, step256_scheduling};
#[cfg(target_arch = "x86_64")]
use super::{sigma512, step512, step512_scheduling};
use crate::platform::cpu;
use crate::platform::simd::arch::{
    __m128i, _mm_add_epi32, _mm_add_epi64, _mm_alignr_epi8, _mm_set_epi32, _mm_set_epi64x,
    _mm_setzero_si128, _mm_shuffle_epi8, _mm_shuffle_epi32, _mm_slli_epi32, _mm_slli_epi64,
    _mm_srli_epi32, _mm_srli_epi64, _mm_xor_si128,
};
#[cfg(target_arch = "x86")]
use crate::platform::simd::arch::{_mm_and_si128, _mm_andnot_si128};
use crate::platform::simd::{load128, store_u32x4, store_u64x2};
use crate::platform::zeroize::overwrite;

cpu::kernel! { Sha256Ssse3 =>
    pub(super) fn sha256(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
        let mut wk = [[0; 4]; 4];
        for block in blocks {
            compress256(state, block, &mut wk);
        }
        overwrite(&mut wk, [[0; 4]; 4]);
    }
}

cpu::kernel! { Sha512Ssse3 =>
    pub(super) fn sha512(state: &mut [u64; 8], blocks: &[[u8; 128]]) {
        let mut wk = [[0; 2]; 8];
        for block in blocks {
            compress512(state, block, &mut wk);
        }
        overwrite(&mut wk, [[0; 2]; 8]);
    }
}

#[target_feature(enable = "ssse3")]
fn compress256(state: &mut [u32; 8], block: &[u8; 64], wk: &mut [[u32; 4]; 4]) {
    let swap = _mm_set_epi64x(0x0c0d_0e0f_0809_0a0b, 0x0405_0607_0001_0203);
    let mut x = [_mm_setzero_si128(); 4];
    for (x, bytes) in x.iter_mut().zip(block.as_chunks::<16>().0) {
        *x = _mm_shuffle_epi8(load128(bytes), swap);
    }
    let mut v = *state;
    let mut chunks = K256.as_chunks::<16>().0.iter().peekable();
    while let Some(k) = chunks.next() {
        for ((wk, x), k) in wk.iter_mut().zip(x).zip(k.as_chunks::<4>().0) {
            let [k0, k1, k2, k3] = k.map(u32::cast_signed);
            *wk = store_u32x4(_mm_add_epi32(x, _mm_set_epi32(k3, k2, k1, k0)));
        }
        let more = chunks.peek().is_some();
        rounds16!(step256_scheduling, v, wk, x, more);
    }
    for (word, add) in state.iter_mut().zip(v) {
        *word = word.wrapping_add(add);
    }
}

/// The window `x = W_{t-16..t}`, four words a register, moved on to
/// `W_{t-12..t+4}`; as `avx2::next_group256`.
#[target_feature(enable = "ssse3")]
fn next_group256(x: [__m128i; 4]) -> [__m128i; 4] {
    let [x0, x1, x2, x3] = x;
    let w15 = _mm_alignr_epi8::<4>(x1, x0);
    let w7 = _mm_alignr_epi8::<4>(x3, x2);
    let partial = _mm_add_epi32(_mm_add_epi32(x0, w7), small_sigma0_256(w15));
    let to_low = _mm_set_epi64x(-1, 0x0b0a_0908_0302_0100);
    let to_high = _mm_set_epi64x(0x0b0a_0908_0302_0100, -1);
    let low = small_sigma1_256(_mm_shuffle_epi32::<0b11_11_10_10>(x3));
    let next = _mm_add_epi32(partial, _mm_shuffle_epi8(low, to_low));
    let high = small_sigma1_256(_mm_shuffle_epi32::<0b01_01_00_00>(next));
    let next = _mm_add_epi32(next, _mm_shuffle_epi8(high, to_high));
    [x1, x2, x3, next]
}

/// σ0 = ROTR^7 ^ ROTR^18 ^ SHR^3 in each 32-bit lane.
#[target_feature(enable = "sse2")]
fn small_sigma0_256(x: __m128i) -> __m128i {
    let rotr7 = _mm_xor_si128(_mm_srli_epi32::<7>(x), _mm_slli_epi32::<25>(x));
    let rotr18 = _mm_xor_si128(_mm_srli_epi32::<18>(x), _mm_slli_epi32::<14>(x));
    _mm_xor_si128(_mm_xor_si128(rotr7, rotr18), _mm_srli_epi32::<3>(x))
}

/// σ1 = ROTR^17 ^ ROTR^19 ^ SHR^10 of the word `w` in each 64-bit lane
/// `w:w`, left in its low half.
#[target_feature(enable = "sse2")]
fn small_sigma1_256(x: __m128i) -> __m128i {
    let rotr = _mm_xor_si128(_mm_srli_epi64::<17>(x), _mm_srli_epi64::<19>(x));
    _mm_xor_si128(rotr, _mm_srli_epi32::<10>(x))
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "ssse3")]
fn compress512(state: &mut [u64; 8], block: &[u8; 128], wk: &mut [[u64; 2]; 8]) {
    let swap = _mm_set_epi64x(0x0809_0a0b_0c0d_0e0f, 0x0001_0203_0405_0607);
    let mut x = [_mm_setzero_si128(); 8];
    for (x, bytes) in x.iter_mut().zip(block.as_chunks::<16>().0) {
        *x = _mm_shuffle_epi8(load128(bytes), swap);
    }
    let mut v = *state;
    let mut chunks = K512.as_chunks::<16>().0.iter().peekable();
    while let Some(k) = chunks.next() {
        for ((wk, x), k) in wk.iter_mut().zip(x).zip(k.as_chunks::<2>().0) {
            let [k0, k1] = k.map(u64::cast_signed);
            *wk = store_u64x2(_mm_add_epi64(x, _mm_set_epi64x(k1, k0)));
        }
        let more = chunks.peek().is_some();
        rounds16!(step512_scheduling, v, wk, x, more);
    }
    for (word, add) in state.iter_mut().zip(v) {
        *word = word.wrapping_add(add);
    }
}

/// The window `x = W_{t-16..t}`, two words a register, moved on to
/// `W_{t-14..t+2}`; as `avx2::next_group512`.
#[target_feature(enable = "ssse3")]
fn next_group512(x: [__m128i; 8]) -> [__m128i; 8] {
    let [x0, x1, x2, x3, x4, x5, x6, x7] = x;
    let w15 = _mm_alignr_epi8::<8>(x1, x0);
    let w7 = _mm_alignr_epi8::<8>(x5, x4);
    let next = _mm_add_epi64(
        _mm_add_epi64(x0, w7),
        _mm_add_epi64(small_sigma0_512(w15), small_sigma1_512(x7)),
    );
    [x1, x2, x3, x4, x5, x6, x7, next]
}

/// σ0 = ROTR^1 ^ ROTR^8 ^ SHR^7 in each 64-bit lane.
#[target_feature(enable = "sse2")]
fn small_sigma0_512(x: __m128i) -> __m128i {
    let rotr1 = _mm_xor_si128(_mm_srli_epi64::<1>(x), _mm_slli_epi64::<63>(x));
    let rotr8 = _mm_xor_si128(_mm_srli_epi64::<8>(x), _mm_slli_epi64::<56>(x));
    _mm_xor_si128(_mm_xor_si128(rotr1, rotr8), _mm_srli_epi64::<7>(x))
}

/// σ1 = ROTR^19 ^ ROTR^61 ^ SHR^6 in each 64-bit lane.
#[target_feature(enable = "sse2")]
fn small_sigma1_512(x: __m128i) -> __m128i {
    let rotr19 = _mm_xor_si128(_mm_srli_epi64::<19>(x), _mm_slli_epi64::<45>(x));
    let rotr61 = _mm_xor_si128(_mm_srli_epi64::<61>(x), _mm_slli_epi64::<3>(x));
    _mm_xor_si128(_mm_xor_si128(rotr19, rotr61), _mm_srli_epi64::<6>(x))
}

/// x86 has no 64-bit general registers, so the rounds run on the low lanes
/// of vector registers too, as [`Word`]s.
#[cfg(target_arch = "x86")]
#[target_feature(enable = "ssse3")]
fn compress512(state: &mut [u64; 8], block: &[u8; 128], wk: &mut [[u64; 2]; 8]) {
    /// `round!` on [`Word`]s.
    macro_rules! step {
        ($v:ident, $wk:ident, $x:ident, $more:ident, $i:literal; $a:literal, $b:literal, $c:literal, $d:literal, $e:literal, $f:literal, $g:literal, $h:literal) => {
            let t1 = $v[$h]
                .add($v[$e].big1())
                .add($v[$e].and($v[$f]))
                .add($v[$e].and_not($v[$g]))
                .add(Word::new($wk[$i >> 1][$i & 1]));
            $v[$d] = $v[$d].add(t1);
            $v[$h] = t1
                .add($v[$a].big0())
                .add($v[$b].xor($v[$a].xor($v[$b]).and($v[$b].xor($v[$c]))));
            if $i & 1 == 1 && $more {
                $x = next_group512($x);
            }
        };
    }
    let swap = _mm_set_epi64x(0x0809_0a0b_0c0d_0e0f, 0x0001_0203_0405_0607);
    let mut x = [_mm_setzero_si128(); 8];
    for (x, bytes) in x.iter_mut().zip(block.as_chunks::<16>().0) {
        *x = _mm_shuffle_epi8(load128(bytes), swap);
    }
    let mut v = state.map(|w| Word::new(w));
    let mut chunks = K512.as_chunks::<16>().0.iter().peekable();
    while let Some(k) = chunks.next() {
        for ((wk, x), k) in wk.iter_mut().zip(x).zip(k.as_chunks::<2>().0) {
            let [k0, k1] = k.map(u64::cast_signed);
            *wk = store_u64x2(_mm_add_epi64(x, _mm_set_epi64x(k1, k0)));
        }
        let more = chunks.peek().is_some();
        rounds16!(step, v, wk, x, more);
    }
    for (word, add) in state.iter_mut().zip(v) {
        *word = word.wrapping_add(add.get());
    }
}

/// A 64-bit word in the low lane of a vector register.
#[cfg(target_arch = "x86")]
#[derive(Clone, Copy)]
struct Word(__m128i);

#[cfg(target_arch = "x86")]
impl Word {
    #[target_feature(enable = "sse2")]
    fn new(w: u64) -> Self {
        Self(_mm_set_epi64x(0, w.cast_signed()))
    }

    #[target_feature(enable = "sse2")]
    fn get(self) -> u64 {
        store_u64x2(self.0)[0]
    }

    #[target_feature(enable = "sse2")]
    fn add(self, other: Self) -> Self {
        Self(_mm_add_epi64(self.0, other.0))
    }

    #[target_feature(enable = "sse2")]
    fn and(self, other: Self) -> Self {
        Self(_mm_and_si128(self.0, other.0))
    }

    /// `!self & other`.
    #[target_feature(enable = "sse2")]
    fn and_not(self, other: Self) -> Self {
        Self(_mm_andnot_si128(self.0, other.0))
    }

    #[target_feature(enable = "sse2")]
    fn xor(self, other: Self) -> Self {
        Self(_mm_xor_si128(self.0, other.0))
    }

    /// `ROTR^R`, `L = 64 - R`.
    #[target_feature(enable = "sse2")]
    fn rotr<const R: i32, const L: i32>(self) -> Self {
        Self(_mm_xor_si128(
            _mm_srli_epi64::<R>(self.0),
            _mm_slli_epi64::<L>(self.0),
        ))
    }

    /// `sigma512::big0`.
    #[target_feature(enable = "sse2")]
    fn big0(self) -> Self {
        let r = self.rotr::<28, 36>().xor(self.rotr::<34, 30>());
        r.xor(self.rotr::<39, 25>())
    }

    /// `sigma512::big1`.
    #[target_feature(enable = "sse2")]
    fn big1(self) -> Self {
        let r = self.rotr::<14, 50>().xor(self.rotr::<18, 46>());
        r.xor(self.rotr::<41, 23>())
    }
}
