//! `Decode`'s pairs with AVX2: eight a register, [`Modulus::divmod`] lane
//! by lane, its 64-bit products from VPMULUDQ on even and odd lanes.

use crate::ntruprime::arith::Modulus;
use crate::platform::cpu;
use crate::platform::simd::arch::{
    __m256i, _mm_cvtsi32_si128, _mm256_add_epi32, _mm256_and_si256, _mm256_blend_epi32,
    _mm256_cvtepu8_epi32, _mm256_cvtepu16_epi32, _mm256_mul_epu32, _mm256_mullo_epi32,
    _mm256_permute2x128_si256, _mm256_set1_epi32, _mm256_setzero_si256, _mm256_sll_epi32,
    _mm256_slli_epi64, _mm256_srai_epi32, _mm256_srli_epi64, _mm256_sub_epi32,
    _mm256_unpackhi_epi32, _mm256_unpacklo_epi32,
};
use crate::platform::simd::{load_u32x8, load128, store_u32x8};

cpu::kernel! { NtruPrimeAvx2 =>
    /// The pairs `k < count` of one level, each from `out[k]` and the
    /// `step` bytes at `start + k step`, both values mod `m`, into
    /// `out[2k]` and `out[2k + 1]`: top down, in blocks of eight. Returns
    /// how many are left at the bottom.
    pub(in crate::ntruprime) fn decode_pairs(
        s: &[u8],
        start: usize,
        step: usize,
        m: Modulus,
        out: &mut [u32],
        count: usize,
    ) -> usize {
        decode_pairs_avx2(s, start, step, m, out, count)
    }
}

#[target_feature(enable = "avx2")]
fn decode_pairs_avx2(
    s: &[u8],
    start: usize,
    step: usize,
    m: Modulus,
    out: &mut [u32],
    count: usize,
) -> usize {
    let (modulus, reciprocal) = (
        _mm256_set1_epi32(m.get().cast_signed()),
        _mm256_set1_epi32(m.reciprocal().cast_signed()),
    );
    let shift = _mm_cvtsi32_si128(i32::try_from(step << 3).unwrap_or(0));
    let mut k = count;
    while k >= 8 {
        k = k.wrapping_sub(8);
        // As `byte`, zero past the end of `s`.
        let mut bytes = [0; 16];
        let at = start.wrapping_add(k.wrapping_mul(step));
        for (b, &x) in bytes
            .iter_mut()
            .zip(s.get(at..).unwrap_or_default())
            .take(step << 3)
        {
            *b = x;
        }
        let low = match step {
            0 => _mm256_setzero_si256(),
            1 => _mm256_cvtepu8_epi32(load128(&bytes)),
            _ => _mm256_cvtepu16_epi32(load128(&bytes)),
        };
        let Some(values) = out.get(k..).and_then(<[u32]>::first_chunk) else {
            break;
        };
        let x = _mm256_add_epi32(low, _mm256_sll_epi32(load_u32x8(values), shift));
        let (high, r0) = divmod(x, modulus, reciprocal);
        let (_, r1) = divmod(high, modulus, reciprocal);
        let (lo, hi) = (_mm256_unpacklo_epi32(r0, r1), _mm256_unpackhi_epi32(r0, r1));
        let halves = [
            _mm256_permute2x128_si256::<0x20>(lo, hi),
            _mm256_permute2x128_si256::<0x31>(lo, hi),
        ];
        let Some(pairs) = out.get_mut(k.wrapping_mul(2)..) else {
            break;
        };
        for (chunk, half) in pairs.as_chunks_mut().0.iter_mut().zip(halves) {
            *chunk = store_u32x8(half);
        }
    }
    k
}

/// [`Modulus::divmod`] of each lane.
#[target_feature(enable = "avx2")]
fn divmod(x: __m256i, m: __m256i, v: __m256i) -> (__m256i, __m256i) {
    let quotient = high31(x, v);
    let x = _mm256_sub_epi32(x, _mm256_mullo_epi32(quotient, m));
    let part = high31(x, v);
    let x = _mm256_sub_epi32(x, _mm256_mullo_epi32(part, m));
    let quotient = _mm256_add_epi32(_mm256_add_epi32(quotient, part), _mm256_set1_epi32(1));
    let x = _mm256_sub_epi32(x, m);
    let mask = _mm256_srai_epi32::<31>(x);
    (
        _mm256_add_epi32(quotient, mask),
        _mm256_add_epi32(x, _mm256_and_si256(mask, m)),
    )
}

/// `x v / 2^31` of each lane, in 32 bits.
#[target_feature(enable = "avx2")]
fn high31(x: __m256i, v: __m256i) -> __m256i {
    let even = _mm256_srli_epi64::<31>(_mm256_mul_epu32(x, v));
    let odd = _mm256_srli_epi64::<31>(_mm256_mul_epu32(_mm256_srli_epi64::<32>(x), v));
    _mm256_blend_epi32::<0xaa>(even, _mm256_slli_epi64::<32>(odd))
}
