//! PCLMULQDQ (Intel SDM Vol. 2).

use crate::block::Block;
use crate::platform::cpu;
use crate::platform::simd::arch::{
    __m128i, _mm_clmulepi64_si128, _mm_set_epi8, _mm_setzero_si128, _mm_shuffle_epi8,
    _mm_slli_si128, _mm_srli_si128, _mm_xor_si128,
};
use crate::platform::simd::load128;
use crate::polyval::x86::{from_vector, reverse_mask, to_vector};

cpu::kernel! { Clmul =>
    pub(super) fn sum128(sum: [u128; 2], h: &[Block], b: &[Block]) -> [u128; 2] {
        let [low, high] = sum;
        let (mut low, mut high) = (to_vector(low), to_vector(high));
        let mut middle = _mm_setzero_si128();
        let reverse = reverse_mask();
        for (h, b) in h.iter().zip(b) {
            let h = _mm_shuffle_epi8(load128(h), reverse);
            let b = _mm_shuffle_epi8(load128(b), reverse);
            low = _mm_xor_si128(low, _mm_clmulepi64_si128::<0x00>(h, b));
            high = _mm_xor_si128(high, _mm_clmulepi64_si128::<0x11>(h, b));
            middle = _mm_xor_si128(middle, _mm_clmulepi64_si128::<0x01>(h, b));
            middle = _mm_xor_si128(middle, _mm_clmulepi64_si128::<0x10>(h, b));
        }
        [
            from_vector(_mm_xor_si128(low, _mm_slli_si128::<8>(middle))),
            from_vector(_mm_xor_si128(high, _mm_srli_si128::<8>(middle))),
        ]
    }
}

cpu::kernel! { Clmul =>
    pub(super) fn sum64(sum: u128, h: &[[u8; 8]], b: &[[u8; 8]]) -> u128 {
        let mut sum = to_vector(sum);
        let (h, h_last) = h.as_chunks::<2>();
        let (b, b_last) = b.as_chunks::<2>();
        for (h, b) in h.iter().zip(b) {
            sum = _mm_xor_si128(sum, two_products(h, b));
        }
        if let ([h], [b]) = (h_last, b_last) {
            sum = _mm_xor_si128(sum, two_products(&[*h, [0; 8]], &[*b, [0; 8]]));
        }
        from_vector(sum)
    }
}

#[target_feature(enable = "pclmulqdq,ssse3")]
fn two_products(h: &[[u8; 8]; 2], b: &[[u8; 8]; 2]) -> __m128i {
    // Each quadword's bytes reversed.
    let reverse = _mm_set_epi8(8, 9, 10, 11, 12, 13, 14, 15, 0, 1, 2, 3, 4, 5, 6, 7);
    let read = |x: &[[u8; 8]; 2]| {
        let x = x.as_flattened().first_chunk().unwrap_or(&[0; 16]);
        _mm_shuffle_epi8(load128(x), reverse)
    };
    let (h, b) = (read(h), read(b));
    _mm_xor_si128(
        _mm_clmulepi64_si128::<0x00>(h, b),
        _mm_clmulepi64_si128::<0x11>(h, b),
    )
}
