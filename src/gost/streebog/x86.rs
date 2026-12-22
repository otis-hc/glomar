//! Streebog on x86 (Intel Intrinsics Guide): PSHUFB lookups on 128- or
//! 256-bit registers (see [`super::vector`]), or GFNI and AVX-512 VBMI.

use super::vector::{
    Constants, KEY, KEY_TO_STATE, Tables, UNZIP, ZIP, constants, halves, rounds, tables,
    transpose_rows,
};
use super::{C, Words, matrix, mul};
use crate::gost::pi::vector_pi;
use crate::platform::cpu;
use crate::platform::zeroize::overwrite;

cpu::kernel! { StreebogSsse3 =>
    pub(super) fn g_ssse3(h: &mut Words, n: &Words, m: &Words) {
        ssse3::g(h, n, m);
    }
}

cpu::kernel! { StreebogAvx2 =>
    pub(super) fn g_avx2(h: &mut Words, n: &Words, m: &Words) {
        avx2::g(h, n, m);
    }
}

cpu::kernel! { StreebogGfni512 =>
    pub(super) fn g_gfni512(h: &mut Words, n: &Words, m: &Words) {
        gfni512::g(h, n, m);
    }
}

mod ssse3 {
    super::rounds!(ssse3, "ssse3", transpose);
    super::transpose_rows!("ssse3");
}

mod avx2 {
    use crate::platform::simd::arch::{_mm256_permute2x128_si256, _mm256_permute4x64_epi64};

    super::rounds!(avx2, "avx2", transpose);

    /// Sums the lanes of each row, then transposes: rows `b` and `b + 4`
    /// share a register, then words `k` and `k + 4`.
    #[target_feature(enable = "avx2")]
    #[inline]
    fn transpose([a0, a1, a2, a3, a4, a5, a6, a7]: [V; 8]) -> [V; 4] {
        let sum = |a, b| {
            xor(
                _mm256_permute2x128_si256::<0x20>(a, b),
                _mm256_permute2x128_si256::<0x31>(a, b),
            )
        };
        let mut x = [sum(a0, a4), sum(a1, a5), sum(a2, a6), sum(a3, a7)];
        for _ in 0..2 {
            let [x0, x1, x2, x3] = x;
            let ([y0, y1], [y2, y3]) = (zip16(x0, x2), zip16(x1, x3));
            x = [y0, y1, y2, y3];
        }
        let [x0, x1, x2, x3] = x.map(|x| _mm256_permute4x64_epi64::<0b11_01_10_00>(x));
        [
            _mm256_permute2x128_si256::<0x20>(x0, x2),
            _mm256_permute2x128_si256::<0x31>(x0, x2),
            _mm256_permute2x128_si256::<0x20>(x1, x3),
            _mm256_permute2x128_si256::<0x31>(x1, x3),
        ]
    }
}

/// A 512-bit vector per register, transposed. VPERMI2B looks the S-box up;
/// product `d` of eight is VPERMB, which puts byte `b` of word `b + d` in
/// row `b`, then GF2P8AFFINEQB with each row's matrix entry.
mod gfni512 {
    use super::{C, Words, matrix, mul};
    use crate::block::affine::gfni_matrix;
    use crate::gost::pi::VALUES;
    use crate::platform::simd::arch::{
        __m512i, _mm512_gf2p8affine_epi64_epi8, _mm512_permutexvar_epi8, _mm512_setzero_si512,
        _mm512_xor_si512,
    };
    use crate::platform::simd::{load_u64x8, load512, lookup256, store_u64x8};

    /// By `d`: byte `8 b + k` is `8 k + (b + d) mod 8`.
    static PERMUTATIONS: [[[u8; 16]; 4]; 8] = {
        let mut out = [[[0; 16]; 4]; 8];
        let mut rest: &mut [u8] = out.as_flattened_mut().as_flattened_mut();
        let mut i = 0u32;
        while let [index, tail @ ..] = rest {
            let (d, b, k) = (i >> 6, i >> 3 & 7, i & 7);
            let [low, ..] = (k << 3 | b.wrapping_add(d) & 7).to_le_bytes();
            *index = low;
            (rest, i) = (tail, i.wrapping_add(1));
        }
        out
    };

    /// By `d` and `b`: multiplication by `MATRIX[(b + d) mod 8][b]`.
    static PRODUCTS: [Words; 8] = {
        let mut out = [[0; 8]; 8];
        let mut rest: &mut [u64] = out.as_flattened_mut();
        let mut i = 0usize;
        while let [product, tail @ ..] = rest {
            let (d, b) = (i >> 3, i & 7);
            *product = gfni_matrix(multiplication(matrix(b.wrapping_add(d) & 7, b)));
            (rest, i) = (tail, i.wrapping_add(1));
        }
        out
    };

    /// The rows of multiplication by `c`.
    const fn multiplication(c: u8) -> [u8; 8] {
        let mut rows = [0u8; 8];
        let mut column = 1u8;
        while column != 0 {
            let image = mul(c, column);
            let (mut rest, mut bit): (&mut [u8], u32) = (&mut rows, 0);
            while let [row, tail @ ..] = rest {
                if image.wrapping_shr(bit) & 1 == 1 {
                    *row |= column;
                }
                (rest, bit) = (tail, bit.wrapping_add(1));
            }
            column <<= 1;
        }
        rows
    }

    #[target_feature(enable = "gfni,avx512f,avx512bw,avx512vbmi")]
    pub(super) fn g(h: &mut Words, n: &Words, m: &Words) {
        let xor = |a, b| _mm512_xor_si512(a, b);
        let [first, ..] = &PERMUTATIONS;
        let transpose = load512(first);
        let flip = |x| _mm512_permutexvar_epi8(transpose, x);
        let hm = xor(load_u64x8(h), load_u64x8(m));
        let mut key = lps(flip(xor(load_u64x8(h), load_u64x8(n))));
        let mut state = flip(load_u64x8(m));
        for c in &C {
            state = lps(xor(state, key));
            key = lps(xor(key, flip(load_u64x8(c))));
        }
        *h = store_u64x8(xor(hm, flip(xor(state, key))));
    }

    #[target_feature(enable = "gfni,avx512f,avx512bw,avx512vbmi")]
    #[inline]
    fn lps(x: __m512i) -> __m512i {
        let s = lookup256(&VALUES, x);
        let mut sum = _mm512_setzero_si512();
        for (permutation, products) in PERMUTATIONS.iter().zip(&PRODUCTS) {
            let words = _mm512_permutexvar_epi8(load512(permutation), s);
            let product = _mm512_gf2p8affine_epi64_epi8::<0>(words, load_u64x8(products));
            sum = _mm512_xor_si512(sum, product);
        }
        sum
    }
}
