//! Kuznyechik on x86 (Intel Intrinsics Guide): PSHUFB lookups on 128- or
//! 256-bit registers (see [`super::vector`]), or GFNI and AVX-512 VBMI.

use super::vector::{REVERSE, Selected, products, rotations, rounds, selected};
use super::{RoundKeys, matrix};
use crate::block::{Block, Direction};
use crate::gost::pi::{vector_pi, vector_pi_inv};
use crate::platform::cpu;
use crate::platform::zeroize::overwrite;

cpu::kernel! { KuznyechikSsse3 =>
    pub(super) fn expand_ssse3(key: &[u8; 32]) -> RoundKeys {
        ssse3::expand(key)
    }
}

cpu::kernel! { KuznyechikSsse3 =>
    pub(super) fn crypt_ssse3(keys: &RoundKeys, direction: Direction, blocks: &mut [Block]) {
        ssse3::crypt(keys, direction, blocks);
    }
}

cpu::kernel! { KuznyechikAvx2 =>
    pub(super) fn expand_avx2(key: &[u8; 32]) -> RoundKeys {
        avx2::expand(key)
    }
}

cpu::kernel! { KuznyechikAvx2 =>
    pub(super) fn crypt_avx2(keys: &RoundKeys, direction: Direction, blocks: &mut [Block]) {
        avx2::crypt(keys, direction, blocks);
    }
}

cpu::kernel! { KuznyechikGfni512 =>
    pub(super) fn expand_gfni512(key: &[u8; 32]) -> RoundKeys {
        gfni512::expand(key)
    }
}

cpu::kernel! { KuznyechikGfni512 =>
    pub(super) fn crypt_gfni512(keys: &RoundKeys, direction: Direction, blocks: &mut [Block]) {
        gfni512::crypt(keys, direction, blocks);
    }
}

mod ssse3 {
    super::rounds!(ssse3, "ssse3", 6, |x| x);
}

mod avx2 {
    use crate::platform::simd::arch::_mm256_permute2x128_si256;

    super::rounds!(avx2, "avx2", 10, |x| xor(
        x,
        _mm256_permute2x128_si256::<0x01>(x, x)
    ));
}

/// Four blocks per register, their bytes mapped into AES's field, where
/// GF2P8MULB multiplies each byte by its own constant: `L` is 16 rotations
/// of each block, a product of each. The maps in and out are part of the
/// S-box table, looked up with VPERMI2B.
mod gfni512 {
    use super::{Block, Direction, REVERSE, RoundKeys, matrix, overwrite, rotations};
    use crate::block::affine::{Matrix, gfni_matrix, mul};
    use crate::gost::pi::VALUES;
    use crate::platform::simd::arch::{
        __m512i, _mm512_broadcast_i32x4, _mm512_gf2p8affine_epi64_epi8, _mm512_gf2p8mul_epi8,
        _mm512_set1_epi64, _mm512_setzero_si512, _mm512_shuffle_epi8, _mm512_xor_si512,
    };
    use crate::platform::simd::{load128, load512, lookup256, store512};

    /// The isomorphism `x -> β` into AES's field, `β` a root of `x^8 + x^7 +
    /// x^6 + x + 1` there, and its inverse.
    pub(crate) const TO_AES: Matrix = [0x5d, 0x0c, 0xe4, 0x30, 0xce, 0xe6, 0xbc, 0xd0];
    pub(crate) const FROM_AES: Matrix = [0xc9, 0x24, 0x8c, 0x8e, 0xb6, 0xbe, 0x7c, 0x4a];

    /// `π` between the maps.
    static PI: [u8; 256] = {
        let mut out = [0; 256];
        let (mut rest, mut x): (&mut [u8], u8) = (&mut out, 0);
        while let [y, tail @ ..] = rest {
            *y = mul(TO_AES, at(&VALUES, mul(FROM_AES, x)));
            (rest, x) = (tail, x.wrapping_add(1));
        }
        out
    };

    /// `π^-1` between the maps.
    static PI_INV: [u8; 256] = {
        let mut out = [0; 256];
        let (mut rest, mut x): (&mut [u8], u8) = (&mut out, 0);
        while let [y, tail @ ..] = rest {
            *y = mul(TO_AES, position(&VALUES, mul(FROM_AES, x)));
            (rest, x) = (tail, x.wrapping_add(1));
        }
        out
    };

    const fn at(mut values: &[u8], mut i: u8) -> u8 {
        while let [value, rest @ ..] = values {
            if i == 0 {
                return *value;
            }
            (values, i) = (rest, i.wrapping_sub(1));
        }
        0
    }

    const fn position(mut values: &[u8], x: u8) -> u8 {
        let mut i = 0u8;
        while let [value, rest @ ..] = values {
            if *value == x {
                return i;
            }
            (values, i) = (rest, i.wrapping_add(1));
        }
        0
    }

    static ROTATIONS: [[[u8; 16]; 1]; 16] = rotations();

    /// By rotation `d`: byte `j` is what byte `j + d` adds to byte `j`.
    static FACTORS: [Block; 16] = {
        let mut out = [[0; 16]; 16];
        let mut rest: &mut [u8] = out.as_flattened_mut();
        let mut n = 0u32;
        while let [factor, tail @ ..] = rest {
            let (d, j) = (n >> 4, n & 15);
            *factor = mul(TO_AES, matrix(j, j.wrapping_add(d) & 15));
            (rest, n) = (tail, n.wrapping_add(1));
        }
        out
    };

    #[target_feature(enable = "gfni,avx512f,avx512bw,avx512vbmi")]
    pub(super) fn expand(key: &[u8; 32]) -> RoundKeys {
        super::super::expand(key, |block| {
            let x = map(TO_AES, _mm512_broadcast_i32x4(load128(&block)));
            let [out, ..] = store512(map(FROM_AES, linear(lookup256(&PI, x))));
            out
        })
    }

    #[target_feature(enable = "gfni,avx512f,avx512bw,avx512vbmi")]
    pub(super) fn crypt(keys: &RoundKeys, direction: Direction, blocks: &mut [Block]) {
        let mut round_keys = [_mm512_setzero_si512(); 10];
        for (round_key, key) in round_keys.iter_mut().zip(keys) {
            *round_key = map(TO_AES, _mm512_broadcast_i32x4(load128(key)));
        }
        let (batches, rest) = blocks.as_chunks_mut::<4>();
        let (wide, narrow) = batches.as_chunks_mut::<4>();
        for sixteen in wide {
            crypt_registers(&round_keys, direction, sixteen);
        }
        for four in narrow.as_chunks_mut::<1>().0 {
            crypt_registers(&round_keys, direction, four);
        }
        if !rest.is_empty() {
            let mut batch = [[[0; 16]; 4]];
            let [padded] = &mut batch;
            padded
                .iter_mut()
                .zip(rest.iter())
                .for_each(|(d, s)| *d = *s);
            crypt_registers(&round_keys, direction, &mut batch);
            let [padded] = &batch;
            rest.iter_mut().zip(padded).for_each(|(d, s)| *d = *s);
            overwrite(&mut batch, [[[0; 16]; 4]]);
        }
    }

    #[target_feature(enable = "gfni,avx512f,avx512bw,avx512vbmi")]
    #[inline]
    fn crypt_registers<const K: usize>(
        keys: &[__m512i; 10],
        direction: Direction,
        blocks: &mut [[Block; 4]; K],
    ) {
        let xor = |a, b| _mm512_xor_si512(a, b);
        let reverse = _mm512_broadcast_i32x4(load128(&REVERSE));
        let mut x = [_mm512_setzero_si512(); K];
        for (x, four) in x.iter_mut().zip(blocks.iter()) {
            *x = map(TO_AES, load512(four));
        }
        match direction {
            Direction::Encrypt => {
                let [rounds @ .., last] = keys;
                for key in rounds {
                    for x in &mut x {
                        *x = linear(lookup256(&PI, xor(*x, *key)));
                    }
                }
                for x in &mut x {
                    *x = xor(*x, *last);
                }
            }
            Direction::Decrypt => {
                let [first, rounds @ ..] = keys;
                for x in &mut x {
                    *x = xor(_mm512_shuffle_epi8(*x, reverse), *first);
                }
                for key in rounds {
                    for x in &mut x {
                        *x = xor(lookup256(&PI_INV, linear(*x)), *key);
                    }
                }
                for x in &mut x {
                    *x = _mm512_shuffle_epi8(*x, reverse);
                }
            }
        }
        for (x, four) in x.iter().zip(blocks) {
            *four = store512(map(FROM_AES, *x));
        }
    }

    #[target_feature(enable = "gfni,avx512f,avx512bw,avx512vbmi")]
    #[inline]
    fn map(m: Matrix, x: __m512i) -> __m512i {
        let m = _mm512_set1_epi64(gfni_matrix(m).cast_signed());
        _mm512_gf2p8affine_epi64_epi8::<0>(x, m)
    }

    #[target_feature(enable = "gfni,avx512f,avx512bw,avx512vbmi")]
    #[inline]
    fn linear(x: __m512i) -> __m512i {
        let mut sum = _mm512_setzero_si512();
        for ([rotation], factors) in ROTATIONS.iter().zip(&FACTORS) {
            let rotated = _mm512_shuffle_epi8(x, _mm512_broadcast_i32x4(load128(rotation)));
            let factors = _mm512_broadcast_i32x4(load128(factors));
            sum = _mm512_xor_si512(sum, _mm512_gf2p8mul_epi8(rotated, factors));
        }
        sum
    }
}
