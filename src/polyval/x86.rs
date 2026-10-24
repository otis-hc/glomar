//! POLYVAL with PCLMULQDQ, and VPCLMULQDQ on 256- and 512-bit registers
//! (Intel Intrinsics Guide; Intel SDM Vol. 2).
//!
//! Eight blocks at a time: block `j` times `H^(8-j)`, unreduced products
//! summed lane-wise, lanes folded, one reduction. The reduction is
//! [`super::soft::dot`]'s, with PCLMULQDQ doing the products by `Q`.

use super::soft::split;
use super::{Order, Powers};
use crate::aes::Block;
use crate::cpu;
use crate::simd::arch::{
    __m128i, __m256i, __m512i, _mm_clmulepi64_si128, _mm_set_epi8, _mm_set_epi64x,
    _mm_setzero_si128, _mm_shuffle_epi8, _mm_slli_si128, _mm_srli_si128, _mm_xor_si128,
    _mm256_broadcastsi128_si256, _mm256_castsi256_si128, _mm256_clmulepi64_epi128,
    _mm256_extracti128_si256, _mm256_setzero_si256, _mm256_shuffle_epi8, _mm256_xor_si256,
    _mm256_zextsi128_si256, _mm512_broadcast_i32x4, _mm512_castsi512_si256,
    _mm512_clmulepi64_epi128, _mm512_extracti64x4_epi64, _mm512_setzero_si512, _mm512_shuffle_epi8,
    _mm512_xor_si512, _mm512_zextsi128_si512,
};
use crate::simd::{load128, load256, load512, store128};

/// Proof that PCLMULQDQ and SSSE3 are usable: every tier here implies them.
#[derive(Clone, Copy)]
pub(super) struct Pclmul(());

impl From<&cpu::Clmul> for Pclmul {
    fn from(_: &cpu::Clmul) -> Self {
        Self(())
    }
}

impl From<&cpu::Vpclmul256> for Pclmul {
    fn from(_: &cpu::Vpclmul256) -> Self {
        Self(())
    }
}

impl From<&cpu::Vpclmul512> for Pclmul {
    fn from(_: &cpu::Vpclmul512) -> Self {
        Self(())
    }
}

/// Proof that a wide tier is usable, made from its token.
macro_rules! proof {
    ($name:ident, $token:ty) => {
        #[derive(Clone, Copy)]
        pub(super) struct $name(());

        impl From<&$token> for $name {
            fn from(_: &$token) -> Self {
                Self(())
            }
        }
    };
}

proof!(Vpclmul256, cpu::Vpclmul256);
proof!(Vpclmul512, cpu::Vpclmul512);

pub(super) fn powers(_: Pclmul, h: u128) -> Powers {
    #[allow(unsafe_code, reason = "calls a PCLMULQDQ function")]
    // SAFETY: `Pclmul` proves PCLMULQDQ and SSSE3 are available.
    unsafe {
        powers_of(h)
    }
}

pub(super) fn update128(
    _: Pclmul,
    powers: &Powers,
    acc: u128,
    blocks: &[Block],
    order: Order,
) -> u128 {
    #[allow(unsafe_code, reason = "calls a PCLMULQDQ function")]
    // SAFETY: `Pclmul` proves PCLMULQDQ and SSSE3 are available.
    unsafe {
        update_clmul(powers, acc, blocks, order)
    }
}

pub(super) fn update256(
    _: Vpclmul256,
    powers: &Powers,
    acc: u128,
    blocks: &[Block],
    order: Order,
) -> u128 {
    #[allow(unsafe_code, reason = "calls a VPCLMULQDQ function")]
    // SAFETY: the token proves PCLMULQDQ, AVX2 and VPCLMULQDQ are available.
    unsafe {
        update_vpclmul256(powers, acc, blocks, order)
    }
}

pub(super) fn update512(
    _: Vpclmul512,
    powers: &Powers,
    acc: u128,
    blocks: &[Block],
    order: Order,
) -> u128 {
    #[allow(unsafe_code, reason = "calls a VPCLMULQDQ function")]
    // SAFETY: the token proves PCLMULQDQ, AVX-512 F/BW and VPCLMULQDQ are available.
    unsafe {
        update_vpclmul512(powers, acc, blocks, order)
    }
}

#[target_feature(enable = "pclmulqdq,ssse3")]
fn update_clmul(powers: &Powers, acc: u128, blocks: &[Block], order: Order) -> u128 {
    let (acc, rest) = bulk128(powers, acc, blocks, order);
    tail(powers, acc, rest, order)
}

#[target_feature(enable = "pclmulqdq,avx2,vpclmulqdq")]
fn update_vpclmul256(powers: &Powers, acc: u128, blocks: &[Block], order: Order) -> u128 {
    let (acc, rest) = bulk256(powers, acc, blocks, order);
    tail(powers, acc, rest, order)
}

#[target_feature(enable = "pclmulqdq,avx512f,avx512bw,vpclmulqdq")]
fn update_vpclmul512(powers: &Powers, acc: u128, blocks: &[Block], order: Order) -> u128 {
    let (acc, rest) = bulk512(powers, acc, blocks, order);
    tail(powers, acc, rest, order)
}

#[target_feature(enable = "sse2")]
fn to_vector(x: u128) -> __m128i {
    let (lo, hi) = split(x);
    _mm_set_epi64x(hi.cast_signed(), lo.cast_signed())
}

#[target_feature(enable = "sse2")]
fn from_vector(v: __m128i) -> u128 {
    u128::from_le_bytes(store128(v))
}

/// PSHUFB control that reverses the bytes of a 128-bit lane.
#[target_feature(enable = "sse2")]
fn reverse_mask() -> __m128i {
    _mm_set_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15)
}

/// The 256-bit product as `(low, high)` halves.
#[target_feature(enable = "pclmulqdq")]
fn mul(a: __m128i, b: __m128i) -> (__m128i, __m128i) {
    let lo = _mm_clmulepi64_si128::<0x00>(a, b);
    let hi = _mm_clmulepi64_si128::<0x11>(a, b);
    let mid = _mm_xor_si128(
        _mm_clmulepi64_si128::<0x01>(a, b),
        _mm_clmulepi64_si128::<0x10>(a, b),
    );
    (
        _mm_xor_si128(lo, _mm_slli_si128::<8>(mid)),
        _mm_xor_si128(hi, _mm_srli_si128::<8>(mid)),
    )
}

/// `[v3:v2:v1:v0] x^-128`: with `v0 Q = [A1:A0]` and then `v1 Q = [B1:B0]`
/// (`v1` after `v1 ^= A0`), the result is `[v3 ^ v1 ^ B1 : v2 ^ v0 ^ A1 ^ B0]`.
#[target_feature(enable = "pclmulqdq")]
fn reduce(lo: __m128i, hi: __m128i) -> __m128i {
    let q = _mm_set_epi64x(0, 0xc200_0000_0000_0000_u64.cast_signed());
    let a = _mm_clmulepi64_si128::<0x00>(lo, q);
    let lo = _mm_xor_si128(lo, _mm_slli_si128::<8>(a));
    let b = _mm_clmulepi64_si128::<0x01>(lo, q);
    _mm_xor_si128(
        _mm_xor_si128(hi, lo),
        _mm_xor_si128(_mm_srli_si128::<8>(a), b),
    )
}

#[target_feature(enable = "pclmulqdq")]
fn dot(a: __m128i, b: __m128i) -> __m128i {
    let (lo, hi) = mul(a, b);
    reduce(lo, hi)
}

#[target_feature(enable = "pclmulqdq")]
fn powers_of(h: u128) -> Powers {
    let h = to_vector(h);
    let mut power = h;
    let mut powers = [0; 8];
    for p in &mut powers {
        *p = from_vector(power);
        power = dot(power, h);
    }
    powers
}

#[target_feature(enable = "pclmulqdq,ssse3")]
fn tail(powers: &Powers, acc: u128, blocks: &[Block], order: Order) -> u128 {
    let [h, ..] = *powers;
    let h = to_vector(h);
    let mut acc = to_vector(acc);
    for block in blocks {
        let mut x = load128(block);
        if order == Order::Ghash {
            x = _mm_shuffle_epi8(x, reverse_mask());
        }
        acc = dot(_mm_xor_si128(acc, x), h);
    }
    from_vector(acc)
}

const fn identity(v: __m128i) -> __m128i {
    v
}

#[target_feature(enable = "sse2")]
fn load1(blocks: &[Block; 1]) -> __m128i {
    let [block] = blocks;
    load128(block)
}

#[target_feature(enable = "avx2")]
fn fold256(v: __m256i) -> __m128i {
    _mm_xor_si128(_mm256_castsi256_si128(v), _mm256_extracti128_si256::<1>(v))
}

#[target_feature(enable = "avx512f,avx2")]
fn fold512(v: __m512i) -> __m128i {
    fold256(_mm256_xor_si256(
        _mm512_castsi512_si256(v),
        _mm512_extracti64x4_epi64::<1>(v),
    ))
}

/// Defines a function that absorbs whole groups of eight blocks in
/// `$lanes`-block registers, returning the accumulator and the blocks left.
macro_rules! bulk {
    (
        $name:ident, $features:literal, $vec:ty, $lanes:literal, $registers:literal, $load:ident, $zero:ident,
        $broadcast:ident, $zext:ident, $fold:ident, $xor:ident, $clmul:ident, $shuffle:ident
    ) => {
        #[target_feature(enable = $features)]
        fn $name<'a>(
            powers: &Powers,
            acc: u128,
            blocks: &'a [Block],
            order: Order,
        ) -> (u128, &'a [Block]) {
            // Block j of each eight is multiplied by H^(8-j).
            let mut table = [[0; 16]; 8];
            for (t, p) in table.iter_mut().zip(powers.iter().rev()) {
                *t = p.to_le_bytes();
            }
            let mut keys = [$zero(); $registers];
            for (k, t) in keys.iter_mut().zip(table.as_chunks::<$lanes>().0) {
                *k = $load(t);
            }
            let reverse = $broadcast(reverse_mask());

            let mut acc = to_vector(acc);
            let (eights, rest) = blocks.as_chunks::<8>();
            for eight in eights {
                let (mut lo, mut mid, mut hi) = ($zero(), $zero(), $zero());
                let mut carry = $zext(acc);
                for (group, &key) in eight.as_chunks::<$lanes>().0.iter().zip(&keys) {
                    let mut x = $load(group);
                    if order == Order::Ghash {
                        x = $shuffle(x, reverse);
                    }
                    x = $xor(x, carry);
                    carry = $zero();
                    lo = $xor(lo, $clmul::<0x00>(x, key));
                    hi = $xor(hi, $clmul::<0x11>(x, key));
                    mid = $xor(mid, $xor($clmul::<0x01>(x, key), $clmul::<0x10>(x, key)));
                }
                let (lo, mid, hi) = ($fold(lo), $fold(mid), $fold(hi));
                acc = reduce(
                    _mm_xor_si128(lo, _mm_slli_si128::<8>(mid)),
                    _mm_xor_si128(hi, _mm_srli_si128::<8>(mid)),
                );
            }
            (from_vector(acc), rest)
        }
    };
}

bulk!(
    bulk128,
    "pclmulqdq,ssse3",
    __m128i,
    1,
    8,
    load1,
    _mm_setzero_si128,
    identity,
    identity,
    identity,
    _mm_xor_si128,
    _mm_clmulepi64_si128,
    _mm_shuffle_epi8
);
bulk!(
    bulk256,
    "pclmulqdq,avx2,vpclmulqdq",
    __m256i,
    2,
    4,
    load256,
    _mm256_setzero_si256,
    _mm256_broadcastsi128_si256,
    _mm256_zextsi128_si256,
    fold256,
    _mm256_xor_si256,
    _mm256_clmulepi64_epi128,
    _mm256_shuffle_epi8
);
bulk!(
    bulk512,
    "pclmulqdq,avx512f,avx512bw,vpclmulqdq",
    __m512i,
    4,
    2,
    load512,
    _mm512_setzero_si512,
    _mm512_broadcast_i32x4,
    _mm512_zextsi128_si512,
    fold512,
    _mm512_xor_si512,
    _mm512_clmulepi64_epi128,
    _mm512_shuffle_epi8
);
