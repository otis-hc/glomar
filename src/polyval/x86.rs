//! POLYVAL with PCLMULQDQ, and VPCLMULQDQ on 256- and 512-bit registers
//! (Intel Intrinsics Guide; Intel SDM Vol. 2).
//!
//! Eight registers at a time, `n` = 8, 16 or 32 blocks: block `j` times
//! `H^(n-j)`, unreduced products summed lane-wise, lanes folded, one
//! reduction. The reduction is [`super::soft::dot`]'s, with PCLMULQDQ doing
//! the products by `Q`. Wider tiers finish on the narrower kernels.

use super::Order;
use super::soft::split;
use crate::block::Block;
use crate::platform::cpu;
use crate::platform::simd::arch::{
    __m128i, __m256i, __m512i, _mm_clmulepi64_si128, _mm_set_epi8, _mm_set_epi64x,
    _mm_setzero_si128, _mm_shuffle_epi8, _mm_slli_si128, _mm_srli_si128, _mm_xor_si128,
    _mm256_broadcastsi128_si256, _mm256_castsi256_si128, _mm256_clmulepi64_epi128,
    _mm256_extracti128_si256, _mm256_setzero_si256, _mm256_shuffle_epi8, _mm256_xor_si256,
    _mm256_zextsi128_si256, _mm512_broadcast_i32x4, _mm512_castsi512_si256,
    _mm512_clmulepi64_epi128, _mm512_extracti64x4_epi64, _mm512_setzero_si512, _mm512_shuffle_epi8,
    _mm512_xor_si512, _mm512_zextsi128_si512,
};
use crate::platform::simd::{load128, load256, load512, store128};
use crate::platform::zeroize::overwrite;

/// Proof that PCLMULQDQ and SSSE3 are usable: every tier here implies them.
#[derive(Clone, Copy)]
pub(crate) struct Pclmul(());

/// Proof that VPCLMULQDQ on 256-bit registers (with AVX2) is usable.
#[derive(Clone, Copy)]
pub(crate) struct Vpclmul256(());

/// Proof that VPCLMULQDQ on 512-bit registers (with AVX-512 F/BW) is usable.
#[derive(Clone, Copy)]
pub(crate) struct Vpclmul512(());

impl From<&cpu::Clmul> for Pclmul {
    fn from(_: &cpu::Clmul) -> Self {
        Self(())
    }
}

impl From<&cpu::Vpclmul256> for Vpclmul256 {
    fn from(_: &cpu::Vpclmul256) -> Self {
        Self(())
    }
}

impl From<&cpu::Vpclmul512> for Vpclmul512 {
    fn from(_: &cpu::Vpclmul512) -> Self {
        Self(())
    }
}

/// Its features include PCLMULQDQ and SSSE3.
impl From<Vpclmul256> for Pclmul {
    fn from(_: Vpclmul256) -> Self {
        Self(())
    }
}

/// AVX-512 F implies AVX2.
impl From<Vpclmul512> for Vpclmul256 {
    fn from(_: Vpclmul512) -> Self {
        Self(())
    }
}

/// `H^1..=H^n`, then zeros up to `N`.
pub(super) fn powers<const N: usize>(_: Pclmul, h: u128, n: usize) -> [u128; N] {
    #[allow(unsafe_code, reason = "calls a PCLMULQDQ function")]
    // SAFETY: `Pclmul` proves PCLMULQDQ and SSSE3 are available.
    unsafe {
        powers_of(h, n)
    }
}

/// `powers` are `H^1..=H^n`; whole groups of eight need `n = 8`.
pub(super) fn update128(
    _: Pclmul,
    powers: &[u128],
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
    powers: &[u128; 16],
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
    powers: &[u128; 32],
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
fn update_clmul(powers: &[u128], acc: u128, blocks: &[Block], order: Order) -> u128 {
    let (acc, rest) = powers
        .first_chunk::<8>()
        .map_or((acc, blocks), |eight| bulk128(eight, acc, blocks, order));
    tail(powers, acc, rest, order)
}

#[target_feature(enable = "pclmulqdq,avx2,vpclmulqdq")]
fn update_vpclmul256(powers: &[u128; 16], acc: u128, blocks: &[Block], order: Order) -> u128 {
    let (acc, rest) = bulk256(powers, acc, blocks, order);
    update_clmul(first8(powers), acc, rest, order)
}

#[target_feature(enable = "pclmulqdq,avx512f,avx512bw,vpclmulqdq")]
fn update_vpclmul512(powers: &[u128; 32], acc: u128, blocks: &[Block], order: Order) -> u128 {
    let (acc, rest) = bulk512(powers, acc, blocks, order);
    update_vpclmul256(powers.first_chunk().unwrap_or(&[0; 16]), acc, rest, order)
}

fn first8<const N: usize>(powers: &[u128; N]) -> &[u128; 8] {
    powers.first_chunk().unwrap_or(&[0; 8])
}

#[target_feature(enable = "sse2")]
pub(crate) fn to_vector(x: u128) -> __m128i {
    let (lo, hi) = split(x);
    _mm_set_epi64x(hi.cast_signed(), lo.cast_signed())
}

#[target_feature(enable = "sse2")]
pub(crate) fn from_vector(v: __m128i) -> u128 {
    u128::from_le_bytes(store128(v))
}

/// PSHUFB control that reverses the bytes of a 128-bit lane.
#[target_feature(enable = "sse2")]
pub(crate) fn reverse_mask() -> __m128i {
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
pub(crate) fn reduce(lo: __m128i, hi: __m128i) -> __m128i {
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

/// `H^k = dot(H^half, H^(k-half))`: a chain of `log2 n` products, not `n`.
#[target_feature(enable = "pclmulqdq")]
fn powers_of<const N: usize>(h: u128, n: usize) -> [u128; N] {
    let mut powers = [_mm_setzero_si128(); N];
    for k in 0..n.min(N) {
        let (done, todo) = powers.split_at_mut(k);
        let half = k.wrapping_add(1) >> 1;
        let power = match (
            done.get(half.wrapping_sub(1)),
            done.get(k.wrapping_sub(half)),
        ) {
            (Some(&a), Some(&b)) => dot(a, b),
            _ => to_vector(h),
        };
        if let Some(p) = todo.first_mut() {
            *p = power;
        }
    }
    let out = powers.map(|p| from_vector(p));
    overwrite(&mut powers, [_mm_setzero_si128(); N]);
    out
}

/// Chunks of up to `powers.len()` blocks, block `j` of `k` times
/// `H^(k-j)`, one reduction per chunk.
#[target_feature(enable = "pclmulqdq,ssse3")]
fn tail(powers: &[u128], acc: u128, blocks: &[Block], order: Order) -> u128 {
    let mut acc = to_vector(acc);
    for chunk in blocks.chunks(powers.len().max(1)) {
        let used = powers.get(..chunk.len()).unwrap_or_default();
        let (mut lo, mut hi) = (_mm_setzero_si128(), _mm_setzero_si128());
        let mut carry = acc;
        for (block, &power) in chunk.iter().zip(used.iter().rev()) {
            let mut x = load128(block);
            if order == Order::Ghash {
                x = _mm_shuffle_epi8(x, reverse_mask());
            }
            let (l, h) = mul(_mm_xor_si128(x, carry), to_vector(power));
            carry = _mm_setzero_si128();
            lo = _mm_xor_si128(lo, l);
            hi = _mm_xor_si128(hi, h);
        }
        acc = reduce(lo, hi);
    }
    from_vector(acc)
}

pub(crate) const fn identity(v: __m128i) -> __m128i {
    v
}

#[target_feature(enable = "sse2")]
fn load1(blocks: &[Block; 1]) -> __m128i {
    let [block] = blocks;
    load128(block)
}

#[target_feature(enable = "avx2")]
pub(crate) fn fold256(v: __m256i) -> __m128i {
    _mm_xor_si128(_mm256_castsi256_si128(v), _mm256_extracti128_si256::<1>(v))
}

#[target_feature(enable = "avx512f,avx2")]
pub(crate) fn fold512(v: __m512i) -> __m128i {
    fold256(_mm256_xor_si256(
        _mm512_castsi512_si256(v),
        _mm512_extracti64x4_epi64::<1>(v),
    ))
}

/// Defines a function that absorbs whole groups of `$group` blocks, eight
/// registers of `$lanes`, returning the accumulator and the blocks left.
macro_rules! bulk {
    (
        $name:ident, $features:literal, $vec:ty, $lanes:literal, $group:literal, $load:ident, $zero:ident,
        $broadcast:ident, $zext:ident, $fold:ident, $xor:ident, $clmul:ident, $shuffle:ident
    ) => {
        #[target_feature(enable = $features)]
        fn $name<'a>(
            powers: &[u128; $group],
            acc: u128,
            blocks: &'a [Block],
            order: Order,
        ) -> (u128, &'a [Block]) {
            let (groups, rest) = blocks.as_chunks::<$group>();
            if groups.is_empty() {
                return (acc, rest);
            }
            // Block j of each group is multiplied by H^($group - j).
            let mut table = [[0; 16]; $group];
            for (t, p) in table.iter_mut().zip(powers.iter().rev()) {
                *t = p.to_le_bytes();
            }
            let mut keys = [$zero(); 8];
            for (k, t) in keys.iter_mut().zip(table.as_chunks::<$lanes>().0) {
                *k = $load(t);
            }
            overwrite(&mut table, [[0; 16]; $group]);
            let reverse = $broadcast(reverse_mask());

            let mut acc = to_vector(acc);
            for group in groups {
                let (mut lo, mut mid, mut hi) = ($zero(), $zero(), $zero());
                let mut carry = $zext(acc);
                for (registers, &key) in group.as_chunks::<$lanes>().0.iter().zip(&keys) {
                    let mut x = $load(registers);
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
            overwrite(&mut keys, [$zero(); 8]);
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
    16,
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
    32,
    load512,
    _mm512_setzero_si512,
    _mm512_broadcast_i32x4,
    _mm512_zextsi128_si512,
    fold512,
    _mm512_xor_si512,
    _mm512_clmulepi64_epi128,
    _mm512_shuffle_epi8
);
