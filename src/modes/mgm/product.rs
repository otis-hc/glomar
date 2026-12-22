//! `Σ H_i ⊗ B_i` in MGM's fields (RFC 9058 §3), blocks read as big-endian
//! polynomials: modulo `x^128 + x^7 + x^2 + x + 1`, or for 64-bit blocks
//! `x^64 + x^4 + x^3 + x + 1`.

use crate::block::Block;
use crate::platform::cpu::ClmulTier;
use crate::polyval::soft::{clmul, join, split};

#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_feature = "neon"
))]
mod aarch64;
#[cfg(target_feature = "sse2")]
mod x86;

/// Adds the products to `[low, high]`.
pub(super) fn sum128(tier: ClmulTier, sum: [u128; 2], h: &[Block], b: &[Block]) -> [u128; 2] {
    match tier {
        #[cfg(target_feature = "sse2")]
        ClmulTier::Vpclmul512(t) => x86::sum128(t, sum, h, b),
        #[cfg(target_feature = "sse2")]
        ClmulTier::Vpclmul256(t) => x86::sum128(t, sum, h, b),
        #[cfg(target_feature = "sse2")]
        ClmulTier::Clmul(t) => x86::sum128(t, sum, h, b),
        #[cfg(all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon"
        ))]
        ClmulTier::Pmull(t) => aarch64::sum128(t, sum, h, b),
        ClmulTier::SoftClmul(_) => sum128_with(sum, h, b, clmul),
    }
}

pub(super) fn sum64(tier: ClmulTier, sum: u128, h: &[[u8; 8]], b: &[[u8; 8]]) -> u128 {
    match tier {
        #[cfg(target_feature = "sse2")]
        ClmulTier::Vpclmul512(t) => x86::sum64(t, sum, h, b),
        #[cfg(target_feature = "sse2")]
        ClmulTier::Vpclmul256(t) => x86::sum64(t, sum, h, b),
        #[cfg(target_feature = "sse2")]
        ClmulTier::Clmul(t) => x86::sum64(t, sum, h, b),
        #[cfg(all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon"
        ))]
        ClmulTier::Pmull(t) => aarch64::sum64(t, sum, h, b),
        ClmulTier::SoftClmul(_) => sum64_with(sum, h, b, clmul),
    }
}

/// [`sum128`] by Karatsuba, with `clmul` for the 64x64-bit products.
#[inline]
fn sum128_with(
    sum: [u128; 2],
    h: &[Block],
    b: &[Block],
    clmul: impl Fn(u64, u64) -> (u64, u64),
) -> [u128; 2] {
    let product = |x, y| {
        let (low, high) = clmul(x, y);
        join(low, high)
    };
    let [mut low, mut high] = sum;
    let mut middle = 0;
    for (h, b) in h.iter().zip(b) {
        let (h0, h1) = split(u128::from_be_bytes(*h));
        let (b0, b1) = split(u128::from_be_bytes(*b));
        let (l, u) = (product(h0, b0), product(h1, b1));
        low ^= l;
        high ^= u;
        middle ^= product(h0 ^ h1, b0 ^ b1) ^ l ^ u;
    }
    [low ^ middle << 64, high ^ middle >> 64]
}

/// [`sum64`], with `clmul` for the products.
#[inline]
fn sum64_with(
    sum: u128,
    h: &[[u8; 8]],
    b: &[[u8; 8]],
    clmul: impl Fn(u64, u64) -> (u64, u64),
) -> u128 {
    h.iter().zip(b).fold(sum, |sum, (h, b)| {
        let (low, high) = clmul(u64::from_be_bytes(*h), u64::from_be_bytes(*b));
        sum ^ join(low, high)
    })
}

/// `[low, high]` mod `x^128 + x^7 + x^2 + x + 1`.
pub(super) const fn reduce128([low, high]: [u128; 2]) -> u128 {
    // What the shifts of `high` push past `x^127`, below `x^7`.
    let over = high >> 127 ^ high >> 126 ^ high >> 121;
    let high = high ^ over;
    low ^ high ^ high << 1 ^ high << 2 ^ high << 7
}

/// `sum` mod `x^64 + x^4 + x^3 + x + 1`.
pub(super) const fn reduce64(sum: u128) -> u64 {
    let (low, high) = split(sum);
    let over = high >> 63 ^ high >> 61 ^ high >> 60;
    let high = high ^ over;
    low ^ high ^ high << 1 ^ high << 3 ^ high << 4
}
