//! POLYVAL's product with integer multiplications.
//!
//! Carry-less 64x64 products come from ordinary ones on operands split into
//! four interleaved bit sets, so carries land only in masked-off bits
//! (Pornin, `BearSSL` `ghash_ctmul64`). On 32-bit targets a 64-bit multiply
//! becomes several 32x32->64 ones (`UMULL`), which some cores (e.g. Cortex-M3)
//! run in variable time, so there only 32x32->32 multiplies are used
//! (`ghash_ctmul32`). WebAssembly keeps the 64-bit form: it gives no timing
//! guarantee, and engines run `i64.mul` natively on 64-bit hosts. Integer
//! multiplication is constant time on the CPUs `SECURITY.md` covers.

use super::{Order, element};
use crate::block::Block;

pub(super) fn update(h: u128, mut acc: u128, blocks: &[Block], order: Order) -> u128 {
    for block in blocks {
        acc = dot(acc ^ element(block, order), h);
    }
    acc
}

/// The low 64 bits of the carry-less product of `x` and `y`. Each output bit
/// sums at most 16 partial products; only bit 60 can reach 16, and its carry
/// leaves the low half.
#[cfg(any(test, target_family = "wasm", not(target_pointer_width = "32")))]
const fn bmul64(x: u64, y: u64) -> u64 {
    const M0: u64 = 0x1111_1111_1111_1111;
    const M1: u64 = M0 << 1;
    const M2: u64 = M0 << 2;
    const M3: u64 = M0 << 3;
    let (x0, x1, x2, x3) = (x & M0, x & M1, x & M2, x & M3);
    let (y0, y1, y2, y3) = (y & M0, y & M1, y & M2, y & M3);
    let z0 = x0.wrapping_mul(y0) ^ x1.wrapping_mul(y3) ^ x2.wrapping_mul(y2) ^ x3.wrapping_mul(y1);
    let z1 = x0.wrapping_mul(y1) ^ x1.wrapping_mul(y0) ^ x2.wrapping_mul(y3) ^ x3.wrapping_mul(y2);
    let z2 = x0.wrapping_mul(y2) ^ x1.wrapping_mul(y1) ^ x2.wrapping_mul(y0) ^ x3.wrapping_mul(y3);
    let z3 = x0.wrapping_mul(y3) ^ x1.wrapping_mul(y2) ^ x2.wrapping_mul(y1) ^ x3.wrapping_mul(y0);
    (z0 & M0) | (z1 & M1) | (z2 & M2) | (z3 & M3)
}

/// The full 127-bit carry-less product as `(low, high)`: the high half is
/// the low half of the bit-reversed product, reversed and shifted.
#[cfg(any(target_family = "wasm", not(target_pointer_width = "32")))]
pub(crate) const fn clmul(x: u64, y: u64) -> (u64, u64) {
    let high = bmul64(x.reverse_bits(), y.reverse_bits()).reverse_bits() >> 1;
    (bmul64(x, y), high)
}

#[cfg(all(not(target_family = "wasm"), target_pointer_width = "32"))]
pub(crate) use clmul_ctmul32 as clmul;

/// [`bmul64`] on 32-bit words: each output bit sums at most 8 partial
/// products, below the 4-bit spacing of the masks.
#[cfg(any(test, all(not(target_family = "wasm"), target_pointer_width = "32")))]
const fn bmul32(x: u32, y: u32) -> u32 {
    const M0: u32 = 0x1111_1111;
    const M1: u32 = M0 << 1;
    const M2: u32 = M0 << 2;
    const M3: u32 = M0 << 3;
    let (x0, x1, x2, x3) = (x & M0, x & M1, x & M2, x & M3);
    let (y0, y1, y2, y3) = (y & M0, y & M1, y & M2, y & M3);
    let z0 = x0.wrapping_mul(y0) ^ x1.wrapping_mul(y3) ^ x2.wrapping_mul(y2) ^ x3.wrapping_mul(y1);
    let z1 = x0.wrapping_mul(y1) ^ x1.wrapping_mul(y0) ^ x2.wrapping_mul(y3) ^ x3.wrapping_mul(y2);
    let z2 = x0.wrapping_mul(y2) ^ x1.wrapping_mul(y1) ^ x2.wrapping_mul(y0) ^ x3.wrapping_mul(y3);
    let z3 = x0.wrapping_mul(y3) ^ x1.wrapping_mul(y2) ^ x2.wrapping_mul(y1) ^ x3.wrapping_mul(y0);
    (z0 & M0) | (z1 & M1) | (z2 & M2) | (z3 & M3)
}

/// The 63-bit carry-less product of two 32-bit words, as one `u64`.
#[cfg(any(test, all(not(target_family = "wasm"), target_pointer_width = "32")))]
fn clmul32(x: u32, y: u32) -> u64 {
    let high = bmul32(x.reverse_bits(), y.reverse_bits()).reverse_bits() >> 1;
    u64::from(high) << 32 | u64::from(bmul32(x, y))
}

/// `(low, high)` 32-bit halves.
#[cfg(any(test, all(not(target_family = "wasm"), target_pointer_width = "32")))]
const fn halves(x: u64) -> (u32, u32) {
    match x.to_le_bytes().as_chunks::<4>().0 {
        [lo, hi] => (u32::from_le_bytes(*lo), u32::from_le_bytes(*hi)),
        _ => (0, 0),
    }
}

/// [`clmul`] from three [`clmul32`] products (Karatsuba).
#[cfg(any(test, all(not(target_family = "wasm"), target_pointer_width = "32")))]
pub(crate) fn clmul_ctmul32(x: u64, y: u64) -> (u64, u64) {
    let (x0, x1) = halves(x);
    let (y0, y1) = halves(y);
    let lo = clmul32(x0, y0);
    let hi = clmul32(x1, y1);
    let mid = clmul32(x0 ^ x1, y0 ^ y1) ^ lo ^ hi;
    (lo ^ mid << 32, hi ^ mid >> 32)
}

/// `dot(a, b) = a b x^-128` (RFC 8452 §3): a Karatsuba product, then a
/// Montgomery reduction that folds each low word `v` in as `v Q` with
/// `Q = x^63 + x^62 + x^57`, the top word of the modulus.
pub(super) fn dot(a: u128, b: u128) -> u128 {
    dot_with(a, b, clmul)
}

/// [`dot`] with `clmul` for the carry-less 64x64 products.
#[inline]
pub(super) fn dot_with(a: u128, b: u128, clmul: impl Fn(u64, u64) -> (u64, u64)) -> u128 {
    const Q: u64 = 0xc200_0000_0000_0000;
    let (a0, a1) = split(a);
    let (b0, b1) = split(b);
    let (lo0, lo1) = clmul(a0, b0);
    let (hi0, hi1) = clmul(a1, b1);
    let (mid0, mid1) = clmul(a0 ^ a1, b0 ^ b1);
    let (mid0, mid1) = (mid0 ^ lo0 ^ hi0, mid1 ^ lo1 ^ hi1);
    let (v0, v1, v2, v3) = (lo0, lo1 ^ mid0, hi0 ^ mid1, hi1);

    let (a0, a1) = clmul(v0, Q);
    let v1 = v1 ^ a0;
    let v2 = v2 ^ a1 ^ v0;
    let (b0, b1) = clmul(v1, Q);
    join(v2 ^ b0, v3 ^ b1 ^ v1)
}

pub(crate) const fn split(x: u128) -> (u64, u64) {
    match x.to_le_bytes().as_chunks::<8>().0 {
        [lo, hi] => (u64::from_le_bytes(*lo), u64::from_le_bytes(*hi)),
        _ => (0, 0),
    }
}

pub(crate) fn join(lo: u64, hi: u64) -> u128 {
    u128::from(hi) << 64 | u128::from(lo)
}

#[cfg(test)]
mod tests {
    #[test]
    fn ctmul32_matches_ctmul64() {
        for _ in 0..1000 {
            let (x, y): (u64, u64) = (rand::random(), rand::random());
            let high = super::bmul64(x.reverse_bits(), y.reverse_bits()).reverse_bits() >> 1;
            assert_eq!(super::clmul_ctmul32(x, y), (super::bmul64(x, y), high));
        }
    }
}
