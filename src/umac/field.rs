//! UMAC's three primes on fiat-crypto's verified Montgomery arithmetic, on
//! plain integers below each prime.
//!
//! fiat's `mul(a, b)` is `a b / R mod p`, so a key kept as `k R mod p`
//! (`key36`, `key64`, `key128`) multiplies a plain integer by `k`: a Horner
//! step is one `mul` and one `add`, with no conversion. Every argument must
//! be below its prime, fiat's precondition, and every result is.

use super::{join, split};
use crate::fiat::umac_p36::{
    fiat_umac_p36_add, fiat_umac_p36_montgomery_domain_field_element as Fe36, fiat_umac_p36_mul,
    fiat_umac_p36_non_montgomery_domain_field_element as Int36, fiat_umac_p36_to_montgomery,
};
use crate::fiat::umac_p64::{
    fiat_umac_p64_add, fiat_umac_p64_montgomery_domain_field_element as Fe64, fiat_umac_p64_mul,
    fiat_umac_p64_non_montgomery_domain_field_element as Int64, fiat_umac_p64_to_montgomery,
};
use crate::fiat::umac_p128::{
    fiat_umac_p128_add, fiat_umac_p128_montgomery_domain_field_element as Fe128,
    fiat_umac_p128_mul, fiat_umac_p128_non_montgomery_domain_field_element as Int128,
    fiat_umac_p128_to_montgomery,
};

/// `k y + m mod 2^36 - 5`.
// Out of line, so fiat's selects stay out of the caller's loops: LLVM turns
// them into branches there, or vectorises them into VBLENDVPD.
#[inline(never)]
pub(super) const fn mul_add36(key: u64, y: u64, m: u64) -> u64 {
    let mut ky = Fe36([0]);
    fiat_umac_p36_mul(&mut ky, &Fe36([key]), &Fe36([y]));
    let mut out = Fe36([0]);
    fiat_umac_p36_add(&mut out, &ky, &Fe36([m]));
    let Fe36([out]) = out;
    out
}

/// `k R mod 2^36 - 5` for any 64-bit `k`, as `2^32 hi + lo`.
// Out of line, as `mul_add36` is.
#[inline(never)]
pub(super) fn key36(k: u64) -> u64 {
    let to_montgomery = |x| {
        let mut out = Fe36([0]);
        fiat_umac_p36_to_montgomery(&mut out, &Int36([x]));
        let Fe36([out]) = out;
        out
    };
    to_montgomery(mul_add36(to_montgomery(1 << 32), k >> 32, k & 0xffff_ffff))
}

/// `k y + m mod 2^64 - 59`.
pub(super) const fn mul_add64(key: u64, y: u64, m: u64) -> u64 {
    let mut ky = Fe64([0]);
    fiat_umac_p64_mul(&mut ky, &Fe64([key]), &Fe64([y]));
    let mut out = Fe64([0]);
    fiat_umac_p64_add(&mut out, &ky, &Fe64([m]));
    let Fe64([out]) = out;
    out
}

/// `k R mod 2^64 - 59`.
pub(super) const fn key64(k: u64) -> u64 {
    let mut out = Fe64([0]);
    fiat_umac_p64_to_montgomery(&mut out, &Int64([k]));
    let Fe64([out]) = out;
    out
}

fn limbs(x: u128) -> [u64; 2] {
    split(x).into()
}

/// `k y + m mod 2^128 - 159`.
pub(super) fn mul_add128(key: u128, y: u128, m: u128) -> u128 {
    let mut ky = Fe128([0; 2]);
    fiat_umac_p128_mul(&mut ky, &Fe128(limbs(key)), &Fe128(limbs(y)));
    let mut out = Fe128([0; 2]);
    fiat_umac_p128_add(&mut out, &ky, &Fe128(limbs(m)));
    let Fe128([low, high]) = out;
    join(high, low)
}

/// `k R mod 2^128 - 159`.
pub(super) fn key128(k: u128) -> u128 {
    let mut out = Fe128([0; 2]);
    fiat_umac_p128_to_montgomery(&mut out, &Int128(limbs(k)));
    let Fe128([low, high]) = out;
    join(high, low)
}
