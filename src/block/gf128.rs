//! Doubling in GF(2^128) mod `x^128 + x^7 + x^2 + x + 1`, where bit `i` of
//! the integer is the coefficient of `x^i`. CMAC, OCB and SIV read blocks
//! big-endian (SP 800-38B §6.1, RFC 7253 §2, RFC 5297 §2.3); XTS reads them
//! little-endian (IEEE 1619 §5.2). The arithmetic is the same.

use super::Block;
use crate::platform::ct::Choice;

/// `x · v`. The carry passes the barrier: `v` is a secret key or tweak, and
/// LLVM may turn a mask it knows is 0 or all ones into a branch.
pub(crate) fn double(v: u128) -> u128 {
    let [top, ..] = v.to_be_bytes();
    let carry = 0u128.wrapping_sub(u128::from(Choice::from_bit(top >> 7).bit()));
    (v << 1) ^ (0x87 & carry)
}

/// [`double`] on a big-endian block: `dbl` of SP 800-38B and RFC 5297.
pub(crate) fn dbl(block: Block) -> Block {
    double(u128::from_be_bytes(block)).to_be_bytes()
}
