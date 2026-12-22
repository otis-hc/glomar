//! PMULL (Arm ARM, A64).

use crate::block::Block;
use crate::platform::cpu;
use crate::polyval::soft::split;
use core::arch::aarch64::vmull_p64;

cpu::kernel! { Pmull =>
    pub(super) fn sum128(sum: [u128; 2], h: &[Block], b: &[Block]) -> [u128; 2] {
        sum128_pmull(sum, h, b)
    }
}

cpu::kernel! { Pmull =>
    pub(super) fn sum64(sum: u128, h: &[[u8; 8]], b: &[[u8; 8]]) -> u128 {
        sum64_pmull(sum, h, b)
    }
}

#[target_feature(enable = "aes")]
fn sum128_pmull(sum: [u128; 2], h: &[Block], b: &[Block]) -> [u128; 2] {
    super::sum128_with(sum, h, b, |x, y| split(vmull_p64(x, y)))
}

#[target_feature(enable = "aes")]
fn sum64_pmull(sum: u128, h: &[[u8; 8]], b: &[[u8; 8]]) -> u128 {
    super::sum64_with(sum, h, b, |x, y| split(vmull_p64(x, y)))
}
