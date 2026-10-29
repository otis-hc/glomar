//! POLYVAL with PMULL (Arm ARM, A64): [`super::soft`]'s Karatsuba product
//! and Montgomery reduction, with PMULL doing each 64x64 carry-less
//! product.

use super::Order;
use super::soft::{dot_with, split};
use crate::block::Block;
use crate::platform::cpu;
use core::arch::aarch64::vmull_p64;

cpu::kernel! { Pmull =>
    pub(super) fn update(h: u128, acc: u128, blocks: &[Block], order: Order) -> u128 {
        update_pmull(h, acc, blocks, order)
    }
}

#[target_feature(enable = "aes")]
fn update_pmull(h: u128, mut acc: u128, blocks: &[Block], order: Order) -> u128 {
    for block in blocks {
        acc = dot_with(acc ^ super::element(block, order), h, |x, y| {
            split(vmull_p64(x, y))
        });
    }
    acc
}
