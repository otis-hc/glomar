//! POLYVAL with PMULL (Arm ARM, A64): [`super::soft`]'s Karatsuba product
//! and Montgomery reduction, with PMULL doing each 64x64 carry-less
//! product.

use super::Order;
use super::soft::{dot_with, split};
use crate::block::Block;
use crate::platform::cpu;
use core::arch::aarch64::vmull_p64;

/// Proof that PMULL is usable.
#[derive(Clone, Copy)]
pub(crate) struct Pmull(());

impl From<&cpu::Pmull> for Pmull {
    fn from(_: &cpu::Pmull) -> Self {
        Self(())
    }
}

pub(super) fn update(_: Pmull, h: u128, acc: u128, blocks: &[Block], order: Order) -> u128 {
    #[allow(unsafe_code, reason = "calls a PMULL function")]
    // SAFETY: the token proves PMULL (the `aes` feature) is available.
    unsafe {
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
