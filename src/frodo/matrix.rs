//! `A`, four rows at a time, and its products with the secrets.

use super::{Expander, MAX_N, NBAR, Params, Rows, SEED_A_LEN};
use crate::aes::Aes;
use crate::block::BlockCipher;
use crate::keccak::parallel::Sponge;
use crate::keccak::sponge::{RATE_128, SHAKE_SUFFIX};
use crate::platform::array::copy;
use crate::platform::cpu::FrodoTier;

pub(super) const BLOCK_ROWS: usize = 4;
/// Rows of `A` (or of `B'`), little-endian 16-bit coefficients.
pub(super) type Block = [[u8; 2 * MAX_N]; BLOCK_ROWS];

pub(super) const fn empty_block() -> Block {
    [[0; 2 * MAX_N]; BLOCK_ROWS]
}

/// Calls `f` on each block of `A`'s rows in turn, expanded from `seed_a`:
/// `A[i][j..j + 8]` is AES-128 of `i || j || 0` (16-bit little-endian), or
/// row `i` SHAKE128 of `i || seed_A`, four rows at once.
pub(super) fn for_each_block(params: &Params, seed_a: &[u8], mut f: impl FnMut(&Block)) {
    let n = params.n;
    let row_len = n.wrapping_mul(2);
    let mut block = empty_block();
    let starts = (0..n).step_by(BLOCK_ROWS);
    match params.expander {
        Expander::Aes => {
            let Some(aes) = Aes::new(seed_a) else {
                return;
            };
            for first in starts {
                for (i, row) in (first..first.wrapping_add(BLOCK_ROWS)).zip(&mut block) {
                    let index = u128::from(u16::try_from(i).unwrap_or(0));
                    let blocks = row.get_mut(..row_len).unwrap_or_default();
                    let blocks = blocks.as_chunks_mut::<16>().0;
                    for (j, b) in (0..u16::MAX).step_by(NBAR).zip(blocks.iter_mut()) {
                        *b = (index | u128::from(j) << 16).to_le_bytes();
                    }
                    aes.encrypt_blocks(blocks);
                }
                f(&block);
            }
        }
        Expander::Shake => {
            for first in starts {
                let inputs: [[u8; 2 + SEED_A_LEN]; BLOCK_ROWS] = core::array::from_fn(|r| {
                    let mut input = [0; 2 + SEED_A_LEN];
                    let i = u16::try_from(first.wrapping_add(r)).unwrap_or(0);
                    let (index, seed) = input.split_at_mut(2);
                    copy(index, &i.to_le_bytes());
                    copy(seed, seed_a);
                    input
                });
                let mut sponge = Sponge::<BLOCK_ROWS, RATE_128>::new();
                sponge.update(inputs.each_ref().map(<[u8; 2 + SEED_A_LEN]>::as_slice));
                let [r0, r1, r2, r3] = &mut block;
                let rows = [r0, r1, r2, r3].map(|row| row.get_mut(..row_len).unwrap_or_default());
                sponge.finish(SHAKE_SUFFIX).squeeze(rows);
                f(&block);
            }
        }
    }
}

/// `out[r][k] = sum_j block[r][j] s[k][j]` over the first `n` columns: four
/// rows of `A S`, with `s` as `S^T`.
pub(super) fn mul_as(
    tier: FrodoTier,
    block: &Block,
    s: &Rows,
    n: usize,
) -> [[i16; NBAR]; BLOCK_ROWS] {
    match tier {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        FrodoTier::FrodoAvx2(t) => super::x86::mul_as(t, block, s, n),
        FrodoTier::SoftFrodo(_) => soft_mul_as(block, s, n),
    }
}

/// `acc[k][q] += sum_r s[k][r] block[r][q]` over the first `n` columns:
/// four rows' share of `S' A`.
pub(super) fn mul_sa(
    tier: FrodoTier,
    block: &Block,
    s: &[[i16; BLOCK_ROWS]; NBAR],
    acc: &mut Rows,
    n: usize,
) {
    match tier {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        FrodoTier::FrodoAvx2(t) => super::x86::mul_sa(t, block, s, acc, n),
        FrodoTier::SoftFrodo(_) => soft_mul_sa(block, s, acc, n),
    }
}

fn coefficients(row: &[u8; 2 * MAX_N], n: usize) -> impl Iterator<Item = i16> {
    let bytes = row.get(..n.wrapping_mul(2)).unwrap_or_default();
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|b| i16::from_le_bytes(*b))
}

fn soft_mul_as(block: &Block, s: &Rows, n: usize) -> [[i16; NBAR]; BLOCK_ROWS] {
    let mut out = [[0; NBAR]; BLOCK_ROWS];
    for (row, out) in block.iter().zip(&mut out) {
        for (o, s) in out.iter_mut().zip(s) {
            *o = coefficients(row, n)
                .zip(s)
                .fold(0i16, |acc, (a, s)| acc.wrapping_add(a.wrapping_mul(*s)));
        }
    }
    out
}

fn soft_mul_sa(block: &Block, s: &[[i16; BLOCK_ROWS]; NBAR], acc: &mut Rows, n: usize) {
    for (acc, s) in acc.iter_mut().zip(s) {
        for (row, s) in block.iter().zip(s) {
            for (x, a) in acc.iter_mut().zip(coefficients(row, n)) {
                *x = x.wrapping_add(s.wrapping_mul(a));
            }
        }
    }
}
