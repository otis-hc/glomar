//! The duplicated Reed-Muller code `RM(1, 7)`: each Reed-Solomon symbol
//! becomes a 128-bit codeword, repeated `multiplicity` times, and is decoded
//! by the reference's fast Hadamard transform, in constant time.

use super::{MAX_N1, Params};
use crate::platform::cpu::HqcTier;
use crate::platform::ct::opaque;
use crate::polyval::soft::{join, split};

/// The reference's `encode`: the codeword of `byte`, as four 32-bit words.
fn encode(byte: u8) -> u128 {
    let bit = |i: u32| u32::from(byte.wrapping_shr(i) & 1).wrapping_neg();
    let first = bit(7)
        ^ (bit(0) & 0x5555_5555)
        ^ (bit(1) & 0x3333_3333)
        ^ (bit(2) & 0x0f0f_0f0f)
        ^ (bit(3) & 0xff00_ff00)
        ^ (bit(4) & 0xffff_0000);
    let second = first ^ bit(5);
    let fourth = second ^ bit(6);
    let third = fourth ^ bit(5);
    [first, second, third, fourth]
        .into_iter()
        .rev()
        .fold(0, |acc, word| acc.wrapping_shl(32) | u128::from(word))
}

/// Adds the codewords of `cdw` to `v`, `multiplicity` copies of each.
pub(super) fn add_encoding(cdw: &[u8], multiplicity: usize, v: &mut [u64]) {
    let mut pairs = v.as_chunks_mut::<2>().0.iter_mut();
    for &byte in cdw {
        let (low, high) = split(encode(byte));
        for [a, b] in pairs.by_ref().take(multiplicity) {
            *a ^= low;
            *b ^= high;
        }
    }
}

/// The nearest symbol to each group of `multiplicity` codewords in `v`.
pub(super) fn decode(tier: HqcTier, v: &[u64], p: &Params) -> [u8; MAX_N1] {
    match tier {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        HqcTier::HqcAvx2(t) => super::x86::rm_decode(t, v, p.n1, p.multiplicity),
        HqcTier::SoftHqc(_) => soft_decode(v, p),
    }
}

fn soft_decode(v: &[u64], p: &Params) -> [u8; MAX_N1] {
    let mut cdw = [0; MAX_N1];
    let copies = p.multiplicity;
    let offset = i32::try_from(copies << 6).unwrap_or_default();
    // Sliced by multiplying: `chunks_exact` counts chunks with a division.
    let group = copies << 1;
    for (i, byte) in cdw.iter_mut().take(p.n1).enumerate() {
        let Some(words) = v.get(i.wrapping_mul(group)..).and_then(|w| w.get(..group)) else {
            break;
        };
        // Bit `i` of the reference's byte-wise expansion is bit `i ^ 7`.
        let mut sums = [0i32; 128];
        for &[low, high] in words.as_chunks::<2>().0 {
            let x = join(low, high);
            for (i, sum) in (0..=u32::MAX).zip(sums.iter_mut()) {
                let [bit, ..] = (x.wrapping_shr(i ^ 7) & 1).to_le_bytes();
                *sum = sum.wrapping_add(i32::from(bit));
            }
        }
        let mut transform = hadamard(sums);
        if let Some(first) = transform.first_mut() {
            *first = first.wrapping_sub(offset);
        }
        *byte = peak(&transform);
    }
    cdw
}

/// Seven butterfly passes.
fn hadamard(mut src: [i32; 128]) -> [i32; 128] {
    let mut dst = [0; 128];
    for _ in 0..7 {
        let (low, high) = dst.split_at_mut(64);
        for ((l, h), &[a, b]) in low.iter_mut().zip(high).zip(src.as_chunks::<2>().0) {
            *l = a.wrapping_add(b);
            *h = a.wrapping_sub(b);
        }
        core::mem::swap(&mut src, &mut dst);
    }
    src
}

/// The reference's `find_peaks`: the position of the first largest
/// `|transform[i]|`, plus 128 if that entry is positive.
fn peak(transform: &[i32; 128]) -> u8 {
    let (mut peak_abs, mut peak_value, mut peak_pos) = (0i32, 0i32, 0i32);
    for (i, &t) in (0i32..).zip(transform) {
        let positive = negative(t.wrapping_neg());
        let abs = (positive & t) | (!positive & t.wrapping_neg());
        let better = negative(peak_abs.wrapping_sub(abs));
        peak_value = (better & t) | (!better & peak_value);
        peak_pos = (better & i) | (!better & peak_pos);
        peak_abs = (better & abs) | (!better & peak_abs);
    }
    peak_pos |= negative(peak_value.wrapping_neg()) & 128;
    let [low, ..] = peak_pos.to_le_bytes();
    low
}

/// -1 if `x < 0`, else 0, hidden from the optimiser.
fn negative(x: i32) -> i32 {
    let sign = x.wrapping_shr(31).cast_unsigned();
    let [b0, b1, b2, b3, ..] = opaque(u64::from(sign)).to_le_bytes();
    i32::from_le_bytes([b0, b1, b2, b3])
}
