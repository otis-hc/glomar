//! Fixed-weight vectors: their supports, sampled as the specification's
//! `SampleFixedWeightVect$` (key generation) and `SampleFixedWeightVect`
//! (encryption), and added to dense words.

use super::{MAX_OMEGA, MAX_OMEGA_R, Params};
use crate::keccak::sponge::{RATE_256, Squeeze};
use crate::platform::cpu::HqcTier;
use crate::platform::ct::{Choice, opaque};

/// Candidates past `2 omega` in each batch of key generation's sampling.
/// Each is rejected with probability below 1/200, so a batch falls short
/// with probability below `2^-200`.
const MARGIN: usize = 48;
const MAX_BATCH: usize = 2 * MAX_OMEGA + MARGIN;
/// Matches no candidate.
const EMPTY: u32 = u32::MAX;

/// Key generation's `y`, then `x`, from one stream: 24-bit candidates below
/// the threshold, reduced mod `n`, and not already in the vector. The
/// reference branches on each verdict; here a fixed batch of candidates
/// goes through masks, and only whether it filled both vectors is public.
pub(super) fn fixed_weight_rejection(
    p: &Params,
    xof: &mut Squeeze<RATE_256>,
    y: &mut [u32; MAX_OMEGA],
    x: &mut [u32; MAX_OMEGA],
) {
    let n = u32::try_from(p.n).unwrap_or_default();
    let omega = u32::try_from(p.omega).unwrap_or_default();
    let mut batch = [[0; 3]; MAX_BATCH];
    let batch_len = p.omega.wrapping_shl(1).wrapping_add(MARGIN);
    let (Some(y), Some(x), Some(batch)) = (
        y.get_mut(..p.omega),
        x.get_mut(..p.omega),
        batch.get_mut(..batch_len),
    ) else {
        return;
    };
    y.fill(EMPTY);
    x.fill(EMPTY);
    let (mut in_y, mut in_x) = (0u32, 0u32);
    loop {
        xof.squeeze(batch.as_flattened_mut());
        for &[low, mid, high] in &*batch {
            let candidate = u32::from_le_bytes([low, mid, high, 0]);
            let valid = less(candidate, p.threshold);
            let candidate = barrett(candidate, n, p.mu);
            let filling_y = less(in_y, omega);
            let to_y = valid & filling_y & !contains(y, candidate);
            let to_x = valid & !filling_y & less(in_x, omega) & !contains(x, candidate);
            insert(y, in_y, candidate, to_y);
            insert(x, in_x, candidate, to_x);
            in_y = in_y.wrapping_add(to_y & 1);
            in_x = in_x.wrapping_add(to_x & 1);
        }
        // Rejection sampling: whether the batch fell short, which draws another.
        let [short, ..] = (less(in_x, omega) & 1).to_le_bytes();
        if !Choice::from_bit(short).declassify() {
            return;
        }
    }
}

/// Encryption's `r2`, `e` and `r1`: `i + floor(rand_i (n - i) / 2^32)` for
/// a random 32-bit `rand_i`, and `i` where a later position repeats it.
pub(super) fn fixed_weight(p: &Params, xof: &mut Squeeze<RATE_256>, support: &mut [u32]) {
    let n = u32::try_from(p.n).unwrap_or_default();
    let mut bytes = [0; 4 * MAX_OMEGA_R];
    let Some(bytes) = bytes.get_mut(..support.len().wrapping_shl(2)) else {
        return;
    };
    xof.squeeze(bytes);
    for ((i, s), &chunk) in (0..=u32::MAX)
        .zip(support.iter_mut())
        .zip(bytes.as_chunks::<4>().0)
    {
        let random = u64::from(u32::from_le_bytes(chunk));
        let offset = random.wrapping_mul(u64::from(n.wrapping_sub(i))) >> 32;
        *s = i.wrapping_add(low32(offset));
    }
    // From the end, as the reference: a replaced position counts as a repeat.
    for i in (0..support.len()).rev() {
        let Some((head, later)) = support.split_at_mut_checked(i.wrapping_add(1)) else {
            continue;
        };
        let Some(s) = head.last_mut() else {
            continue;
        };
        let repeated = later.iter().fold(0, |acc, &l| acc | equal(l, *s));
        let repeated = hide(repeated).wrapping_neg();
        let i = u32::try_from(i).unwrap_or_default();
        *s = (repeated & i) | (!repeated & *s);
    }
}

/// Adds the vector with ones at `support` to `v`.
pub(super) fn add_support(tier: HqcTier, v: &mut [u64], support: &[u32]) {
    match tier {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        HqcTier::HqcAvx2(t) => super::x86::add_support(t, v, support),
        HqcTier::SoftHqc(_) => soft_add_support(v, support),
    }
}

fn soft_add_support(v: &mut [u64], support: &[u32]) {
    for (i, word) in (0..=u32::MAX).zip(v.iter_mut()) {
        let mut bits = 0;
        for &s in support {
            let hit = u64::from(hide(equal(s >> 6, i))).wrapping_neg();
            bits |= 1u64.rotate_left(s & 63) & hit;
        }
        *word ^= bits;
    }
}

/// `x mod n`, for `x < 2^24`.
fn barrett(x: u32, n: u32, mu: u32) -> u32 {
    let quotient = low32(u64::from(x).wrapping_mul(u64::from(mu)) >> 32);
    let r = x.wrapping_sub(quotient.wrapping_mul(n));
    r.wrapping_sub(n & !less(r, n))
}

/// All ones if `a < b`, for `a, b < 2^31`.
fn less(a: u32, b: u32) -> u32 {
    hide(a.wrapping_sub(b) >> 31).wrapping_neg()
}

/// All ones if `support` holds `value`.
fn contains(support: &[u32], value: u32) -> u32 {
    let found = support.iter().fold(0, |acc, &s| acc | equal(s, value));
    hide(found).wrapping_neg()
}

/// Sets `support[index]` to `value` where `mask` is all ones.
fn insert(support: &mut [u32], index: u32, value: u32, mask: u32) {
    for (j, slot) in (0..=u32::MAX).zip(support.iter_mut()) {
        let hit = mask & hide(equal(j, index)).wrapping_neg();
        *slot = (hit & value) | (!hit & *slot);
    }
}

/// 1 if `a == b`, else 0.
const fn equal(a: u32, b: u32) -> u32 {
    let d = a ^ b;
    ((d | d.wrapping_neg()) >> 31) ^ 1
}

/// `x`, hidden from the optimiser.
fn hide(x: u32) -> u32 {
    low32(opaque(u64::from(x)))
}

const fn low32(wide: u64) -> u32 {
    let [b0, b1, b2, b3, ..] = wide.to_le_bytes();
    u32::from_le_bytes([b0, b1, b2, b3])
}
