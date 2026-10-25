//! What RSA key generation needs beyond Montgomery arithmetic, all constant
//! time in the values (lengths are public): division by small public
//! divisors (Barrett), binary long division, Stein's GCD, and shifts by
//! secret amounts. The GCD follows `aws-lc`'s `bn_gcd_consttime`.

use super::{MAX_LIMBS, add_masked, borrow, mask, shl1, sub_masked};

/// A public divisor `1 < d < 2^18` and `floor(2^50 / d)`.
#[derive(Clone, Copy)]
pub(crate) struct SmallDivisor {
    d: u64,
    mu: u64,
}

impl SmallDivisor {
    pub(crate) const fn new(d: u64) -> Self {
        assert!(d > 1 && d < 1 << 18, "divisor out of range");
        // Long division of 2^50 by `d`, a bit at a time.
        let (mut r, mut mu, mut i) = (1u64, 0u64, 0u32);
        while i < 50 {
            r <<= 1;
            mu <<= 1;
            if r >= d {
                r = r.wrapping_sub(d);
                mu |= 1;
            }
            i = i.wrapping_add(1);
        }
        Self { d, mu }
    }

    /// `x /= d` in place, returning `x mod d`.
    pub(crate) fn div_rem(&self, x: &mut [u64]) -> u64 {
        let mut r = 0;
        for limb in x.iter_mut().rev() {
            let (high, r1) = self.step(r, *limb >> 32);
            let (low, r2) = self.step(r1, *limb & 0xffff_ffff);
            *limb = high << 32 | low;
            r = r2;
        }
        r
    }

    /// `x mod d`.
    pub(crate) fn rem(&self, x: &[u64]) -> u64 {
        x.iter().rev().fold(0, |r, &limb| {
            let r = self.step(r, limb >> 32).1;
            self.step(r, limb & 0xffff_ffff).1
        })
    }

    /// The quotient and remainder of `r * 2^32 + chunk` by `d`, for
    /// `r < d`. Below `2^50`, so Barrett's estimate is short by at most 1.
    fn step(&self, r: u64, chunk: u64) -> (u64, u64) {
        let v = r << 32 | chunk;
        let (low, high) = super::mac(0, v, self.mu, 0);
        let estimate = high << 14 | low >> 50;
        let rem = v.wrapping_sub(estimate.wrapping_mul(self.d));
        let over = (rem.wrapping_sub(self.d) >> 63) ^ 1;
        (
            estimate.wrapping_add(over),
            rem.wrapping_sub(self.d & mask(over)),
        )
    }
}

/// `x / y` into `quotient` (as long as `x`) and `x mod y` into `rem` (as
/// long as `y`), for `y > 0`, a bit at a time.
pub(crate) fn div_rem(x: &[u64], y: &[u64], quotient: &mut [u64], rem: &mut [u64]) {
    quotient.fill(0);
    rem.fill(0);
    for i in (0..x.len() << 6).rev() {
        let top = shl1(rem);
        if let (Some(low), Some(&limb)) = (rem.first_mut(), x.get(i >> 6)) {
            *low |= (limb >> (i & 63)) & 1;
        }
        // `top * 2^(64 * len) + rem < 2y`, since `rem < y` before the shift.
        let subtract = top | (borrow(rem, y) ^ 1);
        sub_masked(rem, y, mask(subtract));
        if let Some(q) = quotient.get_mut(i >> 6) {
            *q |= subtract << (i & 63);
        }
    }
}

/// `gcd(u, v) = g * 2^shift` with `g` odd, for nonzero `u` and `v` of
/// equal length: `g` replaces `v`, `u` is consumed, and `shift` returned.
pub(crate) fn gcd(u: &mut [u64], v: &mut [u64]) -> u64 {
    let mut tmp = [0; MAX_LIMBS];
    let tmp = tmp.get_mut(..u.len()).unwrap_or_default();
    let mut shift = 0u64;
    // Each step halves `u` or `v`, so both lengths' bits bound the steps.
    for _ in 0..u.len() << 7 {
        let both_odd = low_bit(u) & low_bit(v);
        // If both are odd, subtract the smaller from the larger.
        copy(tmp, u);
        let u_less = sub_masked(tmp, v, u64::MAX);
        select(u, tmp, both_odd & (u_less ^ 1));
        copy(tmp, v);
        sub_masked(tmp, u, u64::MAX);
        select(v, tmp, both_odd & u_less);
        // Now at least one is even; a common factor of 2 goes to `shift`.
        let (u_even, v_even) = (low_bit(u) ^ 1, low_bit(v) ^ 1);
        shift = shift.wrapping_add(u_even & v_even);
        shr1_masked(u, u_even);
        shr1_masked(v, v_even);
    }
    // One of them is zero.
    for (b, &a) in v.iter_mut().zip(&*u) {
        *b |= a;
    }
    shift
}

/// `x >>= shift`, for a secret `shift < 2^bits_of_shift`.
pub(crate) fn shr_secret(x: &mut [u64], shift: u64, bits_of_shift: u32) {
    let mut tmp = [0; MAX_LIMBS];
    let tmp = tmp.get_mut(..x.len()).unwrap_or_default();
    for b in 0..bits_of_shift {
        let amount = 1usize << b;
        let (limbs, bits) = (amount >> 6, amount & 63);
        for (i, t) in tmp.iter_mut().enumerate() {
            let at = |j: usize| x.get(j).copied().unwrap_or(0);
            let (lo, hi) = (
                at(i.wrapping_add(limbs)),
                at(i.wrapping_add(limbs).wrapping_add(1)),
            );
            *t = if bits == 0 {
                lo
            } else {
                lo >> bits | hi << 64usize.wrapping_sub(bits)
            };
        }
        select(x, tmp, (shift >> b) & 1);
    }
}

/// The number of low zero bits of `x`, below `bits`, scanning all of them.
pub(crate) fn trailing_zeros(x: &[u64], bits: usize) -> u64 {
    let mut seen = 0;
    let mut count = 0u64;
    for i in 0..bits {
        seen |= x.get(i >> 6).copied().unwrap_or(0) >> (i & 63) & 1;
        count = count.wrapping_add(seen ^ 1);
    }
    count
}

/// `x -= y`, for `y` as long as `x`; returns the borrow.
pub(crate) fn sub(x: &mut [u64], y: &[u64]) -> u64 {
    sub_masked(x, y, u64::MAX)
}

/// `x += y`, for `y` as long as `x`; returns the carry.
pub(crate) fn add(x: &mut [u64], y: &[u64]) -> u64 {
    add_masked(x, y, u64::MAX)
}

/// `out = |x - y|`, all of equal length.
pub(crate) fn abs_diff(x: &[u64], y: &[u64], out: &mut [u64]) {
    let mut other = [0; MAX_LIMBS];
    let other = other.get_mut(..out.len()).unwrap_or_default();
    copy(out, x);
    let negative = sub(out, y);
    copy(other, y);
    sub(other, x);
    select(out, other, negative);
}

fn low_bit(x: &[u64]) -> u64 {
    x.first().copied().unwrap_or(0) & 1
}

fn copy(dst: &mut [u64], src: &[u64]) {
    dst.iter_mut().zip(src).for_each(|(d, &s)| *d = s);
}

/// `x = y` if `bit` is 1.
fn select(x: &mut [u64], y: &[u64], bit: u64) {
    let m = mask(bit);
    for (a, &b) in x.iter_mut().zip(y) {
        *a = (*a & !m) | (b & m);
    }
}

/// `x >>= 1` if `bit` is 1.
fn shr1_masked(x: &mut [u64], bit: u64) {
    let m = mask(bit);
    let mut carry = 0;
    for limb in x.iter_mut().rev() {
        let shifted = *limb >> 1 | carry << 63;
        carry = *limb & 1;
        *limb = (*limb & !m) | (shifted & m);
    }
}
