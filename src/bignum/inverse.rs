//! Modular inversion by Pornin's optimized binary GCD ("Optimized Binary
//! GCD for Modular Inversion", 2020, Algorithm 2), constant time.
//!
//! Each round runs 31 steps of Stein's extended GCD on 64-bit
//! approximations of `a` and `b`: their low 31 bits, exact, below their top
//! 33 bits at the length of the longer. The steps are collected in a matrix
//! `[f0 g0; f1 g1]`, applied to the full numbers once per round, and each
//! round shortens `a` and `b` together by at least 31 bits.

use super::{Choice, Modulus, add_masked, equal, mask, one, reduce_top, split};
use crate::platform::array::copy;
use crate::platform::ct;
use crate::platform::zeroize::Zeroize;

const STEPS: usize = 31;
const LOW: u64 = (1 << STEPS) - 1;

impl<const L: usize> Modulus<L> {
    /// `x^-1 mod m` for `x < m`, and 1 if it exists (`gcd(x, m) = 1`).
    /// Keeps `a = u * x` and `b = v * x mod m`, from `a = x` and `b = m`, so
    /// a final `b = 1` proves `v` the inverse.
    pub(crate) fn invert(&self, value: &[u64; L]) -> ([u64; L], Choice) {
        let (mut a, mut b, mut u, mut v) = (*value, self.m, one::<L>(), [0; L]);
        let mut next = [0; L];
        let modulus = self.cut(&self.m);
        // Stein's GCD takes at most `2 * bits - 1` steps. Counted by hand:
        // `step_by`'s trip count is a `div` at `opt-level = "z"`.
        let bound = (self.len << 7).saturating_sub(1);
        let mut done = 0;
        while done < bound {
            done = done.saturating_add(STEPS);
            let (a, b) = (self.cut_mut(&mut a), self.cut_mut(&mut b));
            let (u, v) = (self.cut_mut(&mut u), self.cut_mut(&mut v));
            let next = self.cut_mut(&mut next);
            let [mut f0, mut g0, mut f1, mut g1] = steps(approximate(a, b));

            // The new `a` in `next`, then the new `b` over the old.
            copy(next, b);
            let a_negative = mask(combine(a, next, (f0, g0), (modulus, 0)) >> 63);
            let b_negative = mask(combine(a, b, (f1, g1), (modulus, 0)) >> 63);
            copy(a, next);
            negate(a, a_negative);
            negate(b, b_negative);
            (f0, g0) = (negate_word(f0, a_negative), negate_word(g0, a_negative));
            (f1, g1) = (negate_word(f1, b_negative), negate_word(g1, b_negative));

            let (u0, v0) = (u.first().copied(), v.first().copied());
            let low = |f: u64, g: u64| {
                let product = u0.unwrap_or(0).wrapping_mul(f);
                product.wrapping_add(v0.unwrap_or(0).wrapping_mul(g))
            };
            // `q` makes the sum divisible by 2^31.
            let q0 = low(f0, g0).wrapping_mul(self.n0) & LOW;
            let q1 = low(f1, g1).wrapping_mul(self.n0) & LOW;
            copy(next, v);
            let u_high = combine(u, next, (f0, g0), (modulus, q0));
            let v_high = combine(u, v, (f1, g1), (modulus, q1));
            copy(u, next);
            reduce_signed(u, u_high, modulus);
            reduce_signed(v, v_high, modulus);
        }
        let invertible = equal(self.cut(&b), self.cut(&one()));
        for scratch in [&mut a, &mut b, &mut u, &mut next] {
            scratch.zeroize();
        }
        (v, invertible)
    }
}

/// The approximations of `a` and `b`, exact if both are below 2^64.
fn approximate(a: &[u64], b: &[u64]) -> (u64, u64) {
    let low = |x: &[u64]| x.first().copied().unwrap_or(0);
    // The two limbs from the top nonzero one of `a | b`.
    let (mut a_hi, mut a_lo, mut b_hi, mut b_lo) = (0, low(a), 0, low(b));
    for (wa, wb) in a.windows(2).zip(b.windows(2)) {
        if let (&[a0, a1], &[b0, b1]) = (wa, wb) {
            let nonzero = mask(u64::from(Choice::is_zero(a1 | b1).bit()) ^ 1);
            (a_hi, a_lo) = (select(nonzero, a1, a_hi), select(nonzero, a0, a_lo));
            (b_hi, b_lo) = (select(nonzero, b1, b_hi), select(nonzero, b0, b_lo));
        }
    }
    let short = mask(u64::from(Choice::is_zero(a_hi | b_hi).bit()));
    (a_hi, b_hi) = (select(short, a_lo, a_hi), select(short, b_lo, b_hi));
    // Normalise the longer to its top bit; a short pair stays put.
    let mut top = a_hi | b_hi | short;
    for shift in [32u32, 16, 8, 4, 2, 1] {
        let (shift, back) = (shift & 63, 64u32.wrapping_sub(shift) & 63);
        let m = mask(u64::from(Choice::is_zero(top >> back).bit()));
        top = select(m, top << shift, top);
        a_hi = select(m, a_hi << shift | a_lo >> back, a_hi);
        b_hi = select(m, b_hi << shift | b_lo >> back, b_hi);
        a_lo = select(m, a_lo << shift, a_lo);
        b_lo = select(m, b_lo << shift, b_lo);
    }
    (
        (a_hi & !LOW) | (low(a) & LOW),
        (b_hi & !LOW) | (low(b) & LOW),
    )
}

/// The matrix `[f0, g0, f1, g1]` of 31 steps on the approximations, its
/// entries signed, in two's complement, and below 2^31 in total magnitude
/// per row.
fn steps((mut a, mut b): (u64, u64)) -> [u64; 4] {
    let (mut f0, mut g0, mut f1, mut g1) = (1u64, 0u64, 0u64, 1u64);
    for _ in 0..STEPS {
        let odd = mask(a & 1);
        let (_, below) = a.overflowing_sub(b);
        let swap = odd & mask(u64::from(below));
        let t = (a ^ b) & swap;
        (a, b) = (a ^ t, b ^ t);
        let t = (f0 ^ f1) & swap;
        (f0, f1) = (f0 ^ t, f1 ^ t);
        let t = (g0 ^ g1) & swap;
        (g0, g1) = (g0 ^ t, g1 ^ t);
        a = a.wrapping_sub(b & odd) >> 1;
        f0 = f0.wrapping_sub(f1 & odd);
        g0 = g0.wrapping_sub(g1 & odd);
        f1 <<= 1;
        g1 <<= 1;
    }
    [f0, g0, f1, g1]
}

/// `rhs = (lhs * f + rhs * g + modulus * quotient) / 2^31`, for signed `f`
/// and `g` and a `quotient` that makes the division exact; returns the
/// signed limb above `rhs`.
fn combine(
    lhs: &[u64],
    rhs: &mut [u64],
    (f, g): (u64, u64),
    (modulus, quotient): (&[u64], u64),
) -> u64 {
    let (f, g) = (i128::from(f.cast_signed()), i128::from(g.cast_signed()));
    let quotient = i128::from(quotient);
    let mut carry = 0i128;
    for ((o, &xi), &mi) in rhs.iter_mut().zip(lhs).zip(modulus) {
        let sum = i128::from(xi)
            .wrapping_mul(f)
            .wrapping_add(i128::from(*o).wrapping_mul(g))
            .wrapping_add(i128::from(mi).wrapping_mul(quotient))
            .wrapping_add(carry);
        *o = split(sum.cast_unsigned()).0;
        carry = sum >> 64;
    }
    let top = split(carry.cast_unsigned()).0;
    let mut next = top;
    // The barrier keeps the shift scalar: LLVM vectorises it with masked
    // loads and stores otherwise.
    for o in rhs.iter_mut().rev() {
        let limb = ct::opaque(*o);
        *o = limb >> STEPS | next << (64 - STEPS);
        next = limb;
    }
    (top.cast_signed() >> STEPS).cast_unsigned()
}

/// `out + high * R` into `[0, m)`, for it in `(-m, 2m)`.
fn reduce_signed(out: &mut [u64], high: u64, m: &[u64]) {
    let negative = mask(high >> 63);
    add_masked(out, m, negative);
    reduce_top(out, high & 1 & !negative, m);
}

/// `x = -x` (two's complement) where `negative` is set.
fn negate(x: &mut [u64], negative: u64) {
    let mut carry = negative & 1;
    for limb in x {
        let (sum, c) = (*limb ^ negative).overflowing_add(carry);
        *limb = sum;
        carry = u64::from(c);
    }
}

const fn negate_word(x: u64, negative: u64) -> u64 {
    (x ^ negative).wrapping_sub(negative)
}

const fn select(m: u64, x: u64, y: u64) -> u64 {
    (x & m) | (y & !m)
}
