//! Constant-time arithmetic modulo odd integers of up to 8192 bits, for RSA.
//!
//! Numbers are little-endian 64-bit limbs in fixed arrays of `L` limbs, of
//! which a [`Modulus`] uses its first `len`; the rest stay zero. Lengths are
//! public; values are not, unless a function says so. Multiplication is
//! Montgomery's, `a * b / R mod m` with `R = 2^(64 * len)`, in the CIOS form
//! (Koç, Acar and Kaliski, "Analyzing and comparing Montgomery
//! multiplication algorithms", 1996).

pub(crate) mod division;

use crate::platform::ct::{self, Choice};
use crate::platform::zeroize::Zeroize;

/// 8192 bits, the largest modulus.
pub(crate) const MAX_LIMBS: usize = 128;

/// An odd modulus `m > 1` and its Montgomery constants. Not `Copy`: it may
/// hold a secret prime.
#[derive(Clone)]
pub(crate) struct Modulus<const L: usize> {
    m: [u64; L],
    /// `R^2 mod m`.
    rr: [u64; L],
    /// `-m^-1 mod 2^64`.
    n0: u64,
    len: usize,
}

impl<const L: usize> Modulus<L> {
    /// `m`, which must be odd and exactly `bits` bits long, with `1 < bits <=
    /// 64 * L`. Constant time in `m`; `bits` is public.
    pub(crate) fn new(m: &[u64; L], bits: usize) -> Self {
        let len = (bits.saturating_add(63) >> 6).min(L);
        let mut modulus = Self {
            m: *m,
            rr: [0; L],
            n0: neg_inv(m.first().copied().unwrap_or(1)),
            len,
        };
        // `2^(bits - 1) < m`, doubled up to `R mod m`, which is 1 in
        // Montgomery form.
        let mut x = [0; L];
        let top = bits.saturating_sub(1);
        if let Some(limb) = x.get_mut(top >> 6) {
            *limb = 1 << (top & 63);
        }
        for _ in 0..(len << 6).saturating_sub(top) {
            modulus.double(&mut x);
        }
        // With `64 * len = c * 2^j`, `c` odd: `c` doublings give `2^c` in
        // Montgomery form, and `j` squarings `2^(64 * len) = R`, which is
        // `R^2 mod m`. (`trailing_zeros` would be `tzcnt`, not in the DOIT
        // list, though `len` is public.)
        let (mut c, mut j) = (len << 6, 0u32);
        while c > 1 && c & 1 == 0 {
            c >>= 1;
            j = j.wrapping_add(1);
        }
        for _ in 0..c {
            modulus.double(&mut x);
        }
        for _ in 0..j {
            x = modulus.mul(&x, &x);
        }
        modulus.rr = x;
        modulus
    }

    pub(crate) const fn len(&self) -> usize {
        self.len
    }

    pub(crate) const fn limbs(&self) -> &[u64; L] {
        &self.m
    }

    pub(crate) const fn rr(&self) -> &[u64; L] {
        &self.rr
    }

    fn cut<'a>(&self, x: &'a [u64; L]) -> &'a [u64] {
        x.get(..self.len).unwrap_or_default()
    }

    fn cut_mut<'a>(&self, x: &'a mut [u64; L]) -> &'a mut [u64] {
        x.get_mut(..self.len).unwrap_or_default()
    }

    /// `a * b / R mod m`, for `a, b < m`.
    pub(crate) fn mul(&self, a: &[u64; L], b: &[u64; L]) -> [u64; L] {
        let mut out = [0; L];
        let (a, b, m) = (self.cut(a), self.cut(b), self.cut(&self.m));
        mont_mul(self.cut_mut(&mut out), a, b, m, self.n0);
        out
    }

    /// `x` in Montgomery form, `x * R mod m`, for `x < m`.
    pub(crate) fn mont_form(&self, x: &[u64; L]) -> [u64; L] {
        self.mul(x, &self.rr)
    }

    /// `x / R mod m`: `x` out of Montgomery form.
    pub(crate) fn normal_form(&self, x: &[u64; L]) -> [u64; L] {
        self.mul(x, &one())
    }

    /// `a + b mod m`, for `a, b < m`.
    pub(crate) fn add(&self, a: &[u64; L], b: &[u64; L]) -> [u64; L] {
        let mut out = *a;
        let m = self.cut(&self.m);
        let x = self.cut_mut(&mut out);
        let top = add_masked(x, self.cut(b), u64::MAX);
        reduce_top(x, top, m);
        out
    }

    /// `a - b mod m`, for `a, b < m`.
    pub(crate) fn sub(&self, a: &[u64; L], b: &[u64; L]) -> [u64; L] {
        let mut out = *a;
        let m = self.cut(&self.m);
        let x = self.cut_mut(&mut out);
        let borrow = sub_masked(x, self.cut(b), u64::MAX);
        add_masked(x, m, mask(borrow));
        out
    }

    /// `x mod m`, for `x < 2m`.
    pub(crate) fn reduce_once(&self, x: &[u64; L]) -> [u64; L] {
        let mut out = *x;
        let m = self.cut(&self.m);
        reduce_top(self.cut_mut(&mut out), 0, m);
        out
    }

    fn double(&self, x: &mut [u64; L]) {
        let m = self.cut(&self.m);
        let x = self.cut_mut(x);
        let top = shl1(x);
        reduce_top(x, top, m);
    }

    /// 1 if `x < m`. `x` may use all `L` limbs.
    pub(crate) fn contains(&self, x: &[u64; L]) -> Choice {
        let [bit, ..] = borrow(x, &self.m).to_le_bytes();
        Choice::from_bit(bit)
    }

    /// `x^-1 mod m` for `x < m`, and 1 if it exists (`gcd(x, m) = 1`).
    /// Constant time: Stein's binary extended GCD on masks, keeping
    /// `a = ka * x` and `b = kb * x mod m` from `a = x`, `b = m`. Each of the
    /// `2 * 64 * len` steps makes `a` even (subtracting `b`, after a swap if
    /// `a < b`) and halves it, so `a` reaches 0 and `b` the GCD.
    pub(crate) fn invert(&self, x: &[u64; L]) -> ([u64; L], Choice) {
        let (mut a, mut b, mut ka, mut kb) = (*x, self.m, one::<L>(), [0; L]);
        let modulus = self.cut(&self.m);
        for _ in 0..self.len << 7 {
            let (a, b) = (self.cut_mut(&mut a), self.cut_mut(&mut b));
            let (ka, kb) = (self.cut_mut(&mut ka), self.cut_mut(&mut kb));
            let odd = mask(a.first().copied().unwrap_or(0) & 1);
            let swap = odd & mask(borrow(a, b));
            swap_masked(a, b, swap);
            swap_masked(ka, kb, swap);
            sub_masked(a, b, odd);
            let under = sub_masked(ka, kb, odd);
            add_masked(ka, modulus, mask(under));
            shr1(a, 0);
            let carry = add_masked(ka, modulus, mask(ka.first().copied().unwrap_or(0) & 1));
            shr1(ka, carry);
        }
        let invertible = equal(self.cut(&b), self.cut(&one()));
        a.zeroize();
        b.zeroize();
        ka.zeroize();
        (kb, invertible)
    }

    /// `x^e mod m` for `x < m`: constant time in `x`, not in `e`, which must
    /// be public and nonzero.
    pub(crate) fn pow_vartime(&self, x: &[u64; L], e: u64) -> [u64; L] {
        let base = self.mont_form(x);
        let mut acc = base;
        for i in (0..63u32.saturating_sub(e.leading_zeros())).rev() {
            acc = self.mul(&acc, &acc);
            if (e >> i) & 1 == 1 {
                acc = self.mul(&acc, &base);
            }
        }
        self.normal_form(&acc)
    }

    /// `x^e mod m` in Montgomery form, for `x < m` in Montgomery form and a
    /// secret `e` below `2^bits`. Constant time: a fixed 4-bit window, each
    /// table entry read through a scan of the whole table.
    pub(crate) fn pow(&self, x: &[u64; L], e: &[u64; L], bits: usize) -> [u64; L] {
        let mut table = [[0; L]; 16];
        let mut power = self.mont_form(&one());
        for entry in &mut table {
            *entry = power;
            power = self.mul(&power, x);
        }
        let mut acc = table[0];
        for window in (0..bits.saturating_add(3) >> 2).rev() {
            for _ in 0..4 {
                acc = self.mul(&acc, &acc);
            }
            let limb = e.get(window >> 4).copied().unwrap_or(0);
            let digit = (limb >> ((window & 15) << 2)) & 15;
            acc = self.mul(&acc, &self.select(&table, digit));
        }
        for entry in &mut table {
            entry.zeroize();
        }
        power.zeroize();
        acc
    }

    /// `table[digit]`, reading every entry. Each word is gathered across the
    /// entries and stored once: accumulating into `out` entry by entry keeps
    /// it in memory, rewritten unchanged until `digit`, which deterministic
    /// memory encryption shows on the bus (TEE.fail).
    fn select(&self, table: &[[u64; L]; 16], digit: u64) -> [u64; L] {
        let mut out = [0; L];
        for (j, o) in self.cut_mut(&mut out).iter_mut().enumerate() {
            *o = (0u64..).zip(table).fold(0, |acc, (i, entry)| {
                let keep = mask(u64::from(Choice::is_zero(i ^ digit).bit()));
                acc | (entry.get(j).copied().unwrap_or(0) & keep)
            });
        }
        out
    }
}

impl<const L: usize> Zeroize for Modulus<L> {
    fn zeroize(&mut self) {
        self.m.zeroize();
        self.rr.zeroize();
        crate::platform::zeroize::overwrite(&mut self.n0, 0);
    }
}

/// A secret number, wiped on drop.
#[derive(Clone)]
pub(crate) struct Secret<const L: usize>(pub(crate) [u64; L]);

impl<const L: usize> Drop for Secret<L> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// The number 1.
pub(crate) fn one<const L: usize>() -> [u64; L] {
    let mut x = [0; L];
    if let Some(low) = x.first_mut() {
        *low = 1;
    }
    x
}

/// `out += a * b`, for `out` below `2^(64 * a.len())` and as long as `a`
/// and `b` together; the sum must fit.
pub(crate) fn mul_add(out: &mut [u64], a: &[u64], b: &[u64]) {
    for (i, &bi) in b.iter().enumerate() {
        let row = out.get_mut(i..).unwrap_or_default();
        let (window, rest) = row.split_at_mut(a.len().min(row.len()));
        let mut carry = 0;
        for (o, &aj) in window.iter_mut().zip(a) {
            (*o, carry) = mac(*o, aj, bi, carry);
        }
        // Earlier rows wrote only below this limb, which is still zero.
        if let Some(next) = rest.first_mut() {
            *next = carry;
        }
    }
}

/// 1 if `x < y`, for equal lengths.
pub(crate) fn less_than(x: &[u64], y: &[u64]) -> Choice {
    let [bit, ..] = borrow(x, y).to_le_bytes();
    Choice::from_bit(bit)
}

/// 1 if `x >= 2^bit`.
pub(crate) fn at_least_pow2(x: &[u64], bit: usize) -> Choice {
    let high = match x.get(bit >> 6..).unwrap_or_default() {
        [first, rest @ ..] => rest
            .iter()
            .fold(first >> (bit & 63), |acc, &limb| acc | limb),
        [] => 0,
    };
    Choice::from_bit(Choice::is_zero(high).bit() ^ 1)
}

/// 1 if `x == y`, for equal lengths.
pub(crate) fn equal(x: &[u64], y: &[u64]) -> Choice {
    let diff = x.iter().zip(y).fold(0, |acc, (a, b)| acc | (a ^ b));
    Choice::is_zero(diff)
}

/// `a * b / R mod m` into `out` (zero, as long as `m`), for `a, b < m`.
fn mont_mul(out: &mut [u64], a: &[u64], b: &[u64], m: &[u64], n0: u64) {
    let a0 = a.first().copied().unwrap_or(0);
    let mut top = 0u64;
    for &bi in b {
        // `factor` makes `out + a * bi + factor * m` divisible by 2^64; the
        // loop divides by shifting each limb down one place.
        let low = out.first().copied().unwrap_or(0);
        let factor = low.wrapping_add(a0.wrapping_mul(bi)).wrapping_mul(n0);
        let (mut carry_a, mut carry_m) = (0, 0);
        let mut shifted_out = 0;
        let mut prev = &mut shifted_out;
        for ((limb, &aj), &mj) in out.iter_mut().zip(a).zip(m) {
            let (sum, hi) = mac(*limb, aj, bi, carry_a);
            carry_a = hi;
            let (sum, hi) = mac(sum, factor, mj, carry_m);
            carry_m = hi;
            *prev = sum;
            prev = limb;
        }
        let (sum, c1) = top.overflowing_add(carry_a);
        let (sum, c2) = sum.overflowing_add(carry_m);
        *prev = sum;
        top = u64::from(c1) | u64::from(c2);
    }
    reduce_top(out, top, m);
}

/// `x mod m` for `top * R + x < 2m`, `top` 0 or 1.
fn reduce_top(x: &mut [u64], top: u64, m: &[u64]) {
    let subtract = top | (borrow(x, m) ^ 1);
    sub_masked(x, m, mask(subtract));
}

/// `-m0^-1 mod 2^64` for odd `m0`, by Newton's iteration: `m0` is its own
/// inverse mod 8, and each step doubles the correct low bits.
fn neg_inv(m0: u64) -> u64 {
    let mut inv = m0;
    for _ in 0..5 {
        inv = inv.wrapping_mul(2u64.wrapping_sub(m0.wrapping_mul(inv)));
    }
    inv.wrapping_neg()
}

/// `acc + a * b + carry` as (low, high) limbs; it cannot overflow.
fn mac(acc: u64, a: u64, b: u64, carry: u64) -> (u64, u64) {
    let wide = u128::from(a)
        .wrapping_mul(u128::from(b))
        .wrapping_add(u128::from(acc))
        .wrapping_add(u128::from(carry));
    match wide.to_le_bytes().as_chunks::<8>().0 {
        [lo, hi] => (u64::from_le_bytes(*lo), u64::from_le_bytes(*hi)),
        _ => (0, 0),
    }
}

/// All ones if `bit` is 1, else zero.
fn mask(bit: u64) -> u64 {
    0u64.wrapping_sub(ct::opaque(bit))
}

/// `x <<= 1`, returning the bit shifted out.
fn shl1(x: &mut [u64]) -> u64 {
    let mut carry = 0;
    for limb in x {
        let next = *limb >> 63;
        *limb = (*limb << 1) | carry;
        carry = next;
    }
    carry
}

/// `x >>= 1`, shifting `top` (0 or 1) in at the top.
fn shr1(x: &mut [u64], top: u64) {
    let mut carry = top;
    for limb in x.iter_mut().rev() {
        let next = *limb & 1;
        *limb = (*limb >> 1) | (carry << 63);
        carry = next;
    }
}

/// Swaps `x` and `y` where `mask` is set.
fn swap_masked(x: &mut [u64], y: &mut [u64], mask: u64) {
    for (a, b) in x.iter_mut().zip(y) {
        let t = (*a ^ *b) & mask;
        *a ^= t;
        *b ^= t;
    }
}

/// 1 if `x < y`, for equal lengths.
fn borrow(x: &[u64], y: &[u64]) -> u64 {
    let mut borrow = 0;
    // The barrier keeps each chain scalar; LLVM vectorises it otherwise.
    for (&a, &b) in x.iter().zip(y) {
        let (d, b1) = a.overflowing_sub(b);
        let (_, b2) = d.overflowing_sub(borrow);
        borrow = ct::opaque(u64::from(b1) | u64::from(b2));
    }
    borrow
}

/// `x -= y & mask`, returning the borrow.
fn sub_masked(x: &mut [u64], y: &[u64], mask: u64) -> u64 {
    let mut borrow = 0;
    for (a, &b) in x.iter_mut().zip(y) {
        let (d, b1) = a.overflowing_sub(b & mask);
        let (d, b2) = d.overflowing_sub(borrow);
        *a = d;
        borrow = ct::opaque(u64::from(b1) | u64::from(b2));
    }
    borrow
}

/// `x += y & mask`, returning the carry.
fn add_masked(x: &mut [u64], y: &[u64], mask: u64) -> u64 {
    let mut carry = 0;
    for (a, &b) in x.iter_mut().zip(y) {
        let (s, c1) = a.overflowing_add(b & mask);
        let (s, c2) = s.overflowing_add(carry);
        *a = s;
        carry = ct::opaque(u64::from(c1) | u64::from(c2));
    }
    carry
}

#[cfg(test)]
mod tests;
