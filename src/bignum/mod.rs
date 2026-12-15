//! Constant-time arithmetic modulo odd integers of up to 8192 bits, for RSA,
//! DSA and the inversions of the curves' fields and scalars.
//!
//! Numbers are little-endian 64-bit limbs in fixed arrays of `L` limbs, of
//! which a [`Modulus`] uses its first `len`; the rest stay zero. Lengths are
//! public; values are not, unless a function says so. Multiplication is
//! Montgomery's, `a * b / R mod m` with `R = 2^(64 * len)`, in the FIPS form
//! (Koç, Acar and Kaliski, "Analyzing and comparing Montgomery
//! multiplication algorithms", 1996): product scanning, one column at a
//! time, which lets squaring compute each cross product once.

#[cfg(target_pointer_width = "64")]
mod band;
pub(crate) mod division;
mod inverse;

use crate::platform::array::copy;
use crate::platform::ct::{self, Choice};
use crate::platform::zeroize::Zeroize;

/// 8192 bits, the largest modulus.
pub(crate) const MAX_LIMBS: usize = 128;

/// An odd modulus `m > 1` and its Montgomery constants. Not `Copy`: it may
/// hold a secret prime.
#[derive(Clone)]
pub(crate) struct Modulus<const L: usize> {
    m: [u64; L],
    /// `m`'s limbs in reverse order, for product scanning.
    m_rev: [u64; L],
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
            m_rev: [0; L],
            rr: [0; L],
            n0: neg_inv(m.first().copied().unwrap_or(1)),
            len,
        };
        let shift = u32::try_from((len << 6).saturating_sub(bits)).unwrap_or(0) & 63;
        let Self { m, m_rev, rr, .. } = &mut modulus;
        let m = m.get(..len).unwrap_or_default();
        let m_rev = m_rev.get_mut(..len).unwrap_or_default();
        // `m_rev` is the division's scratch first.
        rr_mod(m, shift, rr.get_mut(..len).unwrap_or_default(), m_rev);
        for (r, &limb) in m_rev.iter_mut().zip(m.iter().rev()) {
            *r = limb;
        }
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
        let (a, b) = (self.cut(a), self.cut(b));
        mont_mul::<L>(self.cut_mut(&mut out), a, b, self.modulus(), self.n0);
        out
    }

    /// `a^2 / R mod m`, for `a < m`.
    pub(crate) fn sqr(&self, a: &[u64; L]) -> [u64; L] {
        let mut out = [0; L];
        mont_sqr::<L>(self.cut_mut(&mut out), self.cut(a), self.modulus(), self.n0);
        out
    }

    /// `m` and `m` reversed, cut to length.
    fn modulus(&self) -> (&[u64], &[u64]) {
        (self.cut(&self.m), self.cut(&self.m_rev))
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

    /// 1 if `x < m`. `x` may use all `L` limbs.
    pub(crate) fn contains(&self, x: &[u64; L]) -> Choice {
        let [bit, ..] = borrow(x, &self.m).to_le_bytes();
        Choice::from_bit(bit)
    }

    /// `x^e mod m` for `x < m`: constant time in `x`, not in `e`, which must
    /// be public and nonzero.
    pub(crate) fn pow_vartime(&self, x: &[u64; L], e: u64) -> [u64; L] {
        let base = self.mont_form(x);
        let mut acc = base;
        for i in (0..63u32.saturating_sub(e.leading_zeros())).rev() {
            acc = self.sqr(&acc);
            if (e >> i) & 1 == 1 {
                // By `x` itself last, the product leaves Montgomery form.
                if i == 0 {
                    return self.mul(&acc, x);
                }
                acc = self.mul(&acc, &base);
            }
        }
        self.normal_form(&acc)
    }

    /// `x^e mod m` in Montgomery form, for `x < m` in Montgomery form and a
    /// secret `e` below `2^bits`. Constant time: a fixed 4-bit window, each
    /// table entry read through a scan of the whole table.
    pub(crate) fn pow(&self, x: &[u64; L], e: &[u64; L], bits: usize) -> [u64; L] {
        self.multi_pow([x], [e], bits)
    }

    /// `x[0]^e[0] * x[1]^e[1] * ...` in Montgomery form, as [`Self::pow`]
    /// with one squaring chain for all `N` powers (Straus).
    pub(crate) fn multi_pow<const N: usize>(
        &self,
        x: [&[u64; L]; N],
        e: [&[u64; L]; N],
        bits: usize,
    ) -> [u64; L] {
        let one = self.mont_form(&one());
        let mut tables = [[[0; L]; 16]; N];
        for (table, x) in tables.iter_mut().zip(x) {
            let mut power = one;
            for entry in table.iter_mut() {
                *entry = power;
                power = self.mul(&power, x);
            }
            power.zeroize();
        }
        let mut acc = one;
        for window in (0..bits.saturating_add(3) >> 2).rev() {
            for _ in 0..4 {
                acc = self.sqr(&acc);
            }
            for (table, e) in tables.iter().zip(e) {
                let limb = e.get(window >> 4).copied().unwrap_or(0);
                let digit = (limb >> ((window & 15) << 2)) & 15;
                acc = self.mul(&acc, &self.select(table, digit));
            }
        }
        for entry in tables.iter_mut().flatten() {
            entry.zeroize();
        }
        acc
    }

    /// `2^e mod m` in Montgomery form, as [`Self::pow`] for `x = 2`: per bit
    /// of `e`, a squaring and a masked doubling, no multiplications.
    pub(crate) fn pow_of_two(&self, e: &[u64; L], bits: usize) -> [u64; L] {
        let mut acc = self.mont_form(&one());
        let mut copy = [0; L];
        for i in (0..bits).rev() {
            acc = self.sqr(&acc);
            copy = acc;
            let bit = (e.get(i >> 6).copied().unwrap_or(0) >> (i & 63)) & 1;
            let x = self.cut_mut(&mut acc);
            let top = add_masked(x, self.cut(&copy), mask(bit));
            reduce_top(x, top, self.cut(&self.m));
        }
        copy.zeroize();
        acc
    }

    /// `table[digit]`, reading every entry. Each word is gathered across the
    /// entries and stored once: accumulating into `out` entry by entry keeps
    /// it in memory, rewritten unchanged until `digit`, which deterministic
    /// memory encryption shows on the bus (TEE.fail). The loads are opaque:
    /// strided across entries, LLVM gathers them otherwise (VPGATHERDQ,
    /// GDS-exposed, or VPMASKMOVQ on AVX2).
    fn select(&self, table: &[[u64; L]; 16], digit: u64) -> [u64; L] {
        let mut keep = [0; 16];
        for (k, i) in keep.iter_mut().zip(0u64..) {
            *k = mask(u64::from(Choice::is_zero(i ^ digit).bit()));
        }
        let mut out = [0; L];
        for (j, o) in self.cut_mut(&mut out).iter_mut().enumerate() {
            *o = table.iter().zip(&keep).fold(0, |acc, (entry, &k)| {
                acc | (ct::opaque(entry.get(j).copied().unwrap_or(0)) & k)
            });
        }
        out
    }
}

impl<const L: usize> Zeroize for Modulus<L> {
    fn zeroize(&mut self) {
        self.m.zeroize();
        self.m_rev.zeroize();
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

/// 1 if `x == y`, for equal lengths. The barrier keeps the fold scalar:
/// LLVM vectorises it with masked loads and blends otherwise.
pub(crate) fn equal(x: &[u64], y: &[u64]) -> Choice {
    let diff = x
        .iter()
        .zip(y)
        .fold(0, |acc, (a, b)| acc | ct::opaque(a ^ b));
    Choice::is_zero(diff)
}

/// A column sum of product scanning, three limbs, low first.
#[derive(Clone, Copy)]
struct Column([u64; 3]);

impl Column {
    const ZERO: Self = Self([0; 3]);

    /// The low two limbs take the product as one `u128`: `add`, `adc`,
    /// `adc 0`.
    fn mac(&mut self, x: u64, y: u64) {
        let [a0, a1, a2] = self.0;
        let low = u128::from(a1) << 64 | u128::from(a0);
        let (sum, carry) = low.overflowing_add(u128::from(x).wrapping_mul(u128::from(y)));
        let (a0, a1) = split(sum);
        // The top limb passes a barrier: on znver5 LLVM otherwise sums a
        // loop's carries as a mask count, POPCNT, as in `add`.
        self.0 = [a0, a1, ct::opaque(a2.wrapping_add(u64::from(carry)))];
    }

    fn add(&mut self, other: Self) {
        let [a0, a1, a2] = &mut self.0;
        let [b0, b1, b2] = other.0;
        let (sum, c0) = a0.overflowing_add(b0);
        let (mid, c1) = a1.overflowing_add(b1);
        let (mid, c2) = mid.overflowing_add(u64::from(c0));
        (*a0, *a1) = (sum, mid);
        // The carries pass a barrier: LLVM otherwise sums them across a
        // column as a mask count, POPCNT, which is not in Intel's DOIT list.
        let carries = ct::opaque(u64::from(c1).wrapping_add(u64::from(c2)));
        *a2 = a2.wrapping_add(b2).wrapping_add(carries);
    }

    const fn doubled(self) -> Self {
        let [w0, w1, w2] = self.0;
        Self([w0 << 1, w1 << 1 | w0 >> 63, w2 << 1 | w1 >> 63])
    }

    const fn low_limb(&self) -> u64 {
        self.0[0]
    }

    /// The low limb, shifting the rest down one limb.
    const fn shift(&mut self) -> u64 {
        let [w0, w1, w2] = self.0;
        self.0 = [w1, w2, 0];
        w0
    }
}

/// The terms `x_j * y_(i - j)` of column `i` of a product of two numbers of
/// `len` limbs: `j` from `first` to `last`, both returned.
const fn column_range(i: usize, len: usize) -> (usize, usize) {
    let last = if i < len { i } else { len.saturating_sub(1) };
    (i.saturating_add(1).saturating_sub(len), last)
}

/// Adds `sum x_j * y_(i - j)` over `first <= j <= last` to `acc`, given
/// `y` reversed: forward slices make a loop with one bound.
fn mac_column(acc: &mut Column, x: &[u64], y_rev: &[u64], i: usize, (first, last): (usize, usize)) {
    let x = x.get(first..=last).unwrap_or_default();
    let start = y_rev
        .len()
        .wrapping_sub(1)
        .wrapping_add(first)
        .wrapping_sub(i);
    let y = y_rev.get(start..).unwrap_or_default();
    let y = y.get(..x.len()).unwrap_or_default();
    for (&xj, &yk) in x.iter().zip(y) {
        acc.mac(xj, yk);
    }
}

/// `x` reversed, into the start of `out`.
fn reversed<'a>(x: &[u64], out: &'a mut [u64]) -> &'a [u64] {
    for (o, &limb) in out.iter_mut().zip(x.iter().rev()) {
        *o = limb;
    }
    out.get(..x.len()).unwrap_or_default()
}

/// `a * b / R mod m` into `out` (as long as `m`, zero), for `a, b < m`.
fn mont_mul<const L: usize>(out: &mut [u64], a: &[u64], b: &[u64], m: (&[u64], &[u64]), n0: u64) {
    #[cfg(target_pointer_width = "64")]
    if band::supports(m.0.len()) {
        return band::mont_mul(out, a, b, m.0, n0);
    }
    columns_mul::<L>(out, a, b, m, n0);
}

/// `a^2 / R mod m`, as [`mont_mul`].
fn mont_sqr<const L: usize>(out: &mut [u64], a: &[u64], m: (&[u64], &[u64]), n0: u64) {
    #[cfg(target_pointer_width = "64")]
    if band::supports(m.0.len()) {
        return band::mont_sqr(out, a, m.0, n0);
    }
    columns_sqr::<L>(out, a, m, n0);
}

/// [`mont_mul`] for any length, product scanning over whole columns.
fn columns_mul<const L: usize>(
    out: &mut [u64],
    a: &[u64],
    b: &[u64],
    m: (&[u64], &[u64]),
    n0: u64,
) {
    let mut scratch = [0; L];
    let b_rev = reversed(b, scratch.get_mut(..b.len()).unwrap_or_default());
    mont_reduce(out, m, n0, |i, range, acc| {
        mac_column(acc, a, b_rev, i, range);
    });
}

/// [`mont_sqr`] for any length, as [`columns_mul`]: each cross product
/// `a_j * a_k`, `j < k`, once and doubled.
fn columns_sqr<const L: usize>(out: &mut [u64], a: &[u64], m: (&[u64], &[u64]), n0: u64) {
    let mut scratch = [0; L];
    let a_rev = reversed(a, scratch.get_mut(..a.len()).unwrap_or_default());
    mont_reduce(
        out,
        m,
        n0,
        #[inline(always)]
        |i, (first, _), acc| {
            // `j < i - j` for `j` up to `half`, the diagonal at `i / 2`.
            let half = i.saturating_sub(1) >> 1;
            let mut cross = Column::ZERO;
            if i > 0 && first <= half {
                mac_column(&mut cross, a, a_rev, i, (first, half));
            }
            acc.add(cross.doubled());
            if i & 1 == 0 {
                let diagonal = a.get(i >> 1).copied().unwrap_or(0);
                acc.mac(diagonal, diagonal);
            }
        },
    );
}

/// Montgomery reduction interleaved with a product, column by column:
/// `products(i, range, acc)` adds column `i` of it, over `range` of
/// [`column_range`], for `m` and `m` reversed. The quotient digits `q` live
/// in `out` until each is no longer needed.
fn mont_reduce(
    out: &mut [u64],
    (m, m_rev): (&[u64], &[u64]),
    n0: u64,
    products: impl Fn(usize, (usize, usize), &mut Column),
) {
    let len = m.len();
    let m0 = m.first().copied().unwrap_or(0);
    let mut acc = Column::ZERO;
    for i in 0..len {
        let range = column_range(i, len);
        products(i, range, &mut acc);
        if i > 0 {
            mac_column(&mut acc, out, m_rev, i, (0, i.wrapping_sub(1)));
        }
        // `q_i` makes the column divisible by 2^64.
        let q = acc.low_limb().wrapping_mul(n0);
        acc.mac(q, m0);
        acc.shift();
        if let Some(slot) = out.get_mut(i) {
            *slot = q;
        }
    }
    for i in len..(len << 1).saturating_sub(1) {
        let range = column_range(i, len);
        products(i, range, &mut acc);
        mac_column(&mut acc, out, m_rev, i, range);
        // Columns from `i + 1` on read `q` from `range.0 > i - len`.
        if let Some(slot) = out.get_mut(i.wrapping_sub(len)) {
            *slot = acc.shift();
        }
    }
    if let Some(slot) = out.last_mut() {
        *slot = acc.shift();
    }
    reduce_top(out, acc.shift(), m);
}

/// `R^2 mod m` into `rr`, with `R = 2^(64 * len)`, given `m` shorter by
/// `shift` bits. Long division of `R^2 * 2^shift` by `d = m * 2^shift`, a
/// limb at a time (Knuth, TAOCP vol. 2, §4.3.1, Algorithm D, whose quotient
/// estimate needs `d`'s top bit set); then the remainder divided by
/// `2^shift`. `d` is scratch as long as `m`. Constant time.
fn rr_mod(m: &[u64], shift: u32, rr: &mut [u64], d: &mut [u64]) {
    copy(d, m);
    shl_small(d, shift);
    let d_top = d.last().copied().unwrap_or(u64::MAX);
    let v = div_bits(!d_top, u64::MAX, d_top);
    // `R mod d = R - d`, as `R / 2 <= d < R`.
    sub_masked(rr, d, u64::MAX);
    for _ in 0..m.len() {
        let top = shl_limb(rr);
        reduce_limb(top, rr, d, v);
    }
    if shift != 0 {
        let top = shl_small(rr, shift);
        reduce_limb(top, rr, d, v);
        shr_small(rr, shift);
    }
}

/// `(top * 2^(64 * len) + r) mod d` into `r` (`len` limbs), for that below
/// `d * 2^64` and `d`'s top bit set, given `v` of [`div_word`]: one step of
/// Algorithm D, whose estimate of the quotient digit is at most 2 too large.
fn reduce_limb(top: u64, r: &mut [u64], d: &[u64], v: u64) {
    let d_top = d.last().copied().unwrap_or(1);
    let r_top = r.last().copied().unwrap_or(0);
    let full = mask(u64::from(Choice::is_zero(top ^ d_top).bit()));
    let q = div_word(top & !full, r_top, d_top, v) | full;
    let (mut carry, mut borrow) = (0, 0);
    for (ri, &di) in r.iter_mut().zip(d) {
        let (low, high) = mac(0, q, di, carry);
        carry = high;
        let (diff, b1) = ri.overflowing_sub(low);
        let (diff, b2) = diff.overflowing_sub(borrow);
        *ri = diff;
        borrow = ct::opaque(u64::from(b1) | u64::from(b2));
    }
    let mut top = top.wrapping_sub(carry).wrapping_sub(borrow);
    for _ in 0..2 {
        let negative = mask(u64::from(Choice::is_zero(top).bit()) ^ 1);
        top = top.wrapping_add(add_masked(r, d, negative));
    }
}

/// `(hi * 2^64 + lo) / d` for `hi < d` and `d >= 2^63`, by the reciprocal
/// `v = (2^128 - 1) / d - 2^64` (Möller and Granlund, "Improved division by
/// invariant integers", 2011, Algorithm 4), without its branches.
fn div_word(hi: u64, lo: u64, d: u64, v: u64) -> u64 {
    let wide = u128::from(v)
        .wrapping_mul(u128::from(hi))
        .wrapping_add(u128::from(hi) << 64 | u128::from(lo));
    let (q0, q1) = split(wide);
    let q1 = q1.wrapping_add(1);
    let r = lo.wrapping_sub(q1.wrapping_mul(d));
    let (_, over) = q0.overflowing_sub(r);
    let over = mask(u64::from(over));
    let (q1, r) = (q1.wrapping_add(over), r.wrapping_add(d & over));
    let (_, below) = r.overflowing_sub(d);
    q1.wrapping_add(u64::from(below) ^ 1)
}

/// `(hi * 2^64 + lo) / d` for `hi < d` and `d >= 2^63`, a bit at a time
/// (`div` is variable time).
fn div_bits(hi: u64, lo: u64, d: u64) -> u64 {
    let (mut rem, mut q) = (hi, 0u64);
    for i in (0..64u32).rev() {
        let out = rem >> 63;
        rem = rem << 1 | (lo >> (i & 63)) & 1;
        let (_, below) = rem.overflowing_sub(d);
        let take = out | (u64::from(below) ^ 1);
        rem = rem.wrapping_sub(d & mask(take));
        q = q << 1 | take;
    }
    q
}

/// `x <<= 64`, returning the limb shifted out.
fn shl_limb(x: &mut [u64]) -> u64 {
    x.iter_mut()
        .fold(0, |carry, limb| core::mem::replace(limb, carry))
}

/// `x <<= shift`, for `shift < 64`, returning the bits shifted out.
fn shl_small(x: &mut [u64], shift: u32) -> u64 {
    let mut carry = 0;
    if shift != 0 {
        for limb in x {
            let next = *limb >> (64u32.wrapping_sub(shift) & 63);
            *limb = *limb << (shift & 63) | carry;
            carry = next;
        }
    }
    carry
}

/// `x >>= shift`, for `0 < shift < 64`.
fn shr_small(x: &mut [u64], shift: u32) {
    let mut carry = 0;
    for limb in x.iter_mut().rev() {
        let next = *limb << (64u32.wrapping_sub(shift) & 63);
        *limb = *limb >> (shift & 63) | carry;
        carry = next;
    }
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
    split(wide)
}

/// `x` as (low, high) limbs.
const fn split(x: u128) -> (u64, u64) {
    match x.to_le_bytes().as_chunks::<8>().0 {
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
