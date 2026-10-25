//! The edwards25519 group, `-x^2 + y^2 = 1 + d x^2 y^2`, in extended
//! coordinates (X : Y : Z : T) with `x = X/Z`, `y = Y/Z`, `xy = T/Z`.
//!
//! Addition uses the unified formulas of Hisil, Wong, Carter and Dawson
//! (2008), which are complete on this curve: no special cases, so no
//! branches. [`Point::mul_base`] is constant time in the scalar;
//! [`Point::vartime_mul_double_base`] is for public inputs only.

use super::field::Fe;
use super::scalar::Scalar;
use crate::platform::ct::{Choice, Select};
use crate::platform::zeroize::{Zeroize, overwrite};
use core::cmp::Ordering;
use core::ops::Add;

/// `d = -121665 / 121666`.
pub(super) const D: Fe = Fe::from_limbs([
    0x3_4dca_1359_78a3,
    0x1_a828_3b15_6ebd,
    0x5_e7a2_6001_c029,
    0x7_39c6_63a0_3cbb,
    0x5_2036_cee2_b6ff,
]);
const D2: Fe = Fe::from_limbs([
    0x6_9b94_26b2_f159,
    0x3_5050_762a_dd7a,
    0x3_cf44_c003_8052,
    0x6_738c_c740_7977,
    0x2_406d_9dc5_6dff,
]);
/// `sqrt(-1) = 2^((p - 1) / 4)`.
pub(super) const SQRT_M1: Fe = Fe::from_limbs([
    0x6_1b27_4a0e_a0b0,
    0x0_d5a5_fc8f_189d,
    0x7_ef5e_9cbd_0c60,
    0x7_8595_a680_4c9e,
    0x2_b832_4804_fc1d,
]);

#[derive(Clone, Copy)]
pub(crate) struct Point {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

impl Point {
    pub(crate) const IDENTITY: Self = Self {
        x: Fe::ZERO,
        y: Fe::ONE,
        z: Fe::ONE,
        t: Fe::ZERO,
    };

    /// The RFC 8032 base point B: `y = 4/5`, `x` even.
    pub(crate) const BASE: Self = Self {
        x: Fe::from_limbs([
            0x6_2d60_8f25_d51a,
            0x4_12a4_b4f6_592a,
            0x7_5b71_71a4_b31d,
            0x1_ff60_5271_18fe,
            0x2_1693_6d3c_d6e5,
        ]),
        y: Fe::from_limbs([
            0x6_6666_6666_6658,
            0x4_cccc_cccc_cccc,
            0x1_9999_9999_9999,
            0x3_3333_3333_3333,
            0x6_6666_6666_6666,
        ]),
        z: Fe::ONE,
        t: Fe::from_limbs([
            0x6_8ab3_a5b7_dda3,
            0x0_0eea_2a5e_adbb,
            0x2_af8d_f483_c27e,
            0x3_32b3_7527_4732,
            0x6_7875_f0fd_78b7,
        ]),
    };

    pub(crate) const fn from_affine((x, y): Affine) -> Self {
        Self {
            x,
            y,
            z: Fe::ONE,
            t: x.mul(y),
        }
    }

    /// RFC 8032 §5.1.2.
    pub(crate) fn encode(&self) -> [u8; 32] {
        let z_inv = self.z.invert();
        let mut out = (self.y * z_inv).to_bytes();
        out[31] |= (self.x * z_inv).sign_bit() << 7;
        out
    }

    pub(crate) const fn negate(&self) -> Self {
        Self {
            x: self.x.negate(),
            t: self.t.negate(),
            ..*self
        }
    }

    /// dbl-2008-hwcd with a = -1; `e`, `f`, `g`, `h` as in the EFD.
    pub(crate) const fn double(&self) -> Self {
        let xx = self.x.square();
        let yy = self.y.square();
        let zz = self.z.square();
        let e = self.x.add(self.y).square().sub(xx).sub(yy);
        let g = yy.sub(xx);
        let f = g.sub(zz.add(zz));
        let h = xx.add(yy).negate();
        Self {
            x: e.mul(f),
            y: g.mul(h),
            z: f.mul(g),
            t: e.mul(h),
        }
    }

    /// add-2008-hwcd-3; `e`, `f`, `g`, `h` as in the EFD.
    pub(crate) const fn add(self, rhs: Self) -> Self {
        let minus = self.y.sub(self.x).mul(rhs.y.sub(rhs.x));
        let plus = self.y.add(self.x).mul(rhs.y.add(rhs.x));
        let tt = self.t.mul(D2).mul(rhs.t);
        let zz = self.z.mul(rhs.z);
        let (e, f, g, h) = (
            plus.sub(minus),
            zz.add(zz).sub(tt),
            zz.add(zz).add(tt),
            plus.add(minus),
        );
        Self {
            x: e.mul(f),
            y: g.mul(h),
            z: f.mul(g),
            t: e.mul(h),
        }
    }

    const fn mul_by_16(&self) -> Self {
        self.double().double().double().double()
    }

    /// `[s]B`, constant time in `s`. With signed radix-16 digits `e_i`,
    /// `[s]B = sum_even + [16] sum_odd`, where row `i` of [`BASE_TABLE`]
    /// serves digits `2i` and `2i + 1`.
    pub(crate) fn mul_base(s: Scalar) -> Self {
        let mut digits = signed_digits(s);
        let (mut even, mut odd) = (Self::IDENTITY, Self::IDENTITY);
        for (row, &[e0, e1]) in BASE_TABLE
            .as_flattened()
            .iter()
            .zip(digits.as_chunks::<2>().0)
        {
            even = even + select_signed(row, e0);
            odd = odd + select_signed(row, e1);
        }
        overwrite(&mut digits, [0; 64]);
        odd.mul_by_16() + even
    }

    /// `[a]B + [b]Q` by interleaved width-5 NAF. Variable time: public
    /// inputs only.
    pub(crate) fn vartime_mul_double_base(a: Scalar, b: Scalar, q: &Self) -> Self {
        let (na, nb) = (naf(a), naf(b));
        let tq = odd_multiples(q);
        let Some(top) = na.iter().zip(&nb).rposition(|(&x, &y)| x != 0 || y != 0) else {
            return Self::IDENTITY;
        };
        na.iter().zip(&nb).take(top.wrapping_add(1)).rev().fold(
            Self::IDENTITY,
            |acc, (&da, &db)| {
                acc.double()
                    .vartime_add_odd(&BASE_ODD, da)
                    .vartime_add_odd(&tq, db)
            },
        )
    }

    /// `self + [d]P` for an odd or zero NAF digit `d`, with `odd = [P, 3P, ..., 15P]`.
    fn vartime_add_odd(self, odd: &[Self; 8], digit: i8) -> Self {
        let Some(entry) = odd.get(usize::from(digit.unsigned_abs() >> 1)) else {
            return self;
        };
        match digit.cmp(&0) {
            Ordering::Greater => self + *entry,
            Ordering::Less => self + entry.negate(),
            Ordering::Equal => self,
        }
    }

    /// The Curve25519 u-coordinate, `(1 + y) / (1 - y)` (RFC 7748 §4.1).
    pub(crate) fn to_montgomery_u(self) -> [u8; 32] {
        ((self.z + self.y) * (self.z - self.y).invert()).to_bytes()
    }
}

/// An affine point `(x, y)`.
pub(crate) type Affine = (Fe, Fe);

/// RFC 8032 §5.1.3. `None` for non-canonical `y`, points off the curve, and
/// `x = 0` with the sign bit set. Variable time: public inputs only.
pub(crate) fn decode_affine(encoded: &[u8; 32]) -> Option<Affine> {
    let y = Fe::from_bytes(encoded);
    let sign = encoded[31] >> 7;
    let mut canonical = *encoded;
    canonical[31] &= 0x7f;
    if y.to_bytes() != canonical {
        return None;
    }

    // x^2 = u / v; candidate x = u v^3 (u v^7)^((p - 5) / 8).
    let yy = y.square();
    let u = yy - Fe::ONE;
    let v = D * yy + Fe::ONE;
    let v3 = v.square() * v;
    let mut x = u * v3 * (u * v3.square() * v).pow_p58();
    let vxx = v * x.square();
    if vxx.vartime_eq(u.negate()) {
        x = x * SQRT_M1;
    } else if !vxx.vartime_eq(u) {
        return None;
    }

    if x.vartime_eq(Fe::ZERO) && sign == 1 {
        return None;
    }
    if x.sign_bit() != sign {
        x = x.negate();
    }
    Some((x, y))
}

/// `[s]B`, encoded. Constant time in `s`.
pub(crate) fn mul_base_encoded(s: Scalar) -> [u8; 32] {
    s2n_bignum_or!(
        {
            let mut bytes = s.to_bytes();
            let encoded = crate::s2n_bignum::curve25519::edwards25519_mul_base(&bytes);
            bytes.zeroize();
            encoded
        },
        Point::mul_base(s).encode(),
    )
}

/// `[a]B + [b]Q`, encoded. Variable time: public inputs only.
pub(crate) fn mul_double_base_encoded(a: Scalar, b: Scalar, q: Affine) -> [u8; 32] {
    s2n_bignum_or!(
        crate::s2n_bignum::curve25519::edwards25519_mul_double_base(
            &a.to_bytes(),
            &b.to_bytes(),
            &[q.0.to_bytes(), q.1.to_bytes()],
        ),
        Point::vartime_mul_double_base(a, b, &Point::from_affine(q)).encode(),
    )
}

impl Add for Point {
    type Output = Self;

    fn add(self, rhs: Self) -> Self {
        Self::add(self, rhs)
    }
}

impl Select for Point {
    fn select(a: &Self, b: &Self, choice: Choice) -> Self {
        Self {
            x: Fe::select(&a.x, &b.x, choice),
            y: Fe::select(&a.y, &b.y, choice),
            z: Fe::select(&a.z, &b.z, choice),
            t: Fe::select(&a.t, &b.t, choice),
        }
    }
}

/// Row `i` (flattened) is `[(j + 1) 256^i]B` for `j < 8`, computed at
/// compile time. Quarters keep the builder's arrays small.
static BASE_TABLE: [[[Point; 8]; 8]; 4] = [rows(0), rows(8), rows(16), rows(24)];

/// `B, [3]B, ..., [15]B`.
static BASE_ODD: [Point; 8] = odd_multiples(&Point::BASE);

/// Rows `first..first + 8` of [`BASE_TABLE`].
const fn rows(first: u32) -> [[Point; 8]; 8] {
    let mut base = Point::BASE;
    let mut skipped = 0;
    while skipped < first {
        base = base.mul_by_16().mul_by_16();
        skipped = skipped.wrapping_add(1);
    }
    let mut out = [[Point::IDENTITY; 8]; 8];
    let mut rows: &mut [[Point; 8]] = &mut out;
    while let [row, rest @ ..] = rows {
        let mut multiple = base;
        let mut entries: &mut [Point] = row;
        while let [entry, more @ ..] = entries {
            *entry = multiple;
            multiple = multiple.add(base);
            entries = more;
        }
        base = base.mul_by_16().mul_by_16();
        rows = rest;
    }
    out
}

/// `P, [3]P, ..., [15]P`.
const fn odd_multiples(p: &Point) -> [Point; 8] {
    let p2 = p.double();
    let mut out = [*p; 8];
    let mut next = *p;
    let mut entries: &mut [Point] = &mut out;
    while let [entry, more @ ..] = entries {
        *entry = next;
        next = next.add(p2);
        entries = more;
    }
    out
}

/// `[d]P` for `-8 <= d <= 8`, from `row = [P, [2]P, ..., [8]P]`, scanning
/// every entry.
pub(crate) fn select_signed(row: &[Point; 8], digit: i8) -> Point {
    let sign = digit >> 7;
    let magnitude = (digit ^ sign).wrapping_sub(sign).cast_unsigned();
    let p = (1u8..).zip(row).fold(Point::IDENTITY, |out, (i, entry)| {
        Point::select(&out, entry, Choice::equal(i, magnitude))
    });
    Point::select(&p, &p.negate(), Choice::from_bit(sign.cast_unsigned() & 1))
}

/// The 64 signed radix-16 digits of `s`, least significant first, each in
/// [-8, 8). `s < 2^253`, so the top digit takes the last carry and stays
/// below 8.
fn signed_digits(s: Scalar) -> [i8; 64] {
    let mut bytes = s.to_bytes();
    let mut out = [0i8; 64];
    for (pair, &byte) in out.as_chunks_mut::<2>().0.iter_mut().zip(&bytes) {
        *pair = [byte & 0x0f, byte >> 4].map(u8::cast_signed);
    }
    bytes.zeroize();
    let mut carry = 0i8;
    for digit in &mut out {
        let v = digit.wrapping_add(carry);
        carry = v.wrapping_add(8) >> 4;
        *digit = v.wrapping_sub(carry << 4);
    }
    out
}

/// The width-5 non-adjacent form of `s`, least significant first: each
/// nonzero digit is odd, in [-15, 15], and followed by at least four zeros.
fn naf(s: Scalar) -> [i8; 256] {
    let [lo, hi] = halves16(s.to_bytes());
    let (mut lo, mut hi) = (u128::from_le_bytes(lo), u128::from_le_bytes(hi));
    let mut out = [0; 256];
    for digit in &mut out {
        if lo & 1 == 1 {
            // Subtracting the signed window clears the low five bits.
            let window = lo & 31;
            let small = i8::try_from(window).unwrap_or(0);
            let carry;
            if window < 16 {
                *digit = small;
                (lo, carry) = lo.overflowing_sub(window);
                hi = hi.wrapping_sub(u128::from(carry));
            } else {
                *digit = small.wrapping_sub(32);
                (lo, carry) = lo.overflowing_add(32u128.wrapping_sub(window));
                hi = hi.wrapping_add(u128::from(carry));
            }
        }
        lo = lo >> 1 | hi << 127;
        hi >>= 1;
    }
    out
}

fn halves16(bytes: [u8; 32]) -> [[u8; 16]; 2] {
    let mut out = [[0; 16]; 2];
    for (half, chunk) in out.iter_mut().zip(bytes.as_chunks::<16>().0) {
        *half = *chunk;
    }
    out
}
