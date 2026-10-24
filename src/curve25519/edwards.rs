//! The edwards25519 group, `-x^2 + y^2 = 1 + d x^2 y^2`, in extended
//! coordinates (X : Y : Z : T) with `x = X/Z`, `y = Y/Z`, `xy = T/Z`.
//!
//! Addition uses the unified formulas of Hisil, Wong, Carter and Dawson
//! (2008), which are complete on this curve: no special cases, so no
//! branches. Scalar multiplication is constant time in the scalar.

use super::field::Fe;
use super::scalar::Scalar;
use crate::ct::{Choice, Select};
use core::ops::{Add, Mul};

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

    /// RFC 8032 §5.1.3. `None` for non-canonical `y`, points off the curve,
    /// and `x = 0` with the sign bit set. Variable time: public inputs only.
    pub(crate) fn decode(encoded: &[u8; 32]) -> Option<Self> {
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
        Some(Self {
            x,
            y,
            z: Fe::ONE,
            t: x * y,
        })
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
    pub(crate) fn double(&self) -> Self {
        let xx = self.x.square();
        let yy = self.y.square();
        let zz = self.z.square();
        let e = (self.x + self.y).square() - xx - yy;
        let g = yy - xx;
        let f = g - (zz + zz);
        let h = (xx + yy).negate();
        Self {
            x: e * f,
            y: g * h,
            z: f * g,
            t: e * h,
        }
    }

    /// `[a]P + [b]Q` with shared doublings.
    pub(crate) fn mul_double(a: Scalar, p: &Self, b: Scalar, q: &Self) -> Self {
        let (tp, tq) = (Table::new(p), Table::new(q));
        digits(a)
            .iter()
            .rev()
            .zip(digits(b).iter().rev())
            .fold(Self::IDENTITY, |acc, (&da, &db)| {
                acc.mul_by_16() + tp.select(da) + tq.select(db)
            })
    }

    fn mul_by_16(self) -> Self {
        self.double().double().double().double()
    }
}

impl Add for Point {
    type Output = Self;

    /// add-2008-hwcd-3; `e`, `f`, `g`, `h` as in the EFD.
    fn add(self, rhs: Self) -> Self {
        let minus = (self.y - self.x) * (rhs.y - rhs.x);
        let plus = (self.y + self.x) * (rhs.y + rhs.x);
        let tt = self.t * D2 * rhs.t;
        let zz = self.z * rhs.z;
        let (e, f, g, h) = (plus - minus, zz + zz - tt, zz + zz + tt, plus + minus);
        Self {
            x: e * f,
            y: g * h,
            z: f * g,
            t: e * h,
        }
    }
}

/// `[s]P`, constant time in `s`: a fixed 4-bit window.
impl Mul<Scalar> for Point {
    type Output = Self;

    fn mul(self, s: Scalar) -> Self {
        let table = Table::new(&self);
        digits(s).iter().rev().fold(Self::IDENTITY, |acc, &digit| {
            acc.mul_by_16() + table.select(digit)
        })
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

/// `[0]P, [1]P, ..., [15]P`, read with a scan over every entry.
pub(crate) struct Table([Point; 16]);

impl Table {
    pub(crate) fn new(p: &Point) -> Self {
        let mut table = [Point::IDENTITY; 16];
        let mut acc = Point::IDENTITY;
        for entry in &mut table {
            *entry = acc;
            acc = acc + *p;
        }
        Self(table)
    }

    pub(crate) fn select(&self, digit: u8) -> Point {
        (0u8..)
            .zip(&self.0)
            .fold(Point::IDENTITY, |out, (i, entry)| {
                Point::select(&out, entry, Choice::equal(i, digit))
            })
    }
}

/// The 64 base-16 digits of `s`, least significant first.
fn digits(s: Scalar) -> [u8; 64] {
    let mut out = [0; 64];
    for (pair, byte) in out.as_chunks_mut::<2>().0.iter_mut().zip(s.to_bytes()) {
        *pair = [byte & 0x0f, byte >> 4];
    }
    out
}
