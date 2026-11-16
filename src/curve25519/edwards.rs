//! The edwards25519 group, `-x^2 + y^2 = 1 + d x^2 y^2`, in the
//! coordinates of ref10 and curve25519-dalek: extended `(X : Y : Z : T)`
//! with `x = X/Z`, `y = Y/Z`, `xy = T/Z` ([`Point`]); projective `(X : Y :
//! Z)` for doubling; completed `((X : Z), (Y : T))`, the output of every
//! addition and doubling; and the Niels forms `(y + x, y - x, 2dxy)` of an
//! addend, affine ([`Niels`]) or projective.
//!
//! Addition uses the unified formulas of Hisil, Wong, Carter and Dawson
//! (2008), which are complete on this curve: no special cases, so no
//! branches. [`Point::mul_base`] is constant time in the scalar;
//! [`Point::vartime_mul_double_base`] is for public inputs only.

use super::field::{Fe, Loose};
use super::scalar::Scalar;
use crate::platform::cpu::CurveTier;
use crate::platform::ct::{Choice, Select};
use crate::platform::zeroize::{Zeroize, overwrite};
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

/// `(X : Y : Z)`, the input of a doubling.
#[derive(Clone, Copy)]
struct Projective {
    x: Fe,
    y: Fe,
    z: Fe,
}

/// `x = X/Z`, `y = Y/T`: the sum or double before its last multiplications.
struct Completed {
    x: Loose,
    y: Loose,
    z: Loose,
    t: Loose,
}

/// `(Y + X, Y - X, Z, 2dT)`, an addend with its first steps done.
#[derive(Clone, Copy)]
struct Cached {
    y_plus_x: Loose,
    y_minus_x: Loose,
    z: Fe,
    t2d: Fe,
}

/// `(y + x, y - x, 2dxy)`, an affine addend: one multiplication cheaper
/// than [`Cached`]. The identity is `(1, 1, 0)`.
#[derive(Clone, Copy)]
pub(crate) struct Niels {
    y_plus_x: Fe,
    y_minus_x: Fe,
    xy2d: Fe,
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
        encode_affine(self.to_affine())
    }

    pub(crate) fn to_affine(self) -> Affine {
        let z_inv = self.z.invert();
        (self.x * z_inv, self.y * z_inv)
    }

    #[cfg(test)]
    pub(crate) const fn negate(&self) -> Self {
        Self {
            x: self.x.negate(),
            t: self.t.negate(),
            ..*self
        }
    }

    const fn projective(&self) -> Projective {
        Projective {
            x: self.x,
            y: self.y,
            z: self.z,
        }
    }

    const fn cached(&self) -> Cached {
        Cached {
            y_plus_x: self.y.add_loose(self.x),
            y_minus_x: self.y.sub_loose(self.x),
            z: self.z,
            t2d: self.t.mul(D2),
        }
    }

    pub(crate) const fn double(&self) -> Self {
        self.projective().double().point()
    }

    /// Whether `[8]P` is the identity. Variable time: public inputs only.
    pub(crate) fn has_small_order(&self) -> bool {
        let p = self.double().double().double();
        p.x.vartime_eq(Fe::ZERO) && p.y.vartime_eq(p.z)
    }

    pub(crate) const fn add(self, rhs: Self) -> Self {
        self.add_cached(&rhs.cached()).point()
    }

    /// add-2008-hwcd-3, its `e`, `f`, `g`, `h` as the completed `X`, `T`,
    /// `Z`, `Y`.
    const fn add_cached(&self, rhs: &Cached) -> Completed {
        let minus = self.y.sub_loose(self.x).mul(rhs.y_minus_x);
        let plus = self.y.add_loose(self.x).mul(rhs.y_plus_x);
        let tt = self.t.mul(rhs.t2d);
        let zz2 = self.z.add_loose(self.z).mul(rhs.z.relax());
        Completed {
            x: plus.sub_loose(minus),
            y: plus.add_loose(minus),
            z: zz2.add_loose(tt),
            t: zz2.sub_loose(tt),
        }
    }

    /// madd-2008-hwcd-3: [`Self::add_cached`] with `Z = 1`.
    const fn add_niels(&self, rhs: &Niels) -> Completed {
        let minus = self.y.sub_loose(self.x).mul(rhs.y_minus_x.relax());
        let plus = self.y.add_loose(self.x).mul(rhs.y_plus_x.relax());
        let tt = self.t.mul(rhs.xy2d);
        let z2 = self.z.add(self.z);
        Completed {
            x: plus.sub_loose(minus),
            y: plus.add_loose(minus),
            z: z2.add_loose(tt),
            t: z2.sub_loose(tt),
        }
    }

    const fn mul_by_16(&self) -> Self {
        let p = self.projective().double().projective();
        p.double()
            .projective()
            .double()
            .projective()
            .double()
            .point()
    }

    /// `[s]B`, constant time in `s`: s2n-bignum's where [`CurveTier`] has
    /// it, else [`Self::fiat_mul_base`].
    pub(crate) fn mul_base(s: Scalar) -> Self {
        s2n_mul_base(s).map_or_else(|| Self::fiat_mul_base(s), Self::from_affine)
    }

    /// [`Self::mul_base`], affine.
    pub(crate) fn mul_base_affine(s: Scalar) -> Affine {
        s2n_mul_base(s).unwrap_or_else(|| Self::fiat_mul_base(s).to_affine())
    }

    /// `[s]B`, constant time in `s`. With signed radix-16 digits `e_i`,
    /// `[s]B = sum_even + [16] sum_odd`, where row `i` of [`BASE_TABLE`]
    /// serves digits `2i` and `2i + 1`.
    pub(super) fn fiat_mul_base(s: Scalar) -> Self {
        let mut digits = signed_digits(s);
        let (mut even, mut odd) = (Self::IDENTITY, Self::IDENTITY);
        for (row, &[e0, e1]) in BASE_TABLE.iter().zip(digits.as_chunks::<2>().0) {
            even = even.add_niels(&select_signed(row, e0)).point();
            odd = odd.add_niels(&select_signed(row, e1)).point();
        }
        overwrite(&mut digits, [0; 64]);
        odd.mul_by_16() + even
    }

    /// `self + entry`, for an entry of a [`Niels`] table.
    #[cfg(glomar_audit)]
    pub(crate) const fn add_affine(&self, entry: &Niels) -> Self {
        self.add_niels(entry).point()
    }

    /// `[a]B + [b]Q` for `Q` on the curve: s2n-bignum's where [`CurveTier`]
    /// has it, else [`Self::fiat_vartime_mul_double_base`]. Variable time:
    /// public inputs only.
    pub(crate) fn vartime_mul_double_base(a: Scalar, b: Scalar, q: Affine) -> Affine {
        match CurveTier::get() {
            #[cfg(all(
                target_arch = "x86_64",
                unix,
                not(target_vendor = "apple"),
                target_pointer_width = "64",
                not(kani)
            ))]
            CurveTier::S2nAdx(t) => from_s2n(crate::platform::asm::s2n::ed25519_double_base(
                t,
                &b.to_bytes(),
                &[q.0.to_bytes(), q.1.to_bytes()],
                &a.to_bytes(),
            )),
            #[cfg(all(
                target_arch = "aarch64",
                target_endian = "little",
                target_pointer_width = "64",
                unix,
                not(target_vendor = "apple"),
                not(kani)
            ))]
            CurveTier::S2nArm(t) => from_s2n(crate::platform::asm::s2n::ed25519_double_base(
                t,
                &b.to_bytes(),
                &[q.0.to_bytes(), q.1.to_bytes()],
                &a.to_bytes(),
            )),
            CurveTier::FiatCurve(_) => {
                Self::fiat_vartime_mul_double_base(a, b, &Self::from_affine(q)).to_affine()
            }
        }
    }

    /// `[a]B + [b]Q` by interleaved NAFs, of width 8 for `B` (from the
    /// static [`BASE_ODD`]) and 5 for `Q`. Variable time: public inputs
    /// only.
    pub(super) fn fiat_vartime_mul_double_base(a: Scalar, b: Scalar, q: &Self) -> Self {
        let (na, nb) = (naf(a, 8), naf(b, 5));
        let tq = odd_multiples(q);
        let Some(top) = na.iter().zip(&nb).rposition(|(&x, &y)| x != 0 || y != 0) else {
            return Self::IDENTITY;
        };
        let mut acc = Completed::IDENTITY;
        for (&da, &db) in na.iter().zip(&nb).take(top.wrapping_add(1)).rev() {
            acc = acc.projective().double();
            if let Some(entry) = BASE_ODD.get(usize::from(da.unsigned_abs() >> 1))
                && da != 0
            {
                let entry = if da < 0 { entry.negate() } else { *entry };
                acc = acc.point().add_niels(&entry);
            }
            if let Some(entry) = tq.get(usize::from(db.unsigned_abs() >> 1))
                && db != 0
            {
                let entry = if db < 0 { entry.negate() } else { *entry };
                acc = acc.point().add_cached(&entry);
            }
        }
        acc.point()
    }

    /// The Curve25519 u-coordinate, `(1 + y) / (1 - y)` (RFC 7748 §4.1).
    pub(crate) fn to_montgomery_u(self) -> [u8; 32] {
        ((self.z + self.y) * (self.z - self.y).invert()).to_bytes()
    }
}

impl Projective {
    /// dbl-2008-hwcd with `a = -1`.
    const fn double(&self) -> Completed {
        let xx = self.x.square();
        let yy = self.y.square();
        let zz = self.z.square();
        let zz2 = zz.add(zz);
        let sum_squared = self.x.add_loose(self.y).square();
        let yy_plus_xx = yy.add(xx);
        let yy_minus_xx = yy.sub(xx);
        Completed {
            x: sum_squared.sub_loose(yy_plus_xx),
            y: yy_plus_xx.relax(),
            z: yy_minus_xx.relax(),
            t: zz2.sub_loose(yy_minus_xx),
        }
    }
}

impl Completed {
    /// `x = 0/1`, `y = 1/1`.
    const IDENTITY: Self = Self {
        x: Fe::ZERO.relax(),
        y: Fe::ONE.relax(),
        z: Fe::ONE.relax(),
        t: Fe::ONE.relax(),
    };

    const fn point(&self) -> Point {
        Point {
            x: self.x.mul(self.t),
            y: self.y.mul(self.z),
            z: self.z.mul(self.t),
            t: self.x.mul(self.y),
        }
    }

    /// Without `T`, for a doubling next.
    const fn projective(&self) -> Projective {
        Projective {
            x: self.x.mul(self.t),
            y: self.y.mul(self.z),
            z: self.z.mul(self.t),
        }
    }
}

impl Cached {
    const fn negate(&self) -> Self {
        Self {
            y_plus_x: self.y_minus_x,
            y_minus_x: self.y_plus_x,
            t2d: self.t2d.negate(),
            ..*self
        }
    }
}

impl Niels {
    const IDENTITY: Self = Self {
        y_plus_x: Fe::ONE,
        y_minus_x: Fe::ONE,
        xy2d: Fe::ZERO,
    };

    /// `P` in affine Niels form, given `1/Z`.
    const fn from_point(p: &Point, z_inv: Fe) -> Self {
        let (x, y) = (p.x.mul(z_inv), p.y.mul(z_inv));
        Self {
            y_plus_x: y.add(x),
            y_minus_x: y.sub(x),
            xy2d: x.mul(y).mul(D2),
        }
    }

    /// `P` in affine Niels form, by its own inversion.
    #[cfg(glomar_audit)]
    pub(crate) const fn from_point_slow(p: &Point) -> Self {
        Self::from_point(p, p.z.invert())
    }

    pub(crate) const fn negate(&self) -> Self {
        Self {
            y_plus_x: self.y_minus_x,
            y_minus_x: self.y_plus_x,
            xy2d: self.xy2d.negate(),
        }
    }
}

/// An affine point `(x, y)`.
pub(crate) type Affine = (Fe, Fe);

/// RFC 8032 §5.1.2.
pub(crate) const fn encode_affine((x, y): Affine) -> [u8; 32] {
    let mut out = y.to_bytes();
    out[31] |= x.sign_bit() << 7;
    out
}

/// `[s]B` by s2n-bignum's proven code, where [`CurveTier`] has it.
fn s2n_mul_base(s: Scalar) -> Option<Affine> {
    let mut scalar = s.to_bytes();
    let out = match CurveTier::get() {
        #[cfg(all(
            target_arch = "x86_64",
            unix,
            not(target_vendor = "apple"),
            target_pointer_width = "64",
            not(kani)
        ))]
        CurveTier::S2nAdx(t) => Some(crate::platform::asm::s2n::ed25519_base(t, &scalar)),
        #[cfg(all(
            target_arch = "aarch64",
            target_endian = "little",
            target_pointer_width = "64",
            unix,
            not(target_vendor = "apple"),
            not(kani)
        ))]
        CurveTier::S2nArm(t) => Some(crate::platform::asm::s2n::ed25519_base(t, &scalar)),
        CurveTier::FiatCurve(_) => None,
    };
    scalar.zeroize();
    out.map(from_s2n)
}

/// s2n-bignum's affine `(x, y)`, little-endian and below `p`.
fn from_s2n(mut out: [[u8; 32]; 2]) -> Affine {
    let point = (Fe::from_bytes(&out[0]), Fe::from_bytes(&out[1]));
    for coordinate in &mut out {
        coordinate.zeroize();
    }
    point
}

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

impl Select for Niels {
    fn select(a: &Self, b: &Self, choice: Choice) -> Self {
        Self {
            y_plus_x: Fe::select(&a.y_plus_x, &b.y_plus_x, choice),
            y_minus_x: Fe::select(&a.y_minus_x, &b.y_minus_x, choice),
            xy2d: Fe::select(&a.xy2d, &b.xy2d, choice),
        }
    }
}

/// Row `i` is `[(j + 1) 256^i]B` for `j < 8`, computed at compile time.
static BASE_TABLE: [[Niels; 8]; 32] = {
    let mut base = Point::BASE;
    let mut out = [[Niels::IDENTITY; 8]; 32];
    let mut rows: &mut [[Niels; 8]] = &mut out;
    while let [row, rest @ ..] = rows {
        let mut points = [base; 8];
        let mut multiple = base;
        let mut entries: &mut [Point] = &mut points;
        while let [entry, more @ ..] = entries {
            *entry = multiple;
            multiple = multiple.add(base);
            entries = more;
        }
        *row = normalize(&points);
        base = base.mul_by_16().mul_by_16();
        rows = rest;
    }
    out
};

/// `B, [3]B, ..., [127]B`, for width-8 NAF digits.
static BASE_ODD: [Niels; 64] = {
    let b2 = Point::BASE.double();
    let mut points = [Point::BASE; 64];
    let mut next = Point::BASE;
    let mut entries: &mut [Point] = &mut points;
    while let [entry, more @ ..] = entries {
        *entry = next;
        next = next.add(b2);
        entries = more;
    }
    normalize(&points)
};

/// `points` in affine Niels form, by Montgomery's simultaneous inversion:
/// one inversion and three multiplications per point.
const fn normalize<const N: usize>(points: &[Point; N]) -> [Niels; N] {
    // prefix[i] = z_0 ... z_{i-1}.
    let mut prefix = [Fe::ONE; N];
    let mut product = Fe::ONE;
    let (mut src, mut dst): (&[Point], &mut [Fe]) = (points, &mut prefix);
    while let ([p, more @ ..], [slot, rest @ ..]) = (src, dst) {
        *slot = product;
        product = product.mul(p.z);
        (src, dst) = (more, rest);
    }
    // inverse = 1 / (z_0 ... z_i) on reaching entry i from the top.
    let mut inverse = product.invert();
    let mut out = [Niels::IDENTITY; N];
    let (mut src, mut pre, mut dst): (&[Point], &[Fe], &mut [Niels]) = (points, &prefix, &mut out);
    while let ([more @ .., p], [pre_rest @ .., before], [rest @ .., slot]) = (src, pre, dst) {
        *slot = Niels::from_point(p, inverse.mul(*before));
        inverse = inverse.mul(p.z);
        (src, pre, dst) = (more, pre_rest, rest);
    }
    out
}

/// `Q, [3]Q, ..., [15]Q`.
fn odd_multiples(q: &Point) -> [Cached; 8] {
    let q2 = q.double();
    let mut out = [q.cached(); 8];
    let mut next = *q;
    // Not `skip(1)`: at opt-level z its length is a `div`, which asm-audit refuses.
    for entry in &mut out {
        *entry = next.cached();
        next = next + q2;
    }
    out
}

/// `[d]P` for `-8 <= d <= 8`, from `row = [P, [2]P, ..., [8]P]`, scanning
/// every entry.
pub(crate) fn select_signed(row: &[Niels; 8], digit: i8) -> Niels {
    let sign = digit >> 7;
    let magnitude = (digit ^ sign).wrapping_sub(sign).cast_unsigned();
    let p = (1u8..).zip(row).fold(Niels::IDENTITY, |out, (i, entry)| {
        Niels::select(&out, entry, Choice::equal(i, magnitude))
    });
    Niels::select(&p, &p.negate(), Choice::from_bit(sign.cast_unsigned() & 1))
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

/// The width-`w` non-adjacent form of `s`, least significant first: each
/// nonzero digit is odd, below `2^(w - 1)` in magnitude, and followed by at
/// least `w - 1` zeros. `w` is at most 8.
fn naf(s: Scalar, w: u32) -> [i8; 256] {
    let [lo, hi] = halves16(s.to_bytes());
    let (mut lo, mut hi) = (u128::from_le_bytes(lo), u128::from_le_bytes(hi));
    let (width, half) = (1u128 << w, 1u128 << w.wrapping_sub(1));
    let mut out = [0; 256];
    for digit in &mut out {
        if lo & 1 == 1 {
            // Subtracting the signed window clears the low `w` bits.
            let window = lo & width.wrapping_sub(1);
            let carry;
            if window < half {
                *digit = i8::try_from(window).unwrap_or(0);
                (lo, carry) = lo.overflowing_sub(window);
                hi = hi.wrapping_sub(u128::from(carry));
            } else {
                let negative = width.wrapping_sub(window);
                *digit = i8::try_from(negative).map_or(0, i8::wrapping_neg);
                (lo, carry) = lo.overflowing_add(negative);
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
