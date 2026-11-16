//! The edwards448 group, `x^2 + y^2 = 1 + d x^2 y^2` with `d = -39081`, in
//! extended coordinates `(X : Y : Z : T)` with `x = X/Z`, `y = Y/Z`,
//! `xy = T/Z` ([`Point`]); projective `(X : Y : Z)` for doubling; and
//! completed `((X : Z), (Y : T))`, the output of every addition and doubling,
//! as in the edwards25519 module.
//!
//! Addition and doubling are those of Hisil, Wong, Carter and Dawson (2008)
//! for `a = 1`. With `a` a square and `d` not, they are complete: no special
//! cases, so no branches. [`Point::mul_base`] is constant time in the
//! scalar; [`Point::vartime_mul_double_base`] is for public inputs only.

use super::field::{Fe, Loose};
use super::scalar::{Scalar, to_le};
use crate::field::{Field, hex, reversed, wnaf};
use crate::platform::ct::{Choice, Select};
use crate::platform::zeroize::{Zeroize, overwrite};

/// `d = -39081`.
pub(super) const D: Fe = Fe::from_le(&reversed(&hex(
    "fffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffffffffffffffffffffffffffffffffffffffffffffffff6756",
)));

#[derive(Clone, Copy)]
pub(crate) struct Point {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

/// `(X : Y : Z)`, the input of a doubling.
struct Projective {
    x: Fe,
    y: Fe,
    z: Fe,
}

/// `x = X/Z`, `y = Y/T`: a sum or double before its last multiplications.
struct Completed {
    x: Loose,
    y: Loose,
    z: Loose,
    t: Loose,
}

/// `(X : Y : Z : dT)`, an addend.
#[derive(Clone, Copy)]
struct Cached {
    x: Fe,
    y: Fe,
    z: Fe,
    dt: Fe,
}

/// `(x, y, dxy)`, an affine addend, or one scaled by the comb's `λ`.
#[derive(Clone, Copy)]
struct Affine {
    x: Fe,
    y: Fe,
    dxy: Fe,
}

impl Point {
    pub(crate) const IDENTITY: Self = Self {
        x: Fe::ZERO,
        y: Fe::ONE,
        z: Fe::ONE,
        t: Fe::ZERO,
    };

    /// The RFC 8032 §5.2 base point B.
    pub(crate) const BASE: Self = Self::from_affine(
        Fe::from_le(&reversed(&hex(
            "4f1970c66bed0ded221d15a622bf36da9e146570470f1767ea6de324a3d3a46412ae1af72ab66511433b80e18b00938e2626a82bc70cc05e",
        ))),
        Fe::from_le(&reversed(&hex(
            "693f46716eb6bc248876203756c9c7624bea73736ca3984087789c1e05a0c2d73ad3ff1ce67c39c4fdbd132c4ed7c8ad9808795bf230fa14",
        ))),
    );

    const fn from_affine(x: Fe, y: Fe) -> Self {
        Self {
            x,
            y,
            z: Fe::ONE,
            t: x.relax().mul(y.relax()),
        }
    }

    pub(crate) const fn negate(&self) -> Self {
        Self {
            x: self.x.negate(),
            t: self.t.negate(),
            ..*self
        }
    }

    pub(crate) const fn add(&self, rhs: &Self) -> Self {
        self.add_cached(&rhs.cached()).point()
    }

    pub(crate) const fn double(&self) -> Self {
        self.projective().double().point()
    }

    /// `[2^k]P`.
    const fn mul_pow2(&self, k: usize) -> Self {
        let mut p = *self;
        let mut i = 0;
        while i < k {
            p = p.double();
            i = i.wrapping_add(1);
        }
        p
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
            x: self.x,
            y: self.y,
            z: self.z,
            dt: self.t.relax().mul(D.relax()),
        }
    }

    /// add-2008-hwcd for `a = 1`.
    const fn add_cached(&self, rhs: &Cached) -> Completed {
        let tt = self.t.relax().mul(rhs.dt.relax());
        let zz = self.z.relax().mul(rhs.z.relax());
        self.add_with((rhs.x, rhs.y), tt, zz)
    }

    /// [`Self::add_cached`] with `Z = 1`.
    const fn add_affine(&self, rhs: &Affine) -> Completed {
        let tt = self.t.relax().mul(rhs.dxy.relax());
        self.add_with((rhs.x, rhs.y), tt, self.z)
    }

    /// The sum `(XY' + YX') / (ZZ' + dTT')`, `(YY' - XX') / (ZZ' - dTT')`,
    /// given the addend's `X'` and `Y'`, `dTT'` and `ZZ'`.
    const fn add_with(&self, (x2, y2): (Fe, Fe), tt: Fe, zz: Fe) -> Completed {
        let xx = self.x.relax().mul(x2.relax());
        let yy = self.y.relax().mul(y2.relax());
        let cross = self.x.add_loose(self.y).mul(x2.add_loose(y2));
        Completed {
            x: cross.sub_loose(xx.add_loose(yy).carry()),
            y: yy.sub_loose(xx),
            z: zz.add_loose(tt),
            t: zz.sub_loose(tt),
        }
    }

    /// Whether `[4]P` is the identity. Variable time: public inputs only.
    pub(crate) fn has_small_order(&self) -> bool {
        let p = self.double().double();
        p.x.to_le() == [0; 56] && p.y.sub(&p.z).to_le() == [0; 56]
    }

    /// RFC 8032 §5.2.2.
    pub(crate) fn encode(&self) -> [u8; 57] {
        let z_inv = self.z.invert();
        let mut out = [0; 57];
        out.iter_mut()
            .zip(self.y.mul(&z_inv).to_le())
            .for_each(|(o, b)| *o = b);
        if let Some(last) = out.last_mut() {
            *last = self.x.mul(&z_inv).sign_bit() << 7;
        }
        out
    }

    /// RFC 8032 §5.2.3. `None` for non-canonical `y`, points off the curve,
    /// stray bits in the last byte, and `x = 0` with the sign bit set.
    /// Variable time: public inputs only.
    pub(crate) fn decode(encoded: &[u8; 57]) -> Option<Self> {
        let Some((y, &[last])) = encoded.split_first_chunk::<56>() else {
            return None;
        };
        if last & 0x7f != 0 {
            return None;
        }
        let sign = last >> 7;
        let y = Fe::from_canonical_le(y)?;

        // x^2 = u / v; candidate x = u^3 v (u^5 v^3)^((p - 3) / 4).
        let yy = y.square();
        let u = yy.sub(&Fe::ONE);
        let v = D.mul(&yy).sub(&Fe::ONE);
        let u3v = u.square().mul(&u).mul(&v);
        let u5v3 = u3v.mul(&u.square()).mul(&v.square());
        let mut x = u3v.mul(&u5v3.pow_p34());
        if !v.mul(&x.square()).vartime_eq(&u) {
            return None;
        }
        if x.vartime_eq(&Fe::ZERO) && sign == 1 {
            return None;
        }
        if x.sign_bit() != sign {
            x = x.negate();
        }
        Some(Self::from_affine(x, y))
    }

    /// `[k]B`, constant time in `k`, by a signed comb (Hamburg, "Fast and
    /// compact elliptic-curve cryptography", ePrint 2012/309) of
    /// [`TABLES`] tables of [`TEETH`] teeth, [`SPACING`] apart. Bit `i` of
    /// `s = (k + 2^450 - 1) / 2 mod L` stands for `±2^i`, so the 450 bits
    /// sum to `2s - (2^450 - 1) = k`, and column `c` adds, from table `b`,
    /// the entry for the bits `225b + 45j + c`.
    ///
    /// The static entries are scaled by a [`blind`] `λ` first, as
    /// `(λx : λy : λ : λxy)`, so no selected entry is the same bytes on two
    /// calls (TEE.fail).
    pub(crate) fn mul_base(k: &Scalar) -> Self {
        let mut lambda = blind(k);
        let mut s = k.add(&COMB_OFFSET).mul(&HALF);
        let mut le = to_le(&s);
        s.zeroize();
        let mut table = [[Affine::ZERO; COMB_LEN]; TABLES];
        for (entry, p) in table.iter_mut().flatten().zip(COMB.iter().flatten()) {
            *entry = p.scale(&lambda);
        }
        let firsts = (0usize..).map(|b| b.wrapping_mul(TEETH.wrapping_mul(SPACING)));
        let mut acc = Completed::IDENTITY;
        for column in (0..SPACING).rev() {
            acc = acc.projective().double();
            for (row, first) in table.iter().zip(firsts.clone()) {
                let entry = comb_entry(row, &le, first.wrapping_add(column), &lambda);
                acc = acc.point().add_cached(&entry);
            }
        }
        lambda.zeroize();
        le.zeroize();
        overwrite(&mut table, [[Affine::ZERO; COMB_LEN]; TABLES]);
        acc.point()
    }

    /// The u-coordinate of the image on Curve448 under RFC 7748 §4.2's
    /// 4-isogeny, `u = y^2 / x^2`. It maps `B` to `u = 5`, so `[k]B` to
    /// X448's `[k]5`; the identity gives 0, as X448 does.
    pub(crate) fn to_montgomery_u(self) -> [u8; 56] {
        self.y.mul(&self.x.invert()).square().to_le()
    }

    /// `[a]B + [b]Q` by interleaved NAFs, of width [`BASE_WIDTH`] for `B`
    /// (from the static [`BASE_ODD`]) and 5 for `Q`. Variable time: public
    /// inputs only.
    pub(crate) fn vartime_mul_double_base(a: &Scalar, b: &Scalar, q: &Self) -> Self {
        let tq = odd_multiples(q);
        let (a, b) = (to_le(a), to_le(b));
        let na: [i8; NAF_LEN] = wnaf(BASE_WIDTH, |i| naf_bit(&a, i));
        let nb: [i8; NAF_LEN] = wnaf(5, |i| naf_bit(&b, i));
        let Some(top) = na.iter().zip(&nb).rposition(|(&x, &y)| x != 0 || y != 0) else {
            return Self::IDENTITY;
        };
        let mut acc = Completed::IDENTITY;
        for (&da, &db) in na.iter().zip(&nb).take(top.wrapping_add(1)).rev() {
            acc = acc.projective().double();
            let entry = BASE_ODD.get(usize::from(da.unsigned_abs() >> 1));
            if let Some(entry) = entry.filter(|_| da != 0) {
                acc = acc
                    .point()
                    .add_affine(&if da < 0 { entry.negate() } else { *entry });
            }
            let entry = tq.get(usize::from(db.unsigned_abs() >> 1));
            if let Some(entry) = entry.filter(|_| db != 0) {
                acc = acc
                    .point()
                    .add_cached(&if db < 0 { entry.negate() } else { *entry });
            }
        }
        acc.point()
    }
}

impl Projective {
    /// dbl-2008-hwcd for `a = 1`.
    const fn double(&self) -> Completed {
        let xx = self.x.square();
        let yy = self.y.square();
        let zz = self.z.square();
        let xx_plus_yy = xx.add_loose(yy).carry();
        Completed {
            x: self.x.add_loose(self.y).square().sub_loose(xx_plus_yy),
            y: xx.sub_loose(yy),
            z: xx_plus_yy.relax(),
            t: xx_plus_yy.sub_loose(zz.add_loose(zz).carry()),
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
            x: self.x.negate(),
            dt: self.dt.negate(),
            ..*self
        }
    }
}

impl Affine {
    const ZERO: Self = Self {
        x: Fe::ZERO,
        y: Fe::ZERO,
        dxy: Fe::ZERO,
    };

    /// `P` in affine form, given `1/Z`.
    const fn from_point(p: &Point, z_inv: Fe) -> Self {
        let (x, y) = (
            p.x.relax().mul(z_inv.relax()),
            p.y.relax().mul(z_inv.relax()),
        );
        Self {
            x,
            y,
            dxy: x.relax().mul(y.relax()).relax().mul(D.relax()),
        }
    }

    const fn negate(&self) -> Self {
        Self {
            x: self.x.negate(),
            y: self.y,
            dxy: self.dxy.negate(),
        }
    }

    fn scale(&self, lambda: &Fe) -> Self {
        Self {
            x: self.x.mul(lambda),
            y: self.y.mul(lambda),
            dxy: self.dxy.mul(lambda),
        }
    }
}

/// The comb's teeth per table, spacing and tables: `5 * 45 * 2 = 450` bits
/// cover the 446-bit scalars.
const TEETH: usize = 5;
const SPACING: usize = 45;
const TABLES: usize = 2;

/// The entries of a comb table, one per sign of the lower teeth.
const COMB_LEN: usize = 1 << (TEETH - 1);

/// `(2^450 - 1) mod L` and `1/2 mod L`, for [`Point::mul_base`]'s `s`.
const COMB_OFFSET: Scalar = Scalar::from_be_unchecked(&hex(
    "00000000000000000000000000000000000000000000000000000008335dc163bb124b65129c96fde933d8d723a70aadc873d6d54a7bb0cf",
));
const HALF: Scalar = Scalar::from_be_unchecked(&hex(
    "1fffffffffffffffffffffffffffffffffffffffffffffffffffffffbe6511f4e2276da4d76b1b4810b6613946e2c7aa91bc614955ac227a",
));

/// [`Point::mul_base`]'s tables, affine, computed at compile time. With
/// teeth `T_i = [2^(45i)]B`, entry `m` of table `b` is `T_(5b+4) +
/// Σ_{j<4} ±T_(5b+j)`, `+` where bit `j` of `m` is set. Each table and its
/// teeth are separate constants: one would exceed rustc's const-eval step
/// limit.
static COMB: [[Affine; COMB_LEN]; TABLES] = [comb_table(&TEETH_LOW.0), comb_table(&TEETH_HIGH.0)];

const TEETH_LOW: ([Point; TEETH], Point) = teeth(Point::BASE);
const TEETH_HIGH: ([Point; TEETH], Point) = teeth(TEETH_LOW.1);

/// `[2^(45j)]P` for `j < 5`, and `[2^225]P` to start the next table.
const fn teeth(p: Point) -> ([Point; TEETH], Point) {
    let mut out = [p; TEETH];
    let mut next = p;
    let mut slots: &mut [Point] = &mut out;
    while let [slot, more @ ..] = slots {
        *slot = next;
        next = next.mul_pow2(SPACING);
        slots = more;
    }
    (out, next)
}

const fn comb_table(teeth: &[Point; TEETH]) -> [Affine; COMB_LEN] {
    let mut entries = [Point::IDENTITY; COMB_LEN];
    let mut index = 0usize;
    let mut slots: &mut [Point] = &mut entries;
    while let [slot, more @ ..] = slots {
        let mut sum = Point::IDENTITY;
        let mut tooth = 0;
        let mut rest: &[Point] = teeth;
        while let [t, more_teeth @ ..] = rest {
            let positive = tooth == TEETH.wrapping_sub(1) || (index >> tooth) & 1 == 1;
            sum = sum.add(&if positive { *t } else { t.negate() });
            tooth = tooth.wrapping_add(1);
            rest = more_teeth;
        }
        *slot = sum;
        index = index.wrapping_add(1);
        slots = more;
    }
    normalize(&entries)
}

/// The NAF width for `B` in verification.
const BASE_WIDTH: u32 = 7;

/// `B, [3]B, ..., [63]B`, affine, for width-7 NAF digits.
static BASE_ODD: [Affine; 32] = {
    let b2 = Point::BASE.double();
    let mut points = [Point::BASE; 32];
    let mut next = Point::BASE;
    let mut entries: &mut [Point] = &mut points;
    while let [entry, more @ ..] = entries {
        *entry = next;
        next = next.add(&b2);
        entries = more;
    }
    normalize(&points)
};

/// `points` affine, by Montgomery's simultaneous inversion.
const fn normalize<const N: usize>(points: &[Point; N]) -> [Affine; N] {
    // prefix[i] = z_0 ... z_{i-1}.
    let mut prefix = [Fe::ONE; N];
    let mut product = Fe::ONE;
    let (mut src, mut dst): (&[Point], &mut [Fe]) = (points, &mut prefix);
    while let ([p, more @ ..], [slot, rest @ ..]) = (src, dst) {
        *slot = product;
        product = product.relax().mul(p.z.relax());
        (src, dst) = (more, rest);
    }
    // inverse = 1 / (z_0 ... z_i) on reaching entry i from the top.
    let mut inverse = product.invert();
    let mut out = [Affine::ZERO; N];
    let (mut src, mut pre, mut dst): (&[Point], &[Fe], &mut [Affine]) = (points, &prefix, &mut out);
    while let ([more @ .., p], [pre_rest @ .., before], [rest @ .., slot]) = (src, pre, dst) {
        *slot = Affine::from_point(p, inverse.relax().mul(before.relax()));
        inverse = inverse.relax().mul(p.z.relax());
        (src, pre, dst) = (more, pre_rest, rest);
    }
    out
}

/// The entry of `row` for comb column bits `first + 45j` of `s`, as an
/// addend with `Z = λ`. A clear top bit stands for the negated entry at the
/// complemented index. Constant time.
fn comb_entry(row: &[Affine; COMB_LEN], s: &[u8; 57], first: usize, lambda: &Fe) -> Cached {
    let bit = |tooth: usize| bit(s, first.wrapping_add(tooth.wrapping_mul(SPACING)));
    let top = bit(TEETH.wrapping_sub(1));
    let low = (0..TEETH.wrapping_sub(1))
        .rev()
        .fold(0u8, |index, tooth| (index << 1) | bit(tooth));
    let p = lookup(row, low ^ (top.wrapping_sub(1) & 0xf));
    let positive = Choice::from_bit(top);
    Cached {
        x: Fe::select(&p.x.negate(), &p.x, positive),
        y: p.y,
        z: *lambda,
        dt: Fe::select(&p.dxy.negate(), &p.dxy, positive),
    }
}

/// `k` as a nonzero field element (`L < p`, so nonzero for `k != 0`), by
/// which each table is scaled: `(λX : λY : λZ)` is the same point, but the
/// entries are no longer the same bytes on every call, which a bus observer
/// of deterministic memory encryption could tabulate (TEE.fail).
fn blind(k: &Scalar) -> Fe {
    let mut be = k.to_be();
    let (blind, _) = Fe::from_be_ct(be.get(..Fe::LEN).unwrap_or_default());
    be.zeroize();
    Fe::select(&blind, &Fe::ONE, blind.is_zero())
}

/// Bit `i` of the little-endian scalar `le`; zero past its end.
fn bit(le: &[u8; 57], i: usize) -> u8 {
    le.get(i >> 3).map_or(0, |b| (b >> (i & 7)) & 1)
}

/// [`bit`] for [`wnaf`]'s positions.
fn naf_bit(le: &[u8; 57], i: u32) -> u8 {
    usize::try_from(i).map_or(0, |i| bit(le, i))
}

/// `row[index]`, reading every entry.
fn lookup(row: &[Affine; COMB_LEN], index: u8) -> Affine {
    (1u8..).zip(&row[1..]).fold(row[0], |out, (i, p)| {
        Affine::select(&out, p, Choice::equal(i, index))
    })
}

/// A NAF digit per scalar bit, and a carry.
const NAF_LEN: usize = 8 * 57 + 1;

/// `Q, [3]Q, ..., [15]Q`.
fn odd_multiples(q: &Point) -> [Cached; 8] {
    let q2 = q.double();
    let mut out = [q.cached(); 8];
    let mut next = *q;
    for entry in out.iter_mut().skip(1) {
        next = next.add(&q2);
        *entry = next.cached();
    }
    out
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

impl Select for Affine {
    fn select(a: &Self, b: &Self, choice: Choice) -> Self {
        Self {
            x: Fe::select(&a.x, &b.x, choice),
            y: Fe::select(&a.y, &b.y, choice),
            dxy: Fe::select(&a.dxy, &b.dxy, choice),
        }
    }
}
