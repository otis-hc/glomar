//! Points of `y^2 = x^3 + ax + b`, in homogeneous projective coordinates
//! `(X : Y : Z)`, `x = X/Z`, `y = Y/Z`; the identity is `(0 : 1 : 0)`.
//!
//! Addition and doubling are the complete formulas of Renes, Costello and
//! Batina, "Complete addition formulas for prime order elliptic curves"
//! (EUROCRYPT 2016, ePrint 2015/1060), Algorithms 1 and 3 (any `a`), 4 and 6
//! (`a = -3`) and 7 and 9 (`a = 0`), one line per step with the paper's
//! names. They hold for every pair of points, the identity included, so
//! nothing branches.
//!
//! Runs of doublings go through Jacobian coordinates ([`Jacobian`]), whose
//! doubling is cheaper and, on these curves of odd order, has no exception
//! either.

use super::{Affine, CoefficientA, Curve, JacobianMul, JacobianOps};
use crate::field::{Field, MAX_LEN};
use crate::platform::ct::{Choice, Lookup, Select};
use crate::platform::zeroize::{Zeroize, overwrite};

pub(crate) struct Point<C: Curve> {
    x: C::Fe,
    y: C::Fe,
    z: C::Fe,
}

impl<C: Curve> Clone for Point<C> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<C: Curve> Copy for Point<C> {}

impl<C: Curve> Point<C> {
    pub(crate) const IDENTITY: Self = Self {
        x: C::Fe::ZERO,
        y: C::Fe::ONE,
        z: C::Fe::ZERO,
    };

    pub(crate) const fn from_affine(p: &Affine<C>) -> Self {
        Self {
            x: p.x,
            y: p.y,
            z: C::Fe::ONE,
        }
    }

    /// The affine form, and whether this is the identity, which has none
    /// (`(0, 0)` is returned then). Constant time.
    pub(crate) fn to_affine(self) -> (Affine<C>, Choice) {
        let z_inv = self.z.invert();
        let affine = Affine {
            x: self.x.mul(&z_inv),
            y: self.y.mul(&z_inv),
        };
        (affine, self.z.is_zero())
    }

    pub(crate) fn negate(&self) -> Self {
        Self {
            y: self.y.negate(),
            ..*self
        }
    }

    pub(crate) fn add(&self, rhs: &Self) -> Self {
        let b3 = C::B.add(&C::B).add(&C::B);
        match C::A {
            CoefficientA::Zero => self.add_a0(rhs, &b3),
            CoefficientA::MinusThree => self.add_a3(rhs, &C::B),
            CoefficientA::Other(a) => self.add_any_a(rhs, &a, &b3),
        }
    }

    pub(crate) fn double(&self) -> Self {
        let b3 = C::B.add(&C::B).add(&C::B);
        match C::A {
            CoefficientA::Zero => self.double_a0(&b3),
            CoefficientA::MinusThree => self.double_a3(&C::B),
            CoefficientA::Other(a) => self.double_any_a(&a, &b3),
        }
    }

    /// [`Self::add`] on `image`. The formulas follow `C::A`, so nothing
    /// branches at run time: `image`'s `a` is zero exactly when `C`'s is.
    fn add_on(&self, rhs: &Self, image: &Isomorphism<C>) -> Self {
        match C::A {
            CoefficientA::Zero => self.add_a0(rhs, &image.b3),
            _ => self.add_any_a(rhs, &image.a, &image.b3),
        }
    }

    /// `Self::double` on `image`, as [`Self::add_on`].
    fn double_on(&self, image: &Isomorphism<C>) -> Self {
        match C::A {
            CoefficientA::Zero => self.double_a0(&image.b3),
            _ => self.double_any_a(&image.a, &image.b3),
        }
    }

    /// Algorithm 1: any `a`, with `b3 = 3b`.
    fn add_any_a(&self, rhs: &Self, a: &C::Fe, b3: &C::Fe) -> Self {
        let (x1, y1, z1) = (self.x, self.y, self.z);
        let (x2, y2, z2) = (rhs.x, rhs.y, rhs.z);
        let t0 = x1.mul(&x2); // 1
        let t1 = y1.mul(&y2); // 2
        let t2 = z1.mul(&z2); // 3
        let t3 = x1.add(&y1); // 4
        let t4 = x2.add(&y2); // 5
        let t3 = t3.mul(&t4); // 6
        let t4 = t0.add(&t1); // 7
        let t3 = t3.sub(&t4); // 8
        let t4 = x1.add(&z1); // 9
        let t5 = x2.add(&z2); // 10
        let t4 = t4.mul(&t5); // 11
        let t5 = t0.add(&t2); // 12
        let t4 = t4.sub(&t5); // 13
        let t5 = y1.add(&z1); // 14
        let x3 = y2.add(&z2); // 15
        let t5 = t5.mul(&x3); // 16
        let x3 = t1.add(&t2); // 17
        let t5 = t5.sub(&x3); // 18
        let z3 = a.mul(&t4); // 19
        let x3 = b3.mul(&t2); // 20
        let z3 = x3.add(&z3); // 21
        let x3 = t1.sub(&z3); // 22
        let z3 = t1.add(&z3); // 23
        let y3 = x3.mul(&z3); // 24
        let t1 = t0.add(&t0); // 25
        let t1 = t1.add(&t0); // 26
        let t2 = a.mul(&t2); // 27
        let t4 = b3.mul(&t4); // 28
        let t1 = t1.add(&t2); // 29
        let t2 = t0.sub(&t2); // 30
        let t2 = a.mul(&t2); // 31
        let t4 = t4.add(&t2); // 32
        let t0 = t1.mul(&t4); // 33
        let y3 = y3.add(&t0); // 34
        let t0 = t5.mul(&t4); // 35
        let x3 = t3.mul(&x3); // 36
        let x3 = x3.sub(&t0); // 37
        let t0 = t3.mul(&t1); // 38
        let z3 = t5.mul(&z3); // 39
        let z3 = z3.add(&t0); // 40
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// Algorithm 3: any `a`, with `b3 = 3b`.
    fn double_any_a(&self, a: &C::Fe, b3: &C::Fe) -> Self {
        let (x, y, z) = (self.x, self.y, self.z);
        let t0 = x.square(); // 1
        let t1 = y.square(); // 2
        let t2 = z.square(); // 3
        let t3 = x.mul(&y); // 4
        let t3 = t3.add(&t3); // 5
        let z3 = x.mul(&z); // 6
        let z3 = z3.add(&z3); // 7
        let x3 = a.mul(&z3); // 8
        let y3 = b3.mul(&t2); // 9
        let y3 = x3.add(&y3); // 10
        let x3 = t1.sub(&y3); // 11
        let y3 = t1.add(&y3); // 12
        let y3 = x3.mul(&y3); // 13
        let x3 = t3.mul(&x3); // 14
        let z3 = b3.mul(&z3); // 15
        let t2 = a.mul(&t2); // 16
        let t3 = t0.sub(&t2); // 17
        let t3 = a.mul(&t3); // 18
        let t3 = t3.add(&z3); // 19
        let z3 = t0.add(&t0); // 20
        let t0 = z3.add(&t0); // 21
        let t0 = t0.add(&t2); // 22
        let t0 = t0.mul(&t3); // 23
        let y3 = y3.add(&t0); // 24
        let t2 = y.mul(&z); // 25
        let t2 = t2.add(&t2); // 26
        let t0 = t2.mul(&t3); // 27
        let x3 = x3.sub(&t0); // 28
        let z3 = t2.mul(&t1); // 29
        let z3 = z3.add(&z3); // 30
        let z3 = z3.add(&z3); // 31
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// Algorithm 4: `a = -3`.
    fn add_a3(&self, rhs: &Self, b: &C::Fe) -> Self {
        let (x1, y1, z1) = (self.x, self.y, self.z);
        let (x2, y2, z2) = (rhs.x, rhs.y, rhs.z);
        let t0 = x1.mul(&x2); // 1
        let t1 = y1.mul(&y2); // 2
        let t2 = z1.mul(&z2); // 3
        let t3 = x1.add(&y1); // 4
        let t4 = x2.add(&y2); // 5
        let t3 = t3.mul(&t4); // 6
        let t4 = t0.add(&t1); // 7
        let t3 = t3.sub(&t4); // 8
        let t4 = y1.add(&z1); // 9
        let x3 = y2.add(&z2); // 10
        let t4 = t4.mul(&x3); // 11
        let x3 = t1.add(&t2); // 12
        let t4 = t4.sub(&x3); // 13
        let x3 = x1.add(&z1); // 14
        let y3 = x2.add(&z2); // 15
        let x3 = x3.mul(&y3); // 16
        let y3 = t0.add(&t2); // 17
        let y3 = x3.sub(&y3); // 18
        let z3 = b.mul(&t2); // 19
        let x3 = y3.sub(&z3); // 20
        let z3 = x3.add(&x3); // 21
        let x3 = x3.add(&z3); // 22
        let z3 = t1.sub(&x3); // 23
        let x3 = t1.add(&x3); // 24
        let y3 = b.mul(&y3); // 25
        let t1 = t2.add(&t2); // 26
        let t2 = t1.add(&t2); // 27
        let y3 = y3.sub(&t2); // 28
        let y3 = y3.sub(&t0); // 29
        let t1 = y3.add(&y3); // 30
        let y3 = t1.add(&y3); // 31
        let t1 = t0.add(&t0); // 32
        let t0 = t1.add(&t0); // 33
        let t0 = t0.sub(&t2); // 34
        let t1 = t4.mul(&y3); // 35
        let t2 = t0.mul(&y3); // 36
        let y3 = x3.mul(&z3); // 37
        let y3 = y3.add(&t2); // 38
        let x3 = t3.mul(&x3); // 39
        let x3 = x3.sub(&t1); // 40
        let z3 = t4.mul(&z3); // 41
        let t1 = t3.mul(&t0); // 42
        let z3 = z3.add(&t1); // 43
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// Algorithm 6: `a = -3`.
    fn double_a3(&self, b: &C::Fe) -> Self {
        let (x, y, z) = (self.x, self.y, self.z);
        let t0 = x.square(); // 1
        let t1 = y.square(); // 2
        let t2 = z.square(); // 3
        let t3 = x.mul(&y); // 4
        let t3 = t3.add(&t3); // 5
        let z3 = x.mul(&z); // 6
        let z3 = z3.add(&z3); // 7
        let y3 = b.mul(&t2); // 8
        let y3 = y3.sub(&z3); // 9
        let x3 = y3.add(&y3); // 10
        let y3 = x3.add(&y3); // 11
        let x3 = t1.sub(&y3); // 12
        let y3 = t1.add(&y3); // 13
        let y3 = x3.mul(&y3); // 14
        let x3 = x3.mul(&t3); // 15
        let t3 = t2.add(&t2); // 16
        let t2 = t2.add(&t3); // 17
        let z3 = b.mul(&z3); // 18
        let z3 = z3.sub(&t2); // 19
        let z3 = z3.sub(&t0); // 20
        let t3 = z3.add(&z3); // 21
        let z3 = z3.add(&t3); // 22
        let t3 = t0.add(&t0); // 23
        let t0 = t3.add(&t0); // 24
        let t0 = t0.sub(&t2); // 25
        let t0 = t0.mul(&z3); // 26
        let y3 = y3.add(&t0); // 27
        let t0 = y.mul(&z); // 28
        let t0 = t0.add(&t0); // 29
        let z3 = t0.mul(&z3); // 30
        let x3 = x3.sub(&z3); // 31
        let z3 = t0.mul(&t1); // 32
        let z3 = z3.add(&z3); // 33
        let z3 = z3.add(&z3); // 34
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// Algorithm 7: `a = 0`, with `b3 = 3b`.
    fn add_a0(&self, rhs: &Self, b3: &C::Fe) -> Self {
        let (x1, y1, z1) = (self.x, self.y, self.z);
        let (x2, y2, z2) = (rhs.x, rhs.y, rhs.z);
        let t0 = x1.mul(&x2); // 1
        let t1 = y1.mul(&y2); // 2
        let t2 = z1.mul(&z2); // 3
        let t3 = x1.add(&y1); // 4
        let t4 = x2.add(&y2); // 5
        let t3 = t3.mul(&t4); // 6
        let t4 = t0.add(&t1); // 7
        let t3 = t3.sub(&t4); // 8
        let t4 = y1.add(&z1); // 9
        let x3 = y2.add(&z2); // 10
        let t4 = t4.mul(&x3); // 11
        let x3 = t1.add(&t2); // 12
        let t4 = t4.sub(&x3); // 13
        let x3 = x1.add(&z1); // 14
        let y3 = x2.add(&z2); // 15
        let x3 = x3.mul(&y3); // 16
        let y3 = t0.add(&t2); // 17
        let y3 = x3.sub(&y3); // 18
        let x3 = t0.add(&t0); // 19
        let t0 = x3.add(&t0); // 20
        let t2 = b3.mul(&t2); // 21
        let z3 = t1.add(&t2); // 22
        let t1 = t1.sub(&t2); // 23
        let y3 = b3.mul(&y3); // 24
        let x3 = t4.mul(&y3); // 25
        let t2 = t3.mul(&t1); // 26
        let x3 = t2.sub(&x3); // 27
        let y3 = y3.mul(&t0); // 28
        let t1 = t1.mul(&z3); // 29
        let y3 = t1.add(&y3); // 30
        let t0 = t0.mul(&t3); // 31
        let z3 = z3.mul(&t4); // 32
        let z3 = z3.add(&t0); // 33
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// Algorithm 9: `a = 0`, with `b3 = 3b`.
    fn double_a0(&self, b3: &C::Fe) -> Self {
        let (x, y, z) = (self.x, self.y, self.z);
        let t0 = y.square(); // 1
        let z3 = t0.add(&t0); // 2
        let z3 = z3.add(&z3); // 3
        let z3 = z3.add(&z3); // 4
        let t1 = y.mul(&z); // 5
        let t2 = z.square(); // 6
        let t2 = b3.mul(&t2); // 7
        let x3 = t2.mul(&z3); // 8
        let y3 = t0.add(&t2); // 9
        let z3 = t1.mul(&z3); // 10
        let t1 = t2.add(&t2); // 11
        let t2 = t1.add(&t2); // 12
        let t0 = t0.sub(&t2); // 13
        let y3 = t0.mul(&y3); // 14
        let y3 = x3.add(&y3); // 15
        let t1 = x.mul(&y); // 16
        let x3 = t0.mul(&t1); // 17
        let x3 = x3.add(&x3); // 18
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// `[k]self`, constant time in `k` and `self`, by signed odd 5-bit
    /// windows (Joye and Tunstall, "Exponent recoding and regular
    /// exponentiation algorithms", AFRICACRYPT 2009) over a `blind`ed table
    /// of `[1]P, [3]P, ..., [31]P` in Jacobian coordinates. `k` is made odd
    /// first, negating it and the result if needed.
    ///
    /// Before window `i > 0` the sum is `[K]P` for an odd `|K| < n / 32 + 1`,
    /// so neither it nor the sum with the entry negated is the identity, and
    /// the Jacobian additions have no exception; the last window uses the
    /// complete formulas.
    pub(crate) fn mul(&self, k: &C::Scalar) -> Self {
        let mut bytes = k.to_be();
        let mut blind = blind::<C>(&bytes);
        let even = Choice::from_bit(bit_le::<C>(&bytes, 0) ^ 1);
        let mut odd = C::Scalar::select(k, &k.negate(), even);
        overwrite(&mut bytes, odd.to_be());
        odd.zeroize();
        let mut table = odd_multiples(&Jacobian::from_point(self).scale(&blind));
        blind.zeroize();
        let windows = regular_windows::<C>();
        let entry = |window| lookup_odd(&table, regular_digit::<C>(&bytes, window, windows));

        let mut acc = entry(windows.wrapping_sub(1));
        for window in (1..windows.wrapping_sub(1)).rev() {
            acc = acc.double_n(5).add(&entry(window));
        }
        let sum = acc.double_n(5).to_point().add(&entry(0).to_point());
        let sum = Self::select(&sum, &sum.negate(), even);
        // Zero, being even, went through the windows as some other value.
        let zero = Choice::from_bit(k.is_zero().bit() | self.z.is_zero().bit());
        bytes.zeroize();
        for entry in &mut table {
            entry.zeroize();
        }
        Self::select(&sum, &Self::IDENTITY, zero)
    }

    /// `[k]G`, constant time in `k`, by a signed comb (Hamburg, "Fast and
    /// compact elliptic-curve cryptography", ePrint 2012/309) of [`TEETH`]
    /// teeth spaced `d` apart: with `s = k + offset` (see [`Comb`](super::Comb)), column
    /// `c` adds `Σ_j ±[2^(jd)]H` by bits `c + jd` of `s`, so no column is
    /// the identity and `d` doublings suffice.
    ///
    /// The static entries are first mapped onto the isomorphic curve
    /// `(x, y) -> (λ^2 x, λ^3 y)` for a `blind` `λ`, so a selected entry's
    /// bytes differ between scalars (TEE.fail). The sum before column `c`
    /// is `[A]H` for an odd `|A| < 2^(6d - c)`, and so is the sum with the
    /// entry negated; while `2^(6d - c) <= 2^(N_BITS - 1) < n` neither is
    /// the identity, so Jacobian mixed additions have no exception there.
    /// The last `6d - N_BITS + 1` columns use the complete formulas.
    ///
    /// With [`Curve::asm_ops`], the columns before them run on it instead,
    /// a mapped entry `(λ^2 x, λ^3 y)` being the Jacobian `(λ^2 x : λ^3 y : λ)`
    /// of `(x, y)` on `C`: its addition has no exception where the mixed one
    /// has none.
    pub(crate) fn mul_base(k: &C::Scalar) -> Self {
        if let Some(ops) = C::asm_ops() {
            return Self::asm_mul_base(k, ops);
        }
        let spacing = C::N_BITS.div_ceil(TEETH);
        let complete = spacing
            .wrapping_mul(TEETH)
            .wrapping_sub(C::N_BITS)
            .wrapping_add(1);
        let mut bytes = k.to_be();
        let mut lambda = blind::<C>(&bytes);
        let mut s = k.add(&C::COMB.offset);
        overwrite(&mut bytes, s.to_be());
        s.zeroize();
        let mut image = Isomorphism::<C>::new(&lambda);
        let mut table = [C::G; COMB_LEN];
        for (entry, p) in table.iter_mut().zip(&C::COMB.table) {
            *entry = image.apply(p);
        }
        let entry = |column| comb_lookup(&table, comb_digit::<C>(&bytes, column, spacing));

        let mut acc = Jacobian::from_affine(&entry(spacing.wrapping_sub(1)));
        for column in (complete..spacing.wrapping_sub(1)).rev() {
            acc = acc.double_on(&image).add_affine(&entry(column));
        }
        let mut sum = acc.to_point();
        for column in (0..complete).rev() {
            let p = Self::from_affine(&entry(column));
            sum = sum.double_on(&image).add_on(&p, &image);
        }
        // Back to `C`: `(X : Y : Z)` there is `(λX : Y : λ^3 Z)` here.
        let out = Self {
            x: sum.x.mul(&lambda),
            y: sum.y,
            z: sum.z.mul(&image.lambda3),
        };
        lambda.zeroize();
        image.zeroize();
        bytes.zeroize();
        for entry in &mut table {
            entry.x.zeroize();
            entry.y.zeroize();
        }
        out
    }

    /// [`Self::mul_base`] on `ops`, back on `C` for the complete columns.
    fn asm_mul_base<O: JacobianOps<C>>(k: &C::Scalar, ops: O) -> Self {
        let spacing = C::N_BITS.div_ceil(TEETH);
        let complete = spacing
            .wrapping_mul(TEETH)
            .wrapping_sub(C::N_BITS)
            .wrapping_add(1);
        let mut bytes = k.to_be();
        let mut lambda = blind::<C>(&bytes);
        let mut s = k.add(&C::COMB.offset);
        overwrite(&mut bytes, s.to_be());
        s.zeroize();
        let mut image = Isomorphism::<C>::new(&lambda);
        let mut table = [C::G; COMB_LEN];
        for (entry, p) in table.iter_mut().zip(&C::COMB.table) {
            *entry = image.apply(p);
        }
        let mut lambda_words = O::to_words(&lambda);
        let entry = |column| {
            let entry = comb_lookup(&table, comb_digit::<C>(&bytes, column, spacing));
            [O::to_words(&entry.x), O::to_words(&entry.y), lambda_words]
        };

        let mut acc = entry(spacing.wrapping_sub(1));
        for column in (complete..spacing.wrapping_sub(1)).rev() {
            let mut addend = entry(column);
            acc = ops.add(&ops.double(&acc), &addend);
            addend.iter_mut().for_each(Zeroize::zeroize);
        }
        let on_c = Isomorphism::<C>::new(&C::Fe::ONE);
        let mut sum = from_words::<C, O>(&mut acc);
        for column in (0..complete).rev() {
            let addend = from_words::<C, O>(&mut entry(column));
            sum = sum.double_on(&on_c).add_on(&addend, &on_c);
        }
        lambda_words.zeroize();
        lambda.zeroize();
        image.zeroize();
        bytes.zeroize();
        for entry in &mut table {
            entry.x.zeroize();
            entry.y.zeroize();
        }
        sum
    }

    /// `[a]G + [b]Q` for `Q` on the curve, by [`Self::vartime_straus`], on
    /// [`Curve::asm_ops`] where linked. Variable time: public inputs only.
    pub(crate) fn vartime_mul_double_base(a: &C::Scalar, b: &C::Scalar, q: &Affine<C>) -> Self {
        C::asm_ops().map_or_else(
            || Self::vartime_straus(a, b, &Self::from_affine(q)),
            |ops| Self::vartime_asm_straus(a, b, q, ops),
        )
    }

    /// [`Self::vartime_straus`] on `ops`. Variable time: public inputs only.
    fn vartime_asm_straus<O: JacobianOps<C>>(
        a: &C::Scalar,
        b: &C::Scalar,
        q: &Affine<C>,
        ops: O,
    ) -> Self {
        let one = O::to_words(&C::Fe::ONE);
        let words = |p: &Affine<C>| [O::to_words(&p.x), O::to_words(&p.y), one];
        let q1 = words(q);
        let q2 = ops.double(&q1);
        // `[2i + 1]Q + [2]Q` never has equal addends: `n` is a prime above 15.
        let mut table = [q1; 8];
        let mut next = q1;
        for entry in table.iter_mut().skip(1) {
            next = ops.add(&next, &q2);
            *entry = next;
        }
        let negate =
            |[px, py, pz]: [O::Words; 3]| [px, O::to_words(&O::from_words(&py).negate()), pz];
        let negated = table.map(negate);
        let nb = wnaf::<C>(b);
        let comb = a.add(&C::COMB.offset).to_be();
        let spacing = C::N_BITS.div_ceil(TEETH);
        let mut acc: Option<[O::Words; 3]> = None;
        let mut doublings = 0u32;
        for (position, &digit) in (0..NAF_LEN).zip(&nb).rev() {
            doublings = doublings.wrapping_add(1);
            let column = u32::try_from(position).unwrap_or(u32::MAX);
            if digit == 0 && column >= spacing {
                continue;
            }
            acc = acc.map(|sum| (0..doublings).fold(sum, |sum, _| ops.double(&sum)));
            doublings = 0;
            let multiples = if digit < 0 { &negated } else { &table };
            if let Some(multiple) = multiples
                .get(usize::from(digit.unsigned_abs() >> 1))
                .filter(|_| digit != 0)
            {
                acc = vartime_asm_add::<C, O>(ops, acc, multiple);
            }
            if column < spacing {
                let (index, top) = comb_digit::<C>(&comb, column, spacing);
                if let Some(entry) = C::COMB.table.get(usize::from(index)) {
                    let entry = if top == 0 { entry.negate() } else { *entry };
                    acc = vartime_asm_add::<C, O>(ops, acc, &words(&entry));
                }
            }
        }
        acc.map_or(Self::IDENTITY, |mut sum| from_words::<C, O>(&mut sum))
    }

    /// `[a]G + [b]Q`: `b` by a width-5 NAF, `a` by [`Self::mul_base`]'s
    /// comb on its static entries, sharing doublings, in Jacobian
    /// coordinates. Variable time: public inputs only.
    pub(crate) fn vartime_straus(a: &C::Scalar, b: &C::Scalar, q: &Self) -> Self {
        let table: [_; 8] = odd_multiples(&Jacobian::from_point(q));
        let nb = wnaf::<C>(b);
        let comb = a.add(&C::COMB.offset).to_be();
        let spacing = C::N_BITS.div_ceil(TEETH);
        // `None` for the identity, which no table entry is: `n` is a prime
        // above 15 and `Q` is not the identity.
        let mut acc: Option<Jacobian<C>> = None;
        let mut doublings = 0u32;
        for (position, &digit) in (0..NAF_LEN).zip(&nb).rev() {
            doublings = doublings.wrapping_add(1);
            let column = u32::try_from(position).unwrap_or(u32::MAX);
            if digit == 0 && column >= spacing {
                continue;
            }
            acc = acc.map(|sum| sum.double_n(doublings));
            doublings = 0;
            let multiple = table.get(usize::from(digit.unsigned_abs() >> 1));
            if let Some(multiple) = multiple.filter(|_| digit != 0) {
                let multiple = if digit < 0 {
                    multiple.negate()
                } else {
                    *multiple
                };
                acc = acc.map_or(Some(multiple), |sum| sum.vartime_add(&multiple));
            }
            if column < spacing {
                acc = vartime_add_column(acc, &comb, column, spacing);
            }
        }
        acc.map_or(Self::IDENTITY, Jacobian::to_point)
    }

    /// Whether `q`, any point on the curve, has order `n`: `[n - 1]Q = -Q`.
    /// Points of the cofactor's order go first, as [`Self::vartime_straus`]
    /// adds multiples of `Q` that must differ. Variable time: public inputs
    /// only.
    pub(crate) fn vartime_in_subgroup(q: &Affine<C>) -> bool {
        let cleared = (0..C::COFACTOR_LOG2).fold(Self::from_affine(q), |p, _| p.double());
        if public_is_zero(&cleared.z) {
            return false;
        }
        let minus_one = C::Scalar::ONE.negate();
        let sum = Self::vartime_straus(&C::Scalar::ZERO, &minus_one, &Self::from_affine(q));
        sum.vartime_has_x(&q.x) && sum.y.vartime_eq(&q.y.negate().mul(&sum.z))
    }

    /// Whether this is not the identity and has x-coordinate `x`, with no
    /// inversion. Variable time: public inputs only.
    pub(crate) fn vartime_has_x(&self, x: &C::Fe) -> bool {
        !self.z.vartime_eq(&C::Fe::ZERO) && self.x.vartime_eq(&x.mul(&self.z))
    }
}

/// `[k]P` by `asm`, which takes `k` and `P` in [`Jacobian`] coordinates and
/// returns `[k]P` in them. `P` goes in as `(λ^2 x : λ^3 y : λ)` for a
/// [`blind`] `λ`, as [`Point::mul`] scales its table, so the input's bytes
/// differ between scalars. Constant time if `asm` is.
pub(crate) fn mul_jacobian<C: Curve>(
    k: &C::Scalar,
    p: &Affine<C>,
    asm: impl JacobianMul<C>,
) -> (Affine<C>, Choice) {
    let mut bytes = k.to_be();
    let mut lambda = blind::<C>(&bytes);
    bytes.zeroize();
    let mut blinded = Jacobian::from_affine(p).scale(&lambda);
    lambda.zeroize();
    let mut input = [blinded.x, blinded.y, blinded.z];
    blinded.zeroize();
    let mut out = Jacobian::<C> {
        x: C::Fe::ZERO,
        y: C::Fe::ZERO,
        z: C::Fe::ZERO,
    };
    [out.x, out.y, out.z] = asm(k, &input);
    for fe in &mut input {
        fe.zeroize();
    }
    let mut z_inv = out.z.invert();
    let mut z_inv2 = z_inv.square();
    let affine = Affine {
        x: out.x.mul(&z_inv2),
        y: out.y.mul(&z_inv2).mul(&z_inv),
    };
    let identity = out.z.is_zero();
    out.zeroize();
    z_inv.zeroize();
    z_inv2.zeroize();
    (affine, identity)
}

/// `acc + p` on `ops`, `None` being the identity; `p` is not the identity.
/// `ops` is right unless the addends are equal, when its `Z` is zero, as for
/// opposite ones. Variable time: public inputs only.
pub(super) fn vartime_asm_add<C: Curve, O: JacobianOps<C>>(
    ops: O,
    acc: Option<[O::Words; 3]>,
    p: &[O::Words; 3],
) -> Option<[O::Words; 3]> {
    let Some(acc) = acc else {
        return Some(*p);
    };
    let sum = ops.add(&acc, p);
    if !public_is_zero(&O::from_words(&sum[2])) {
        return Some(sum);
    }
    let jacobian = |[x, y, z]: &[O::Words; 3]| Jacobian::<C> {
        x: O::from_words(x),
        y: O::from_words(y),
        z: O::from_words(z),
    };
    let sum = jacobian(&acc).vartime_add(&jacobian(p))?;
    Some([sum.x, sum.y, sum.z].map(|fe| O::to_words(&fe)))
}

/// `(X : Y : Z)` with `x = X/Z^2`, `y = Y/Z^3`; the identity is
/// `(t^2 : t^3 : 0)` for any `t != 0`. The doubling formulas hold for every
/// point here, the identity included: `Z3 = 2YZ`, and no point has `y = 0`,
/// which would have order 2 in a group of odd order.
struct Jacobian<C: Curve> {
    x: C::Fe,
    y: C::Fe,
    z: C::Fe,
}

impl<C: Curve> Clone for Jacobian<C> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<C: Curve> Copy for Jacobian<C> {}

impl<C: Curve> Jacobian<C> {
    /// `(XZ : YZ^2 : Z)`, or `(Y^2 : Y^3 : 0)` for the identity `(0 : Y :
    /// 0)`, which the former would map to `(0 : 0 : 0)`.
    fn from_point(p: &Point<C>) -> Self {
        let yy = p.y.square();
        let identity = p.z.is_zero();
        Self {
            x: C::Fe::select(&p.x.mul(&p.z), &yy, identity),
            y: C::Fe::select(&p.y.mul(&p.z.square()), &yy.mul(&p.y), identity),
            z: p.z,
        }
    }

    const fn from_affine(p: &Affine<C>) -> Self {
        Self {
            x: p.x,
            y: p.y,
            z: C::Fe::ONE,
        }
    }

    /// `(λ^2 X : λ^3 Y : λ Z)`: the same point in other bytes, for `λ != 0`.
    fn scale(&self, lambda: &C::Fe) -> Self {
        let mut lambda2 = lambda.square();
        let scaled = Self {
            x: self.x.mul(&lambda2),
            y: self.y.mul(&lambda2).mul(lambda),
            z: self.z.mul(lambda),
        };
        lambda2.zeroize();
        scaled
    }

    /// `(XZ : Y : Z^3)`.
    fn to_point(self) -> Point<C> {
        Point {
            x: self.x.mul(&self.z),
            y: self.y,
            z: self.z.square().mul(&self.z),
        }
    }

    fn negate(&self) -> Self {
        Self {
            y: self.y.negate(),
            ..*self
        }
    }

    fn double(&self) -> Self {
        match C::A {
            CoefficientA::Zero => self.double_a0(),
            CoefficientA::MinusThree => self.double_a3(),
            CoefficientA::Other(a) => self.double_any_a(&a),
        }
    }

    /// [`Self::double`] on `image`, as [`Point::double_on`].
    fn double_on(&self, image: &Isomorphism<C>) -> Self {
        match C::A {
            CoefficientA::Zero => self.double_a0(),
            _ => self.double_any_a(&image.a),
        }
    }

    /// madd-2007-bl, with the EFD's names (`I`, `J`, `V` doubled): `self +
    /// p` for `self` neither the identity nor `±p`. Constant time.
    fn add_affine(&self, p: &Affine<C>) -> Self {
        let z1z1 = self.z.square();
        let h = p.x.mul(&z1z1).sub(&self.x);
        let hh = h.square();
        let ii = hh.add(&hh);
        let ii = ii.add(&ii);
        let jj = h.mul(&ii);
        let r = p.y.mul(&self.z).mul(&z1z1).sub(&self.y);
        let r = r.add(&r);
        let vv = self.x.mul(&ii);
        let x3 = r.square().sub(&jj).sub(&vv.add(&vv));
        let y1j = self.y.mul(&jj);
        let y3 = r.mul(&vv.sub(&x3)).sub(&y1j.add(&y1j));
        let z3 = self.z.add(&h).square().sub(&z1z1).sub(&hh);
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// [`Self::add_affine`] for any `self` but the identity: `None` for
    /// their sum if it is the identity. Variable time: public inputs only.
    fn vartime_add_affine(&self, p: &Affine<C>) -> Option<Self> {
        let sum = self.add_affine(p);
        if !public_is_zero(&sum.z) {
            return Some(sum);
        }
        // `Z3 = 2 Z1 H`: as in [`Self::vartime_add`].
        let same = self.y.vartime_eq(&p.y.mul(&self.z.square().mul(&self.z)));
        same.then(|| self.double())
    }

    /// add-2007-bl, with the EFD's names: `self + rhs` for points neither
    /// equal nor opposite, neither the identity. Constant time.
    fn add(&self, rhs: &Self) -> Self {
        let (x1, y1, z1) = (self.x, self.y, self.z);
        let (x2, y2, z2) = (rhs.x, rhs.y, rhs.z);
        let z1z1 = z1.square();
        let z2z2 = z2.square();
        let u1 = x1.mul(&z2z2);
        let u2 = x2.mul(&z1z1);
        let s1 = y1.mul(&z2).mul(&z2z2);
        let s2 = y2.mul(&z1).mul(&z1z1);
        let h = u2.sub(&u1);
        let h2 = h.add(&h);
        let ii = h2.square();
        let jj = h.mul(&ii);
        let r = s2.sub(&s1);
        let r = r.add(&r);
        let vv = u1.mul(&ii);
        let x3 = r.square().sub(&jj).sub(&vv.add(&vv));
        let s1j = s1.mul(&jj);
        let y3 = r.mul(&vv.sub(&x3)).sub(&s1j.add(&s1j));
        let z3 = z1.add(&z2).square().sub(&z1z1).sub(&z2z2).mul(&h);
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// dbl-2001-b (`a = -3`), with the EFD's names.
    fn double_a3(&self) -> Self {
        let (x, y, z) = (self.x, self.y, self.z);
        let delta = z.square();
        let gamma = y.square();
        let beta = x.mul(&gamma);
        let alpha = x.sub(&delta).mul(&x.add(&delta));
        let alpha = alpha.add(&alpha).add(&alpha);
        let beta2 = beta.add(&beta);
        let beta4 = beta2.add(&beta2);
        let x3 = alpha.square().sub(&beta4.add(&beta4));
        let z3 = y.add(&z).square().sub(&gamma).sub(&delta);
        let gamma2 = gamma.square();
        let gamma4 = gamma2.add(&gamma2);
        let gamma8 = gamma4.add(&gamma4);
        let y3 = alpha.mul(&beta4.sub(&x3)).sub(&gamma8.add(&gamma8));
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// dbl-2009-l (`a = 0`): the EFD's `A`, `B`, `C` are `xx`, `yy`,
    /// `yyyy`.
    fn double_a0(&self) -> Self {
        let xx = self.x.square();
        let yy = self.y.square();
        let yyyy = yy.square();
        let d = self.x.add(&yy).square().sub(&xx).sub(&yyyy);
        let d = d.add(&d);
        let e = xx.add(&xx).add(&xx);
        let x3 = e.square().sub(&d.add(&d));
        let yyyy2 = yyyy.add(&yyyy);
        let yyyy4 = yyyy2.add(&yyyy2);
        let y3 = e.mul(&d.sub(&x3)).sub(&yyyy4.add(&yyyy4));
        let yz = self.y.mul(&self.z);
        Self {
            x: x3,
            y: y3,
            z: yz.add(&yz),
        }
    }

    fn double_any_a(&self, a: &C::Fe) -> Self {
        self.double_modified(&a.mul(&self.z.square().square())).0
    }

    /// `[2^times]self` for a public `times`. For any `a`, in modified Jacobian
    /// coordinates (Cohen, Miyaji and Ono, "Efficient elliptic curve
    /// exponentiation using mixed coordinates", ASIACRYPT 1998): carrying
    /// `aZ^4` costs one product per doubling, where computing it costs three.
    fn double_n(&self, times: u32) -> Self {
        let CoefficientA::Other(a) = C::A else {
            return (0..times).fold(*self, |sum, _| sum.double());
        };
        let mut w = a.mul(&self.z.square().square());
        let mut sum = *self;
        for done in 1..=times {
            let (double, u) = sum.double_modified(&w);
            sum = double;
            if done < times {
                w = u.add(&u).mul(&w);
            }
        }
        sum
    }

    /// The modified-Jacobian doubling for `w = aZ^4`, and `u = 8Y^4`, with
    /// which the double's `w` is `2uw`.
    fn double_modified(&self, w: &C::Fe) -> (Self, C::Fe) {
        let xx = self.x.square();
        let yy = self.y.square();
        let yyyy = yy.square();
        let s = self.x.add(&yy).square().sub(&xx).sub(&yyyy);
        let s = s.add(&s);
        let m = xx.add(&xx).add(&xx).add(w);
        let x3 = m.square().sub(&s.add(&s));
        let yyyy2 = yyyy.add(&yyyy);
        let yyyy4 = yyyy2.add(&yyyy2);
        let u = yyyy4.add(&yyyy4);
        let y3 = m.mul(&s.sub(&x3)).sub(&u);
        let yz = self.y.mul(&self.z);
        let double = Self {
            x: x3,
            y: y3,
            z: yz.add(&yz),
        };
        (double, u)
    }

    /// [`Self::add`] for any points but the identity: `None` for their sum
    /// if it is the identity. Variable time: public inputs only.
    fn vartime_add(&self, rhs: &Self) -> Option<Self> {
        let sum = self.add(rhs);
        if !public_is_zero(&sum.z) {
            return Some(sum);
        }
        // `Z3 = 2 Z1 Z2 H`: equal x, so the same point or opposite ones,
        // whose sum is the identity.
        let cube = |z: &C::Fe| z.square().mul(z);
        let same = self
            .y
            .mul(&cube(&rhs.z))
            .vartime_eq(&rhs.y.mul(&cube(&self.z)));
        same.then(|| self.double())
    }
}

impl<C: Curve> Zeroize for Jacobian<C> {
    fn zeroize(&mut self) {
        self.x.zeroize();
        self.y.zeroize();
        self.z.zeroize();
    }
}

impl<C: Curve> Select for Jacobian<C> {
    fn select(a: &Self, b: &Self, choice: Choice) -> Self {
        Self {
            x: C::Fe::select(&a.x, &b.x, choice),
            y: C::Fe::select(&a.y, &b.y, choice),
            z: C::Fe::select(&a.z, &b.z, choice),
        }
    }
}

/// The teeth of [`Point::mul_base`]'s comb.
const TEETH: u32 = 6;

/// The entries of a [`Comb`](super::Comb) table, one per sign of the lower teeth.
pub(crate) const COMB_LEN: usize = 1 << (TEETH - 1);

/// Comb column `column` of the `LEN`-byte big-endian `s`: the index into a
/// [`Comb`](super::Comb) table and the top tooth's bit. A clear top bit stands for the
/// negated entry at the complemented index. Constant time.
fn comb_digit<C: Curve>(s: &[u8; MAX_LEN], column: u32, spacing: u32) -> (u8, u8) {
    let bit = |tooth: u32| bit_le::<C>(s, column.wrapping_add(tooth.wrapping_mul(spacing)));
    let top = bit(TEETH.wrapping_sub(1));
    let low = (0..TEETH.wrapping_sub(1))
        .rev()
        .fold(0u8, |index, tooth| (index << 1) | bit(tooth));
    let flip = top.wrapping_sub(1) & 0x1f;
    (low ^ flip, top)
}

/// `acc` plus the static comb's entry for `column`, `None` being the
/// identity. Variable time: public inputs only.
fn vartime_add_column<C: Curve>(
    acc: Option<Jacobian<C>>,
    comb: &[u8; MAX_LEN],
    column: u32,
    spacing: u32,
) -> Option<Jacobian<C>> {
    let (index, top) = comb_digit::<C>(comb, column, spacing);
    let Some(entry) = C::COMB.table.get(usize::from(index)) else {
        return acc;
    };
    let entry = if top == 0 { entry.negate() } else { *entry };
    acc.map_or_else(
        || Some(Jacobian::from_affine(&entry)),
        |sum| sum.vartime_add_affine(&entry),
    )
}

/// The entry for a [`comb_digit`], reading every entry.
fn comb_lookup<C: Curve>(table: &[Affine<C>; COMB_LEN], (index, top): (u8, u8)) -> Affine<C> {
    let p = Affine::<C> {
        x: C::Fe::lookup(table, index, |p| &p.x),
        y: C::Fe::lookup(table, index, |p| &p.y),
    };
    Affine {
        y: C::Fe::select(&p.y.negate(), &p.y, Choice::from_bit(top)),
        ..p
    }
}

/// The Jacobian `words`, which it wipes, as a [`Point`].
fn from_words<C: Curve, O: JacobianOps<C>>(words: &mut [O::Words; 3]) -> Point<C> {
    let [x, y, z] = words.each_ref().map(O::from_words);
    words.iter_mut().for_each(Zeroize::zeroize);
    Jacobian::<C> { x, y, z }.to_point()
}

/// `C`'s image under `(x, y) -> (λ^2 x, λ^3 y)`, `y^2 = x^3 + a x + b` for
/// `a = a_C λ^4` (zero, unused, if `a_C` is) and `b = b_C λ^6`.
struct Isomorphism<C: Curve> {
    lambda2: C::Fe,
    lambda3: C::Fe,
    a: C::Fe,
    b3: C::Fe,
}

impl<C: Curve> Isomorphism<C> {
    fn new(lambda: &C::Fe) -> Self {
        let lambda2 = lambda.square();
        let lambda3 = lambda2.mul(lambda);
        let lambda4 = lambda2.square();
        let a = match C::A {
            CoefficientA::Zero => C::Fe::ZERO,
            CoefficientA::MinusThree => lambda4.add(&lambda4).add(&lambda4).negate(),
            CoefficientA::Other(a) => a.mul(&lambda4),
        };
        let b = C::B.mul(&lambda3.square());
        Self {
            lambda2,
            lambda3,
            a,
            b3: b.add(&b).add(&b),
        }
    }

    fn apply(&self, p: &Affine<C>) -> Affine<C> {
        Affine {
            x: p.x.mul(&self.lambda2),
            y: p.y.mul(&self.lambda3),
        }
    }
}

impl<C: Curve> Zeroize for Isomorphism<C> {
    fn zeroize(&mut self) {
        self.lambda2.zeroize();
        self.lambda3.zeroize();
        self.a.zeroize();
        self.b3.zeroize();
    }
}

/// Whether a value computed from public inputs is zero.
fn public_is_zero<F: Field>(x: &F) -> bool {
    x.is_zero().declassify()
}

/// `k` as a nonzero field element (`n < p`, so nonzero for `k != 0`), by
/// which each table is scaled: the same points in bytes that differ between
/// scalars, so a bus observer of deterministic memory encryption can't
/// tabulate them in advance (TEE.fail). It is not random: a repeated scalar
/// repeats its bytes.
fn blind<C: Curve>(k_be: &[u8; MAX_LEN]) -> C::Fe {
    const { assert!(C::Scalar::LEN == C::Fe::LEN) };
    let (blind, _) = C::Fe::from_be_ct(k_be.get(..C::Fe::LEN).unwrap_or_default());
    C::Fe::select(&blind, &C::Fe::ONE, blind.is_zero())
}

/// Bit `i` of the `LEN`-byte big-endian scalar `be`; zero past its end.
fn bit_le<C: Curve>(be: &[u8; MAX_LEN], i: u32) -> u8 {
    let byte = usize::try_from(i >> 3)
        .ok()
        .and_then(|i| C::Scalar::LEN.checked_sub(i)?.checked_sub(1))
        .and_then(|i| be.get(i));
    byte.map_or(0, |b| (b >> (i & 7)) & 1)
}

/// The number of [`regular_digit`]s: enough that the top one, the bits
/// left above them all, is below 32.
const fn regular_windows<C: Curve>() -> u32 {
    C::N_BITS.div_ceil(5)
}

/// Digit `window` of the odd `LEN`-byte big-endian `k`, by signed odd
/// 5-bit windows: odd, in `[-31, 31]`. Writing `k_i` for what is left of
/// `k` after `i` digits, `k_(i+1) = (k_i >> 5) | 1`, so `k_i = (k >> 5i) | 1`
/// and the digit, `(k_i mod 64) - 32`, reads six bits of `k`; the top one
/// is all of `k_i`. Constant time.
fn regular_digit<C: Curve>(k: &[u8; MAX_LEN], window: u32, windows: u32) -> i8 {
    let position = window.wrapping_mul(5);
    let width = if window.wrapping_add(1) == windows {
        5
    } else {
        6
    };
    let bits = (0..width).rev().fold(0u8, |w, j| {
        (w << 1) | bit_le::<C>(k, position.wrapping_add(j))
    }) | 1;
    let digit = if width == 5 {
        bits
    } else {
        bits.wrapping_sub(32)
    };
    digit.cast_signed()
}

/// `[d]P` for an odd [`regular_digit`] `d`, from `table = [1]P, [3]P, ...,
/// [31]P`, reading every entry.
fn lookup_odd<C: Curve>(table: &[Jacobian<C>; 16], digit: i8) -> Jacobian<C> {
    let sign = digit >> 7;
    let index = (digit ^ sign).wrapping_sub(sign).cast_unsigned() >> 1;
    let p = Jacobian::<C> {
        x: C::Fe::lookup(table, index, |p| &p.x),
        y: C::Fe::lookup(table, index, |p| &p.y),
        z: C::Fe::lookup(table, index, |p| &p.z),
    };
    Jacobian::select(&p, &p.negate(), Choice::from_bit(sign.cast_unsigned() & 1))
}

/// `P, [3]P, [5]P, ...`, `N` of them. `P` must not be the identity.
fn odd_multiples<C: Curve, const N: usize>(p: &Jacobian<C>) -> [Jacobian<C>; N] {
    let double = p.double();
    let mut table = [*p; N];
    let mut next = *p;
    if let Some((_, rest)) = table.split_first_mut() {
        for entry in rest {
            next = next.add(&double);
            *entry = next;
        }
    }
    table
}

/// The longest width-5 NAF: one digit per bit of P-521's scalars, and a
/// carry.
const NAF_LEN: usize = 8 * MAX_LEN + 1;

fn wnaf<C: Curve>(k: &C::Scalar) -> [i8; NAF_LEN] {
    let be = k.to_be();
    crate::field::wnaf(5, |i| bit_le::<C>(&be, i))
}

impl<C: Curve> Select for Point<C> {
    fn select(a: &Self, b: &Self, choice: Choice) -> Self {
        Self {
            x: C::Fe::select(&a.x, &b.x, choice),
            y: C::Fe::select(&a.y, &b.y, choice),
            z: C::Fe::select(&a.z, &b.z, choice),
        }
    }
}

impl<C: Curve> Zeroize for Point<C> {
    fn zeroize(&mut self) {
        overwrite(self, Self::IDENTITY);
    }
}
