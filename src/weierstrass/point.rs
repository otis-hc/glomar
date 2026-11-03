//! Points of `y^2 = x^3 + ax + b` with `a = -3` or `a = 0`, in homogeneous
//! projective coordinates `(X : Y : Z)`, `x = X/Z`, `y = Y/Z`; the identity
//! is `(0 : 1 : 0)`.
//!
//! Addition and doubling are the complete formulas of Renes, Costello and
//! Batina, "Complete addition formulas for prime order elliptic curves"
//! (EUROCRYPT 2016, ePrint 2015/1060), Algorithms 4 and 6 (`a = -3`) and 7
//! and 9 (`a = 0`), one line per step with the paper's names. They hold for
//! every pair of points, the identity included, so nothing branches.

use super::{Affine, Curve};
use crate::field::Field;
use crate::platform::ct::{Choice, Select};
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

    #[cfg(test)]
    pub(crate) fn negate(&self) -> Self {
        Self {
            y: self.y.negate(),
            ..*self
        }
    }

    pub(crate) fn add(&self, rhs: &Self) -> Self {
        if C::A_IS_ZERO {
            self.add_a0(rhs)
        } else {
            self.add_a3(rhs)
        }
    }

    pub(crate) fn double(&self) -> Self {
        if C::A_IS_ZERO {
            self.double_a0()
        } else {
            self.double_a3()
        }
    }

    /// Algorithm 4: `a = -3`.
    fn add_a3(&self, rhs: &Self) -> Self {
        let (x1, y1, z1) = (self.x, self.y, self.z);
        let (x2, y2, z2) = (rhs.x, rhs.y, rhs.z);
        let b = C::B;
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
    fn double_a3(&self) -> Self {
        let (x, y, z) = (self.x, self.y, self.z);
        let b = C::B;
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
    fn add_a0(&self, rhs: &Self) -> Self {
        let (x1, y1, z1) = (self.x, self.y, self.z);
        let (x2, y2, z2) = (rhs.x, rhs.y, rhs.z);
        let b3 = C::B.add(&C::B).add(&C::B);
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
    fn double_a0(&self) -> Self {
        let (x, y, z) = (self.x, self.y, self.z);
        let b3 = C::B.add(&C::B).add(&C::B);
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

    /// `[k]self`, constant time in `k` and `self`: 4-bit windows from the
    /// top, each choosing from `[0]P .. [15]P` by scanning every entry.
    ///
    /// The table is scaled by `k` itself as a field element (`n < p`, so
    /// nonzero for `k != 0`): `(kX : kY : kZ)` is the same point, but the
    /// entries are no longer the same bytes on every call, which a bus
    /// observer of deterministic memory encryption could tabulate (TEE.fail).
    pub(crate) fn mul(&self, k: &C::Scalar) -> Self {
        const { assert!(C::Scalar::LEN == C::Fe::LEN) };
        let mut bytes = k.to_be();
        let (mut blind, _) = C::Fe::from_be_ct(bytes.get(..C::Fe::LEN).unwrap_or_default());
        blind = C::Fe::select(&blind, &C::Fe::ONE, blind.is_zero());
        let identity = Self {
            y: blind,
            ..Self::IDENTITY
        };
        let mut table = multiples(&identity, &self.scale(&blind));
        blind.zeroize();
        let mut acc = Self::IDENTITY;
        for &byte in bytes.iter().take(C::Scalar::LEN) {
            for nibble in [byte >> 4, byte & 0x0f] {
                acc = acc.double().double().double().double();
                let entry = (1u8..).zip(&table[1..]).fold(table[0], |out, (i, p)| {
                    Self::select(&out, p, Choice::equal(i, nibble))
                });
                acc = acc.add(&entry);
            }
        }
        bytes.zeroize();
        overwrite(&mut table, [Self::IDENTITY; 16]);
        acc
    }

    fn scale(&self, lambda: &C::Fe) -> Self {
        Self {
            x: self.x.mul(lambda),
            y: self.y.mul(lambda),
            z: self.z.mul(lambda),
        }
    }

    /// `[a]G + [b]Q` by interleaved 4-bit windows. Variable time: public
    /// inputs only.
    pub(crate) fn vartime_mul_double_base(a: &C::Scalar, b: &C::Scalar, q: &Self) -> Self {
        let tg = multiples(&Self::IDENTITY, &Self::from_affine(&C::G));
        let tq = multiples(&Self::IDENTITY, q);
        let (ea, eb) = (a.to_be(), b.to_be());
        let len = C::Scalar::LEN;
        let mut acc = Self::IDENTITY;
        for (&x, &y) in ea.iter().zip(&eb).take(len) {
            for (da, db) in [(x >> 4, y >> 4), (x & 0x0f, y & 0x0f)] {
                acc = acc.double().double().double().double();
                if let Some(p) = tg.get(usize::from(da)).filter(|_| da != 0) {
                    acc = acc.add(p);
                }
                if let Some(p) = tq.get(usize::from(db)).filter(|_| db != 0) {
                    acc = acc.add(p);
                }
            }
        }
        acc
    }
}

/// `[0]P, [1]P, ..., [15]P`, from `identity`, any form of the identity.
fn multiples<C: Curve>(identity: &Point<C>, p: &Point<C>) -> [Point<C>; 16] {
    let mut table = [*identity; 16];
    let mut next = *identity;
    for entry in &mut table {
        *entry = next;
        next = next.add(p);
    }
    table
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
