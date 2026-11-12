//! Points of `y^2 = x^3 + ax + b`, in homogeneous projective coordinates
//! `(X : Y : Z)`, `x = X/Z`, `y = Y/Z`; the identity is `(0 : 1 : 0)`.
//!
//! Addition and doubling are the complete formulas of Renes, Costello and
//! Batina, "Complete addition formulas for prime order elliptic curves"
//! (EUROCRYPT 2016, ePrint 2015/1060), Algorithms 1 and 3 (any `a`), 4 and 6
//! (`a = -3`) and 7 and 9 (`a = 0`), one line per step with the paper's
//! names. They hold for every pair of points, the identity included, so
//! nothing branches.

use super::{Affine, CoefficientA, Curve};
use crate::field::{Field, MAX_LEN};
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

    pub(crate) fn negate(&self) -> Self {
        Self {
            y: self.y.negate(),
            ..*self
        }
    }

    pub(crate) fn add(&self, rhs: &Self) -> Self {
        match C::A {
            CoefficientA::Zero => self.add_a0(rhs),
            CoefficientA::MinusThree => self.add_a3(rhs),
            CoefficientA::Other(a) => self.add_any_a(rhs, &a),
        }
    }

    pub(crate) fn double(&self) -> Self {
        match C::A {
            CoefficientA::Zero => self.double_a0(),
            CoefficientA::MinusThree => self.double_a3(),
            CoefficientA::Other(a) => self.double_any_a(&a),
        }
    }

    /// Algorithm 1: any `a`, with `b3 = 3b`.
    fn add_any_a(&self, rhs: &Self, a: &C::Fe) -> Self {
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
    fn double_any_a(&self, a: &C::Fe) -> Self {
        let (x, y, z) = (self.x, self.y, self.z);
        let b3 = C::B.add(&C::B).add(&C::B);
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
    /// top, each choosing from a `blind`ed `[0]P .. [15]P` by scanning every
    /// entry.
    pub(crate) fn mul(&self, k: &C::Scalar) -> Self {
        let mut bytes = k.to_be();
        let mut blind = blind::<C>(&bytes);
        let mut table = multiples(&Self::blinded_identity(&blind), &self.scale(&blind));
        blind.zeroize();
        let mut acc = Self::IDENTITY;
        for &byte in bytes.iter().take(C::Scalar::LEN) {
            for nibble in [byte >> 4, byte & 0x0f] {
                acc = acc.double().double().double().double();
                acc = acc.add(&lookup(&table, nibble));
            }
        }
        bytes.zeroize();
        overwrite(&mut table, [Self::IDENTITY; 16]);
        acc
    }

    /// `[k]G`, constant time in `k`, by a four-tooth comb (Lim and Lee,
    /// CRYPTO '94). With `d = ceil(N_BITS / 4)`, bits `i`, `i + d`, `i + 2d`
    /// and `i + 3d` of `k` pick a sum of `G`, `[2^d]G`, `[2^2d]G` and
    /// `[2^3d]G` from 16 entries, so `d` doublings suffice. The entries are
    /// built per call, `blind`ed.
    pub(crate) fn mul_base(k: &C::Scalar) -> Self {
        let spacing = C::N_BITS.div_ceil(4);
        let mut bytes = k.to_be();
        let mut blind = blind::<C>(&bytes);
        let mut table = [Self::blinded_identity(&blind); 16];
        // Entry `s` is the sum of the teeth whose bits are set in `s`.
        for (tooth, half) in core::iter::once(&C::G).chain(&C::COMB).zip([1, 2, 4, 8]) {
            let tooth = Self {
                x: tooth.x.mul(&blind),
                y: tooth.y.mul(&blind),
                z: blind,
            };
            if let Some((low, [first, high @ ..])) = table.split_at_mut_checked(half) {
                *first = tooth;
                for (h, l) in high.iter_mut().zip(low.iter().skip(1)) {
                    *h = l.add(&tooth);
                }
            }
        }
        blind.zeroize();
        let mut acc = Self::IDENTITY;
        for column in (0..spacing).rev() {
            let digit = (0..4u32).rev().fold(0, |digit, tooth| {
                let position = column.wrapping_add(tooth.wrapping_mul(spacing));
                (digit << 1) | bit_le::<C>(&bytes, position)
            });
            acc = acc.double().add(&lookup(&table, digit));
        }
        bytes.zeroize();
        overwrite(&mut table, [Self::IDENTITY; 16]);
        acc
    }

    /// `(0 : λ : 0)`, so that no table entry is a fixed constant.
    const fn blinded_identity(lambda: &C::Fe) -> Self {
        Self {
            y: *lambda,
            ..Self::IDENTITY
        }
    }

    fn scale(&self, lambda: &C::Fe) -> Self {
        Self {
            x: self.x.mul(lambda),
            y: self.y.mul(lambda),
            z: self.z.mul(lambda),
        }
    }

    /// `[a]G + [b]Q` by interleaved width-5 NAFs. Variable time: public
    /// inputs only.
    pub(crate) fn vartime_mul_double_base(a: &C::Scalar, b: &C::Scalar, q: &Self) -> Self {
        let tables = [odd_multiples(&Self::from_affine(&C::G)), odd_multiples(q)];
        let (na, nb) = (wnaf::<C>(a), wnaf::<C>(b));
        let digits = na.iter().zip(&nb).rev();
        let mut acc = Self::IDENTITY;
        for (&da, &db) in digits.skip_while(|&(&a, &b)| a == 0 && b == 0) {
            acc = acc.double();
            for (table, digit) in tables.iter().zip([da, db]) {
                let entry = table.get(usize::from(digit.unsigned_abs() >> 1));
                if let Some(p) = entry.filter(|_| digit != 0) {
                    acc = acc.add(&if digit < 0 { p.negate() } else { *p });
                }
            }
        }
        acc
    }

    /// Whether this is not the identity and has x-coordinate `x`, with no
    /// inversion. Variable time: public inputs only.
    pub(crate) fn vartime_has_x(&self, x: &C::Fe) -> bool {
        !self.z.vartime_eq(&C::Fe::ZERO) && self.x.vartime_eq(&x.mul(&self.z))
    }
}

/// `k` as a nonzero field element (`n < p`, so nonzero for `k != 0`), by
/// which each table is scaled: `(λX : λY : λZ)` is the same point, but the
/// entries are no longer the same bytes on every call, which a bus observer
/// of deterministic memory encryption could tabulate (TEE.fail).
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

/// `table[index]`, reading every entry.
fn lookup<C: Curve>(table: &[Point<C>; 16], index: u8) -> Point<C> {
    (1u8..).zip(&table[1..]).fold(table[0], |out, (i, p)| {
        Point::select(&out, p, Choice::equal(i, index))
    })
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

/// `P, [3]P, ..., [15]P`.
fn odd_multiples<C: Curve>(p: &Point<C>) -> [Point<C>; 8] {
    let double = p.double();
    let mut table = [*p; 8];
    let mut next = *p;
    for entry in table.iter_mut().skip(1) {
        next = next.add(&double);
        *entry = next;
    }
    table
}

/// The longest width-5 NAF: one digit per bit of P-521's scalars, and a
/// carry.
const NAF_LEN: usize = 8 * MAX_LEN + 1;

/// The width-5 NAF of `k`, little-endian: each digit zero or odd in
/// `[-15, 15]`, and any nonzero one followed by four zeros. Variable time.
fn wnaf<C: Curve>(k: &C::Scalar) -> [i8; NAF_LEN] {
    let be = k.to_be();
    let mut naf = [0; NAF_LEN];
    let (mut i, mut carry) = (0u32, 0);
    while let Some(slot) = naf.get_mut(usize::try_from(i).unwrap_or(usize::MAX)) {
        let bits = (0..5u32)
            .rev()
            .fold(0u8, |w, j| (w << 1) | bit_le::<C>(&be, i.wrapping_add(j)));
        let window = bits.wrapping_add(carry);
        if window & 1 == 0 {
            i = i.wrapping_add(1);
            continue;
        }
        carry = u8::from(window > 16);
        *slot = i8::try_from(window).map_or(0, |w| if w < 16 { w } else { w.wrapping_sub(32) });
        i = i.wrapping_add(5);
    }
    naf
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
