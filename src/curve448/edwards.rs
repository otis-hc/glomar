//! The edwards448 group, `x^2 + y^2 = 1 + d x^2 y^2` with `d = -39081`, in
//! projective coordinates `(X : Y : Z)`, `x = X/Z`, `y = Y/Z`.
//!
//! Addition and doubling are RFC 8032 §5.2.4's formulas, with its names.
//! `d` is not a square, so they are complete: no special cases, so no
//! branches. [`Point::mul`] is constant time in the scalar;
//! [`Point::vartime_mul_double_base`] is for public inputs only.

use super::field::Fe;
use super::scalar::{Scalar, to_le};
use crate::field::{Field, hex, reversed};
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
}

impl Point {
    pub(crate) const IDENTITY: Self = Self {
        x: Fe::ZERO,
        y: Fe::ONE,
        z: Fe::ONE,
    };

    /// The RFC 8032 §5.2 base point B.
    pub(crate) const BASE: Self = Self {
        x: Fe::from_le(&reversed(&hex(
            "4f1970c66bed0ded221d15a622bf36da9e146570470f1767ea6de324a3d3a46412ae1af72ab66511433b80e18b00938e2626a82bc70cc05e",
        ))),
        y: Fe::from_le(&reversed(&hex(
            "693f46716eb6bc248876203756c9c7624bea73736ca3984087789c1e05a0c2d73ad3ff1ce67c39c4fdbd132c4ed7c8ad9808795bf230fa14",
        ))),
        z: Fe::ONE,
    };

    pub(crate) fn negate(&self) -> Self {
        Self {
            x: self.x.negate(),
            ..*self
        }
    }

    /// RFC 8032 §5.2.4, addition.
    #[allow(clippy::many_single_char_names, reason = "RFC 8032's names")]
    pub(crate) fn add(&self, rhs: &Self) -> Self {
        let a = self.z.mul(&rhs.z);
        let b = a.square();
        let c = self.x.mul(&rhs.x);
        let d = self.y.mul(&rhs.y);
        let e = D.mul(&c).mul(&d);
        let f = b.sub(&e);
        let g = b.add(&e);
        let h = self.x.add(&self.y).mul(&rhs.x.add(&rhs.y));
        Self {
            x: a.mul(&f).mul(&h.sub(&c).sub(&d)),
            y: a.mul(&g).mul(&d.sub(&c)),
            z: f.mul(&g),
        }
    }

    /// RFC 8032 §5.2.4, doubling.
    #[allow(clippy::many_single_char_names, reason = "RFC 8032's names")]
    pub(crate) fn double(&self) -> Self {
        let b = self.x.add(&self.y).square();
        let c = self.x.square();
        let d = self.y.square();
        let e = c.add(&d);
        let h = self.z.square();
        let j = e.sub(&h.add(&h));
        Self {
            x: b.sub(&e).mul(&j),
            y: e.mul(&c.sub(&d)),
            z: e.mul(&j),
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
        Some(Self { x, y, z: Fe::ONE })
    }

    /// `[k]self`, constant time in `k` and `self`: 4-bit windows from the
    /// top, each choosing from `[0]P .. [15]P` by scanning every entry.
    ///
    /// The table is scaled by `k` as a field element, as in the Weierstrass
    /// `Point::mul`, so its bytes differ between calls (TEE.fail).
    pub(crate) fn mul(&self, k: &Scalar) -> Self {
        let mut be = k.to_be();
        let (mut blind, _) = Fe::from_be_ct(be.get(..Fe::LEN).unwrap_or_default());
        be.zeroize();
        blind = Fe::select(&blind, &Fe::ONE, blind.is_zero());
        let identity = Self {
            x: Fe::ZERO,
            y: blind,
            z: blind,
        };
        let mut table = multiples(&identity, &self.scale(&blind));
        blind.zeroize();
        let mut le = to_le(k);
        let mut acc = Self::IDENTITY;
        for &byte in le.iter().rev() {
            for nibble in [byte >> 4, byte & 0x0f] {
                acc = acc.double().double().double().double();
                let entry = (1u8..).zip(&table[1..]).fold(table[0], |out, (i, p)| {
                    Self::select(&out, p, Choice::equal(i, nibble))
                });
                acc = acc.add(&entry);
            }
        }
        le.zeroize();
        overwrite(&mut table, [Self::IDENTITY; 16]);
        acc
    }

    fn scale(&self, lambda: &Fe) -> Self {
        Self {
            x: self.x.mul(lambda),
            y: self.y.mul(lambda),
            z: self.z.mul(lambda),
        }
    }

    /// `[a]B + [b]Q` by interleaved 4-bit windows. Variable time: public
    /// inputs only.
    pub(crate) fn vartime_mul_double_base(a: &Scalar, b: &Scalar, q: &Self) -> Self {
        let tb = multiples(&Self::IDENTITY, &Self::BASE);
        let tq = multiples(&Self::IDENTITY, q);
        let (a, b) = (to_le(a), to_le(b));
        let mut acc = Self::IDENTITY;
        for (&x, &y) in a.iter().rev().zip(b.iter().rev()) {
            for (da, db) in [(x >> 4, y >> 4), (x & 0x0f, y & 0x0f)] {
                acc = acc.double().double().double().double();
                if let Some(p) = tb.get(usize::from(da)).filter(|_| da != 0) {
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
fn multiples(identity: &Point, p: &Point) -> [Point; 16] {
    let mut table = [*identity; 16];
    let mut next = *identity;
    for entry in &mut table {
        *entry = next;
        next = next.add(p);
    }
    table
}

impl Select for Point {
    fn select(a: &Self, b: &Self, choice: Choice) -> Self {
        Self {
            x: Fe::select(&a.x, &b.x, choice),
            y: Fe::select(&a.y, &b.y, choice),
            z: Fe::select(&a.z, &b.z, choice),
        }
    }
}
