//! GF(2^448 - 2^224 - 1) on fiat-crypto's verified unsaturated arithmetic.
//!
//! Every [`Fe`] is tight-bounded: fiat's postcondition for each operation
//! used here, and its precondition for every input. A [`Loose`] is fiat's
//! output of an add or sub before its carry, which its multiply and square
//! accept. Constant time.

use crate::fiat::p448::{
    fiat_p448_add, fiat_p448_carry, fiat_p448_carry_mul, fiat_p448_carry_square,
    fiat_p448_from_bytes, fiat_p448_loose_field_element as LooseElement, fiat_p448_opp,
    fiat_p448_relax, fiat_p448_selectznz, fiat_p448_sub, fiat_p448_tight_field_element as Tight,
    fiat_p448_to_bytes,
};
use crate::field::{Field, reversed};
use crate::platform::ct::{Blinded, Choice, Select, bytes_equal, swap_words};
use crate::platform::zeroize::{Zeroize, overwrite};

#[derive(Clone, Copy)]
pub(crate) struct Fe(Tight);

#[derive(Clone, Copy)]
pub(crate) struct Loose(LooseElement);

impl Loose {
    pub(crate) const fn carry(self) -> Fe {
        let mut out = Tight([0; 8]);
        fiat_p448_carry(&mut out, &self.0);
        Fe(out)
    }

    pub(crate) const fn mul(self, rhs: Self) -> Fe {
        let mut out = Tight([0; 8]);
        fiat_p448_carry_mul(&mut out, &self.0, &rhs.0);
        Fe(out)
    }

    pub(crate) const fn square(self) -> Fe {
        let mut out = Tight([0; 8]);
        fiat_p448_carry_square(&mut out, &self.0);
        Fe(out)
    }
}

impl Fe {
    /// Decodes 56 little-endian bytes. Values in `[p, 2^448)` are accepted
    /// and reduced, as RFC 7748 §5 requires of X448's u-coordinates.
    pub(crate) const fn from_le(bytes: &[u8; 56]) -> Self {
        let mut out = Tight([0; 8]);
        fiat_p448_from_bytes(&mut out, bytes);
        Self(out)
    }

    /// The canonical little-endian encoding.
    pub(crate) const fn to_le(self) -> [u8; 56] {
        let mut out = [0; 56];
        fiat_p448_to_bytes(&mut out, &self.0);
        out
    }

    /// `None` unless `bytes` is the canonical encoding of a value below `p`.
    /// Variable time: public inputs only.
    pub(crate) fn from_canonical_le(bytes: &[u8; 56]) -> Option<Self> {
        let fe = Self::from_le(bytes);
        (fe.to_le() == *bytes).then_some(fe)
    }

    /// `self^((p - 3) / 4)`, for square roots and inversion. In binary the
    /// exponent is 223 ones, a zero and 222 ones; `ones_n` is
    /// `self^(2^n - 1)`.
    pub(crate) const fn pow_p34(self) -> Self {
        const fn ones(run: Fe, k: u32, low: Fe) -> Fe {
            run.pow2k(k).relax().mul(low.relax())
        }
        let two = ones(self, 1, self);
        let three = ones(two, 1, self);
        let six = ones(three, 3, three);
        let twelve = ones(six, 6, six);
        let twenty_four = ones(twelve, 12, twelve);
        let thirty = ones(twenty_four, 6, six);
        let forty_eight = ones(twenty_four, 24, twenty_four);
        let ninety_six = ones(forty_eight, 48, forty_eight);
        let low_222 = ones(ones(ninety_six, 96, ninety_six), 30, thirty);
        let low_223 = ones(low_222, 1, self);
        ones(low_223, 223, low_222)
    }

    const fn pow2k(self, k: u32) -> Self {
        let mut x = self;
        let mut i = 0;
        while i < k {
            x = x.square();
            i = i.wrapping_add(1);
        }
        x
    }

    pub(crate) const fn square(self) -> Self {
        self.relax().square()
    }

    pub(crate) const fn negate(self) -> Self {
        let mut out = LooseElement([0; 8]);
        fiat_p448_opp(&mut out, &self.0);
        Loose(out).carry()
    }

    /// `p - 2 = 4 (p - 3) / 4 + 1`: the inverse, or zero for zero.
    pub(crate) const fn invert(self) -> Self {
        self.pow_p34().pow2k(2).relax().mul(self.relax())
    }

    pub(crate) const fn add_loose(self, rhs: Self) -> Loose {
        let mut out = LooseElement([0; 8]);
        fiat_p448_add(&mut out, &self.0, &rhs.0);
        Loose(out)
    }

    pub(crate) const fn sub_loose(self, rhs: Self) -> Loose {
        let mut out = LooseElement([0; 8]);
        fiat_p448_sub(&mut out, &self.0, &rhs.0);
        Loose(out)
    }

    pub(crate) const fn relax(self) -> Loose {
        let mut out = LooseElement([0; 8]);
        fiat_p448_relax(&mut out, &self.0);
        Loose(out)
    }

    /// The low bit of the canonical encoding (RFC 8032's sign of `x`).
    pub(crate) const fn sign_bit(self) -> u8 {
        self.to_le()[0] & 1
    }
}

impl Field for Fe {
    const ZERO: Self = Self(Tight([0; 8]));
    const ONE: Self = Self(Tight([1, 0, 0, 0, 0, 0, 0, 0]));
    const LEN: usize = 56;

    fn add(&self, rhs: &Self) -> Self {
        self.add_loose(*rhs).carry()
    }

    fn sub(&self, rhs: &Self) -> Self {
        self.sub_loose(*rhs).carry()
    }

    fn mul(&self, rhs: &Self) -> Self {
        self.relax().mul(rhs.relax())
    }

    fn square(&self) -> Self {
        Self::square(*self)
    }

    fn negate(&self) -> Self {
        Self::negate(*self)
    }

    fn is_zero(&self) -> Choice {
        let mut le = self.to_le();
        let any = le.iter().fold(0, |acc, &b| acc | u64::from(b));
        le.zeroize();
        Choice::is_zero(any)
    }

    fn from_be_ct(be: &[u8]) -> (Self, Choice) {
        let Ok(be) = <&[u8; 56]>::try_from(be) else {
            return (Self::ZERO, Choice::from_bit(0));
        };
        let mut le = reversed(be);
        let fe = Self::from_le(&le);
        let canonical = bytes_equal(&fe.to_le(), &le);
        le.zeroize();
        (Self::select(&Self::ZERO, &fe, canonical), canonical)
    }

    fn write_be(&self, out: &mut [u8]) -> Option<()> {
        let out = out.get_mut(..Self::LEN)?;
        let mut le = self.to_le();
        for (o, &b) in out.iter_mut().zip(le.iter().rev()) {
            *o = b;
        }
        le.zeroize();
        Some(())
    }

    fn invert(&self) -> Self {
        Self::invert(*self)
    }
}

impl Select for Fe {
    fn select(a: &Self, b: &Self, choice: Choice) -> Self {
        let mut out = [0; 8];
        fiat_p448_selectznz(&mut out, choice.bit(), &a.0.0, &b.0.0);
        Self(Tight(out))
    }
}

impl Fe {
    /// `(a, b)`, swapped if `bit` is 1, through [`swap_words`].
    pub(crate) fn swap(a: &Self, b: &Self, bit: Blinded) -> (Self, Self) {
        let (left, right) = swap_words!(&a.0.0, &b.0.0, bit, [0, 1, 2, 3, 4, 5, 6, 7]);
        (Self(Tight(left)), Self(Tight(right)))
    }
}

impl Zeroize for Fe {
    fn zeroize(&mut self) {
        overwrite(&mut self.0.0, [0; 8]);
    }
}
