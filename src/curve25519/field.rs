//! GF(2^255 - 19) on fiat-crypto's verified arithmetic.
//!
//! Every [`Fe`] holds a tight-bounded element: fiat's postcondition for each
//! operation used here, and its precondition for every input. A [`Loose`]
//! is fiat's output of an add, sub or opp before its carry, which fiat's
//! multiply and square accept, so a sum feeding a product skips the carry.
//! Constant time.

use super::fiat::field::{
    fiat_25519_add, fiat_25519_carry, fiat_25519_carry_mul, fiat_25519_carry_scmul_121666,
    fiat_25519_carry_square, fiat_25519_from_bytes, fiat_25519_loose_field_element as LooseElement,
    fiat_25519_opp, fiat_25519_relax, fiat_25519_selectznz, fiat_25519_sub,
    fiat_25519_tight_field_element as Tight, fiat_25519_to_bytes,
};
use crate::platform::ct::{self, Blinded, Choice, Select, swap_words};
use core::ops::{Add, Mul, Sub};

#[derive(Clone, Copy)]
pub(crate) struct Fe(Tight);

#[derive(Clone, Copy)]
pub(crate) struct Loose(LooseElement);

impl Fe {
    pub(crate) const ZERO: Self = Self(Tight([0; 5]));
    pub(crate) const ONE: Self = Self(Tight([1, 0, 0, 0, 0]));

    /// A constant from 51-bit limbs, least significant first.
    pub(super) const fn from_limbs(limbs: [u64; 5]) -> Self {
        Self(Tight(limbs))
    }

    /// Decodes 32 little-endian bytes, ignoring bit 255 (RFC 7748 §5).
    /// Values in [p, 2^255) are accepted and reduced.
    pub(crate) const fn from_bytes(bytes: &[u8; 32]) -> Self {
        let mut masked = *bytes;
        masked[31] &= 0x7f;
        let mut out = Tight([0; 5]);
        fiat_25519_from_bytes(&mut out, &masked);
        Self(out)
    }

    /// The canonical encoding.
    pub(crate) const fn to_bytes(self) -> [u8; 32] {
        let mut out = [0; 32];
        fiat_25519_to_bytes(&mut out, &self.0);
        out
    }

    /// The operators, callable in `const` code (for precomputed tables).
    pub(crate) const fn add(self, rhs: Self) -> Self {
        self.add_loose(rhs).carry()
    }

    pub(crate) const fn sub(self, rhs: Self) -> Self {
        self.sub_loose(rhs).carry()
    }

    pub(crate) const fn mul(self, rhs: Self) -> Self {
        self.relax().mul(rhs.relax())
    }

    pub(crate) const fn add_loose(self, rhs: Self) -> Loose {
        let mut out = LooseElement([0; 5]);
        fiat_25519_add(&mut out, &self.0, &rhs.0);
        Loose(out)
    }

    pub(crate) const fn sub_loose(self, rhs: Self) -> Loose {
        let mut out = LooseElement([0; 5]);
        fiat_25519_sub(&mut out, &self.0, &rhs.0);
        Loose(out)
    }

    pub(crate) const fn relax(self) -> Loose {
        let mut out = LooseElement([0; 5]);
        fiat_25519_relax(&mut out, &self.0);
        Loose(out)
    }

    pub(crate) const fn negate(self) -> Self {
        let mut out = LooseElement([0; 5]);
        fiat_25519_opp(&mut out, &self.0);
        Loose(out).carry()
    }

    pub(crate) const fn square(self) -> Self {
        self.relax().square()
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

    /// `self^(2^250 - 1)` and `self^11`, shared by [`Self::invert`] and
    /// [`Self::pow_p58`] (the ref10 addition chain).
    const fn pow22501(self) -> (Self, Self) {
        let t0 = self.square();
        let t2 = self.mul(t0.pow2k(2));
        let t3 = t0.mul(t2);
        let t5 = t2.mul(t3.square()); // 2^5 - 1
        let t7 = t5.pow2k(5).mul(t5); // 2^10 - 1
        let t9 = t7.pow2k(10).mul(t7); // 2^20 - 1
        let t11 = t9.pow2k(20).mul(t9); // 2^40 - 1
        let t13 = t11.pow2k(10).mul(t7); // 2^50 - 1
        let t15 = t13.pow2k(50).mul(t13); // 2^100 - 1
        let t17 = t15.pow2k(100).mul(t15); // 2^200 - 1
        let t19 = t17.pow2k(50).mul(t13); // 2^250 - 1
        (t19, t3)
    }

    /// `self^(p - 2)`: the inverse, or zero for zero.
    pub(crate) const fn invert(self) -> Self {
        let (t19, t3) = self.pow22501();
        t19.pow2k(5).mul(t3)
    }

    /// `self^((p - 5) / 8)`, for square roots.
    pub(crate) fn pow_p58(self) -> Self {
        let (t19, _) = self.pow22501();
        t19.pow2k(2) * self
    }

    /// The low bit of the canonical encoding (RFC 8032's "negative").
    pub(crate) const fn sign_bit(self) -> u8 {
        self.to_bytes()[0] & 1
    }

    /// `self^((p - 1) / 2)`: 1 for a nonzero square, -1 for a non-square, 0 for 0.
    pub(crate) fn legendre(self) -> Self {
        self.pow_p58().square().square() * self.square()
    }

    /// 1 if the represented values are equal.
    pub(crate) fn ct_eq(self, other: Self) -> Choice {
        ct::bytes_equal(&self.to_bytes(), &other.to_bytes())
    }

    /// `self` or `-self`, whichever is at most `(p - 1) / 2`: above it, and
    /// only then, `2 self mod p` is odd.
    pub(crate) fn abs(self) -> Self {
        Self::select(
            &self,
            &self.negate(),
            Choice::from_bit((self + self).sign_bit()),
        )
    }

    /// Equality of the represented values. Variable time: public inputs only.
    pub(crate) fn vartime_eq(self, other: Self) -> bool {
        self.to_bytes() == other.to_bytes()
    }
}

impl Add for Fe {
    type Output = Self;

    fn add(self, rhs: Self) -> Self {
        Self::add(self, rhs)
    }
}

impl Sub for Fe {
    type Output = Self;

    fn sub(self, rhs: Self) -> Self {
        Self::sub(self, rhs)
    }
}

impl<R: Into<Loose>> Mul<R> for Fe {
    type Output = Self;

    fn mul(self, rhs: R) -> Self {
        self.relax().mul(rhs.into())
    }
}

impl<R: Into<Self>> Mul<R> for Loose {
    type Output = Fe;

    fn mul(self, rhs: R) -> Fe {
        Self::mul(self, rhs.into())
    }
}

impl From<Fe> for Loose {
    fn from(fe: Fe) -> Self {
        fe.relax()
    }
}

impl Loose {
    #[inline]
    pub(crate) const fn carry(self) -> Fe {
        let mut out = Tight([0; 5]);
        fiat_25519_carry(&mut out, &self.0);
        Fe(out)
    }

    #[inline]
    pub(crate) const fn mul(self, rhs: Self) -> Fe {
        let mut out = Tight([0; 5]);
        fiat_25519_carry_mul(&mut out, &self.0, &rhs.0);
        Fe(out)
    }

    #[inline]
    pub(crate) const fn square(self) -> Fe {
        let mut out = Tight([0; 5]);
        fiat_25519_carry_square(&mut out, &self.0);
        Fe(out)
    }

    #[inline]
    pub(crate) const fn mul_121666(self) -> Fe {
        let mut out = Tight([0; 5]);
        fiat_25519_carry_scmul_121666(&mut out, &self.0);
        Fe(out)
    }
}

impl Select for Fe {
    fn select(a: &Self, b: &Self, choice: Choice) -> Self {
        let mut out = [0; 5];
        fiat_25519_selectznz(&mut out, choice.bit(), &a.0.0, &b.0.0);
        Self(Tight(out))
    }
}

impl Fe {
    /// `(a, b)`, swapped if `bit` is 1, through [`swap_words`].
    pub(crate) fn swap(a: &Self, b: &Self, bit: Blinded) -> (Self, Self) {
        let (left, right) = swap_words!(&a.0.0, &b.0.0, bit, [0, 1, 2, 3, 4]);
        (Self(Tight(left)), Self(Tight(right)))
    }
}
