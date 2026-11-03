//! GF(2^448 - 2^224 - 1) on fiat-crypto's verified unsaturated arithmetic.
//!
//! Every [`Fe`] is tight-bounded: fiat's postcondition for each operation
//! used here, and its precondition for every input. Constant time.

use crate::fiat::p448::{
    fiat_p448_add, fiat_p448_carry, fiat_p448_carry_mul, fiat_p448_carry_square,
    fiat_p448_from_bytes, fiat_p448_loose_field_element as Loose, fiat_p448_opp, fiat_p448_relax,
    fiat_p448_selectznz, fiat_p448_sub, fiat_p448_tight_field_element as Tight, fiat_p448_to_bytes,
};
use crate::field::{Field, pow, reversed};
use crate::platform::ct::{Blinded, Choice, Select, bytes_equal, swap_words};
use crate::platform::zeroize::{Zeroize, overwrite};

#[derive(Clone, Copy)]
pub(crate) struct Fe(Tight);

/// `p - 2` and `(p - 3) / 4`, little-endian.
const P_MINUS_2: [u64; 7] = [
    0xffff_ffff_ffff_fffd,
    u64::MAX,
    u64::MAX,
    0xffff_fffe_ffff_ffff,
    u64::MAX,
    u64::MAX,
    u64::MAX,
];
const P_MINUS_3_OVER_4: [u64; 7] = [
    u64::MAX,
    u64::MAX,
    u64::MAX,
    0xffff_ffff_bfff_ffff,
    u64::MAX,
    u64::MAX,
    0x3fff_ffff_ffff_ffff,
];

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

    /// `self^((p - 3) / 4)`, for square roots.
    pub(crate) fn pow_p34(&self) -> Self {
        pow(self, &P_MINUS_3_OVER_4)
    }

    /// The low bit of the canonical encoding (RFC 8032's sign of `x`).
    pub(crate) const fn sign_bit(self) -> u8 {
        self.to_le()[0] & 1
    }
}

const fn relax(tight: &Tight) -> Loose {
    let mut out = Loose([0; 8]);
    fiat_p448_relax(&mut out, tight);
    out
}

const fn carry(loose: &Loose) -> Fe {
    let mut out = Tight([0; 8]);
    fiat_p448_carry(&mut out, loose);
    Fe(out)
}

impl Field for Fe {
    const ZERO: Self = Self(Tight([0; 8]));
    const ONE: Self = Self(Tight([1, 0, 0, 0, 0, 0, 0, 0]));
    const LEN: usize = 56;

    fn add(&self, rhs: &Self) -> Self {
        let mut out = Loose([0; 8]);
        fiat_p448_add(&mut out, &self.0, &rhs.0);
        carry(&out)
    }

    fn sub(&self, rhs: &Self) -> Self {
        let mut out = Loose([0; 8]);
        fiat_p448_sub(&mut out, &self.0, &rhs.0);
        carry(&out)
    }

    fn mul(&self, rhs: &Self) -> Self {
        let mut out = Tight([0; 8]);
        fiat_p448_carry_mul(&mut out, &relax(&self.0), &relax(&rhs.0));
        Self(out)
    }

    fn square(&self) -> Self {
        let mut out = Tight([0; 8]);
        fiat_p448_carry_square(&mut out, &relax(&self.0));
        Self(out)
    }

    fn negate(&self) -> Self {
        let mut out = Loose([0; 8]);
        fiat_p448_opp(&mut out, &self.0);
        carry(&out)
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
        pow(self, &P_MINUS_2)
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
