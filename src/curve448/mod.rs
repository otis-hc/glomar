//! Curve448 (RFC 7748) and edwards448 (RFC 8032) over fiat-crypto's
//! verified field and scalar arithmetic.

pub(crate) mod ed448;
pub(crate) mod edwards;
pub(crate) mod field;
pub(crate) mod scalar;

use crate::field::Field;
use crate::montgomery;
use crate::platform::ct::{Blinded, opaque};
use crate::platform::dit::Guard;
use crate::platform::zeroize::Zeroize;
use edwards::Point;
use field::{Fe, Loose};
use scalar::from_le_mod_order;

/// `a24 = (156326 - 2) / 4` (RFC 7748 §5).
const A24: Fe = Fe::from_le(&{
    let mut le = [0; 56];
    let [lo, hi, ..] = 39081u32.to_le_bytes();
    le[0] = lo;
    le[1] = hi;
    le
});

/// RFC 7748 §5 X448, without the all-zero output check.
pub(crate) fn x448(scalar: &[u8; 56], point: &[u8; 56], _: &Guard) -> [u8; 56] {
    let mut clamped = *scalar;
    clamped[0] &= 0xfc;
    clamped[55] |= 0x80;

    // Even and below 2p, so not p, the one multiple of p it could be: a
    // nonzero blind.
    let blind = Fe::from_le(&clamped);
    // Word by word through a barrier: decoding `point` in place, LLVM
    // gathers its 7-byte limbs (AVX-512), and gathers are not in Intel's
    // DOIT list.
    let mut copied = [0; 56];
    for (out, word) in copied
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .zip(point.as_chunks().0)
    {
        *out = opaque(u64::from_le_bytes(*word)).to_le_bytes();
    }
    let u = montgomery::ladder(Fe::from_le(&copied), &clamped, 448, blind);
    clamped.zeroize();
    u.to_le()
}

/// RFC 7748 X448 with the base point `u = 5`, as `[k]B` on edwards448
/// mapped to Curve448 (see [`Point::to_montgomery_u`]). `B` has order L, so
/// the clamped scalar may be reduced mod L.
pub(crate) fn x448_base(scalar: &[u8; 56], _: &Guard) -> [u8; 56] {
    let mut clamped = [0; 57];
    clamped.iter_mut().zip(scalar).for_each(|(c, &s)| *c = s);
    clamped[0] &= 0xfc;
    clamped[55] |= 0x80;
    let mut k = from_le_mod_order(&clamped);
    clamped.zeroize();
    let u = Point::mul_base(&k).to_montgomery_u();
    k.zeroize();
    u
}

impl montgomery::LadderField for Fe {
    type Loose = Loose;
    const ZERO: Self = <Self as Field>::ZERO;

    fn add(self, rhs: Self) -> Loose {
        self.add_loose(rhs)
    }

    fn sub(self, rhs: Self) -> Loose {
        self.sub_loose(rhs)
    }

    fn relax(self) -> Loose {
        Self::relax(self)
    }

    fn mul(a: Loose, b: Loose) -> Self {
        a.mul(b)
    }

    fn square(a: Loose) -> Self {
        a.square()
    }

    fn negate(self) -> Self {
        Field::negate(&self)
    }

    fn invert(self) -> Self {
        Field::invert(&self)
    }

    fn swap(a: &Self, b: &Self, c: Blinded) -> (Self, Self) {
        Self::swap(a, b, c)
    }

    fn aa_plus_a24_e(aa: Self, _: Self, e: Loose) -> Loose {
        aa.add_loose(A24.relax().mul(e))
    }
}

#[cfg(test)]
mod tests;
