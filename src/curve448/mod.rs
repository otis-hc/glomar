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
use field::Fe;

/// `a24 = (156326 - 2) / 4` (RFC 7748 §5).
const A24: Fe = Fe::from_le(&{
    let mut le = [0; 56];
    let [lo, hi, ..] = 39081u32.to_le_bytes();
    le[0] = lo;
    le[1] = hi;
    le
});

/// The base point's u-coordinate, 5.
const BASE_U: [u8; 56] = {
    let mut le = [0; 56];
    le[0] = 5;
    le
};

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

/// RFC 7748 X448 with the base point `u = 5`.
pub(crate) fn x448_base(scalar: &[u8; 56], dit: &Guard) -> [u8; 56] {
    x448(scalar, &BASE_U, dit)
}

impl montgomery::LadderField for Fe {
    const ZERO: Self = <Self as Field>::ZERO;

    fn add(self, rhs: Self) -> Self {
        Field::add(&self, &rhs)
    }

    fn sub(self, rhs: Self) -> Self {
        Field::sub(&self, &rhs)
    }

    fn mul(self, rhs: Self) -> Self {
        Field::mul(&self, &rhs)
    }

    fn square(self) -> Self {
        Field::square(&self)
    }

    fn invert(self) -> Self {
        Field::invert(&self)
    }

    fn swap(a: &Self, b: &Self, c: Blinded) -> (Self, Self) {
        Self::swap(a, b, c)
    }

    fn aa_plus_a24_e(aa: Self, _: Self, e: Self) -> Self {
        Field::add(&aa, &Field::mul(&A24, &e))
    }
}

#[cfg(test)]
mod tests;
