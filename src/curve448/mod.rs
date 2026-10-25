//! Curve448 (RFC 7748) and edwards448 (RFC 8032) over fiat-crypto's
//! verified field and scalar arithmetic.

pub(crate) mod ed448;
pub(crate) mod edwards;
pub(crate) mod field;
pub(crate) mod scalar;

use crate::field::Field;
use crate::platform::ct::{Choice, Select};
use crate::platform::zeroize::Zeroize;
use field::Fe;

/// A projective x-coordinate `X : Z`.
type Projective = (Fe, Fe);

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
pub(crate) fn x448(scalar: &[u8; 56], point: &[u8; 56]) -> [u8; 56] {
    let mut clamped = *scalar;
    clamped[0] &= 0xfc;
    clamped[55] |= 0x80;

    let x1 = Fe::from_le(point);
    let (mut p2, mut p3) = ((Fe::ONE, Fe::ZERO), (x1, Fe::ONE));
    let mut swap = 0u8;
    // Bits 447 down to 0.
    let bits = clamped
        .iter()
        .rev()
        .flat_map(|&byte| (0..8).rev().map(move |i| (byte >> i) & 1));
    for bit in bits {
        cswap(&mut p2, &mut p3, Choice::from_bit(swap ^ bit));
        swap = bit;
        (p2, p3) = ladder_step(x1, p2, p3);
    }
    cswap(&mut p2, &mut p3, Choice::from_bit(swap));
    clamped.zeroize();
    p2.0.mul(&p2.1.invert()).to_le()
}

/// RFC 7748 X448 with the base point `u = 5`.
pub(crate) fn x448_base(scalar: &[u8; 56]) -> [u8; 56] {
    x448(scalar, &BASE_U)
}

fn cswap(a: &mut Projective, b: &mut Projective, choice: Choice) {
    Fe::swap(&mut a.0, &mut b.0, choice);
    Fe::swap(&mut a.1, &mut b.1, choice);
}

/// One RFC 7748 §5 ladder step: doubles `(x2, z2)` and adds it to `(x3, z3)`,
/// whose difference is `x1`. Names as in the RFC.
#[allow(clippy::many_single_char_names, reason = "RFC 7748's names")]
pub(crate) fn ladder_step(
    x1: Fe,
    (x2, z2): Projective,
    (x3, z3): Projective,
) -> (Projective, Projective) {
    let a = x2.add(&z2);
    let aa = a.square();
    let b = x2.sub(&z2);
    let bb = b.square();
    let e = aa.sub(&bb);
    let c = x3.add(&z3);
    let d = x3.sub(&z3);
    let da = d.mul(&a);
    let cb = c.mul(&b);
    let added = (da.add(&cb).square(), x1.mul(&da.sub(&cb).square()));
    let doubled = (aa.mul(&bb), e.mul(&aa.add(&A24.mul(&e))));
    (doubled, added)
}

#[cfg(test)]
mod tests;
