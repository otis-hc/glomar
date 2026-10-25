//! Curve25519 (RFC 7748) and edwards25519 (RFC 8032) over fiat-crypto's
//! verified field and scalar arithmetic. Scalar multiplication runs on
//! s2n-bignum's verified assembly where it is linked.

pub(crate) mod ed25519;
pub(crate) mod edwards;
mod fiat;
pub(crate) mod field;
pub(crate) mod scalar;

use crate::platform::ct::{Choice, Select};
use crate::platform::zeroize::Zeroize;
use edwards::Point;
use field::Fe;
use scalar::Scalar;

/// A projective x-coordinate `X : Z`.
type Projective = (Fe, Fe);

/// RFC 7748 §5 X25519, without the all-zero output check.
pub(crate) fn x25519(scalar: &[u8; 32], point: &[u8; 32]) -> [u8; 32] {
    s2n_bignum_or!(
        crate::s2n_bignum::curve25519::x25519(scalar, point),
        ladder(scalar, point),
    )
}

/// RFC 7748 X25519 with the base point `u = 9`.
pub(crate) fn x25519_base(scalar: &[u8; 32]) -> [u8; 32] {
    s2n_bignum_or!(
        crate::s2n_bignum::curve25519::x25519_base(scalar),
        base_via_edwards(scalar),
    )
}

/// [`x25519`] by the RFC 7748 §5 Montgomery ladder.
fn ladder(scalar: &[u8; 32], point: &[u8; 32]) -> [u8; 32] {
    let mut clamped = *scalar;
    clamped[0] &= 0xf8;
    clamped[31] &= 0x7f;
    clamped[31] |= 0x40;

    let x1 = Fe::from_bytes(point);
    let (mut p2, mut p3) = ((Fe::ONE, Fe::ZERO), (x1, Fe::ONE));
    let mut swap = 0u8;
    // Bits 254 down to 0; bit 255 is clear after clamping.
    let bits = clamped
        .iter()
        .rev()
        .flat_map(|&byte| (0..8).rev().map(move |i| (byte >> i) & 1))
        .skip(1);
    for bit in bits {
        cswap(&mut p2, &mut p3, Choice::from_bit(swap ^ bit));
        swap = bit;
        (p2, p3) = ladder_step(x1, p2, p3);
    }
    cswap(&mut p2, &mut p3, Choice::from_bit(swap));
    clamped.zeroize();
    (p2.0 * p2.1.invert()).to_bytes()
}

/// [`x25519_base`] as `[s]B` on edwards25519, whose image is `u = 9`, mapped
/// to its u-coordinate. `B` has order L, so the clamped scalar may be reduced
/// mod L; it is never 0 mod L, so the result is never the identity.
fn base_via_edwards(scalar: &[u8; 32]) -> [u8; 32] {
    let mut clamped = *scalar;
    clamped[0] &= 0xf8;
    clamped[31] &= 0x7f;
    clamped[31] |= 0x40;
    let mut s = Scalar::from_bytes_mod_order(&clamped);
    clamped.zeroize();
    let u = Point::mul_base(s).to_montgomery_u();
    s.zeroize();
    u
}

fn cswap(a: &mut Projective, b: &mut Projective, choice: Choice) {
    Fe::swap(&mut a.0, &mut b.0, choice);
    Fe::swap(&mut a.1, &mut b.1, choice);
}

/// One RFC 7748 §5 ladder step: doubles `(x2, z2)` and adds it to `(x3, z3)`,
/// whose difference is `x1`. Names as in the RFC.
pub(crate) fn ladder_step(
    x1: Fe,
    (x2, z2): Projective,
    (x3, z3): Projective,
) -> (Projective, Projective) {
    let a = x2 + z2;
    let aa = a.square();
    let b = x2 - z2;
    let bb = b.square();
    let aa_minus_bb = aa - bb;
    let c = x3 + z3;
    let d = x3 - z3;
    let da = d * a;
    let cb = c * b;
    // a24 = 121665: AA + a24 E = BB + 121666 E.
    let doubled = (aa * bb, aa_minus_bb * (bb + aa_minus_bb.mul_121666()));
    let added = ((da + cb).square(), x1 * (da - cb).square());
    (doubled, added)
}

#[cfg(test)]
mod tests;
