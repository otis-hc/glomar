//! Curve25519 (RFC 7748) and edwards25519 (RFC 8032) over fiat-crypto's
//! verified field and scalar arithmetic.

pub(crate) mod ed25519;
pub(crate) mod edwards;
pub(crate) mod elligator2;
mod fiat;
pub(crate) mod field;
pub(crate) mod red25519;
pub(crate) mod scalar;

use crate::montgomery;
use crate::platform::ct::Blinded;
use crate::platform::dit::Guard;
use crate::platform::zeroize::Zeroize;
use edwards::Point;
use field::Fe;
use scalar::Scalar;

/// RFC 7748 §5 X25519 by the Montgomery ladder, without the all-zero output
/// check.
pub(crate) fn x25519(scalar: &[u8; 32], point: &[u8; 32], _: &Guard) -> [u8; 32] {
    let mut clamped = clamp(scalar);
    // Bit 255 is clear after clamping. The clamped scalar is even and below
    // 2p, so not p, the one multiple of p it could be: a nonzero blind.
    let blind = Fe::from_bytes(&clamped);
    let u = montgomery::ladder(Fe::from_bytes(point), &clamped, 255, blind);
    clamped.zeroize();
    u.to_bytes()
}

/// RFC 7748 X25519 with the base point `u = 9`, as `[s]B` on edwards25519,
/// whose image is `u = 9`, mapped to its u-coordinate. `B` has order L, so the
/// clamped scalar may be reduced mod L; it is never 0 mod L, so the result is
/// never the identity.
pub(crate) fn x25519_base(scalar: &[u8; 32], _: &Guard) -> [u8; 32] {
    let mut clamped = clamp(scalar);
    let mut s = Scalar::from_bytes_mod_order(&clamped);
    clamped.zeroize();
    let u = Point::mul_base(s).to_montgomery_u();
    s.zeroize();
    u
}

impl montgomery::LadderField for Fe {
    const ZERO: Self = Self::ZERO;

    fn add(self, rhs: Self) -> Self {
        self + rhs
    }

    fn sub(self, rhs: Self) -> Self {
        self - rhs
    }

    fn mul(self, rhs: Self) -> Self {
        self * rhs
    }

    fn square(self) -> Self {
        Self::square(self)
    }

    fn invert(self) -> Self {
        Self::invert(self)
    }

    fn swap(a: &Self, b: &Self, c: Blinded) -> (Self, Self) {
        Self::swap(a, b, c)
    }

    /// `a24 = 121665`, so `AA + a24 E = BB + 121666 E`: fiat has a
    /// carrying multiply by 121666.
    fn aa_plus_a24_e(_: Self, bb: Self, e: Self) -> Self {
        bb + e.mul_121666()
    }
}

/// `decodeScalar25519` (RFC 7748 §5).
const fn clamp(scalar: &[u8; 32]) -> [u8; 32] {
    let mut clamped = *scalar;
    clamped[0] &= 0xf8;
    clamped[31] &= 0x7f;
    clamped[31] |= 0x40;
    clamped
}

#[cfg(test)]
mod tests;
