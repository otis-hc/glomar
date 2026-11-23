//! Curve25519 (RFC 7748) and edwards25519 (RFC 8032): s2n-bignum's proven
//! scalar multiplications where linked, over fiat-crypto's verified field
//! and scalar arithmetic otherwise.

pub(crate) mod ed25519;
pub(crate) mod edwards;
pub(crate) mod elligator2;
mod fiat;
pub(crate) mod field;
pub(crate) mod red25519;
pub(crate) mod scalar;

use crate::montgomery;
use crate::platform::cpu::CurveTier;
use crate::platform::ct::Blinded;
use crate::platform::dit::Guard;
use crate::platform::zeroize::Zeroize;
use edwards::Point;
use field::{Fe, Loose};
use scalar::Scalar;

/// RFC 7748 §5 X25519 by the Montgomery ladder, without the all-zero output
/// check: s2n-bignum's where linked, else fiat-crypto's.
pub(crate) fn x25519(scalar: &[u8; 32], point: &[u8; 32], _: &Guard) -> [u8; 32] {
    CurveTier::get().s2n().map_or_else(
        || fiat_x25519(scalar, point),
        |s2n| s2n.x25519(scalar, point),
    )
}

fn fiat_x25519(scalar: &[u8; 32], point: &[u8; 32]) -> [u8; 32] {
    let mut clamped = clamp(scalar);
    // Bit 255 is clear after clamping. The clamped scalar is even and below
    // 2p, so not p, the one multiple of p it could be: a nonzero blind.
    let blind = Fe::from_bytes(&clamped);
    let u = montgomery::ladder(Fe::from_bytes(point), &clamped, 255, blind);
    clamped.zeroize();
    u.to_bytes()
}

/// RFC 7748 X25519 with the base point `u = 9`: s2n-bignum's where linked,
/// else [`fiat_x25519_base`].
pub(crate) fn x25519_base(scalar: &[u8; 32], _: &Guard) -> [u8; 32] {
    CurveTier::get()
        .s2n()
        .map_or_else(|| fiat_x25519_base(scalar), |s2n| s2n.x25519_base(scalar))
}

/// X25519 with the base point `u = 9`, as `[s]B` on edwards25519,
/// whose image is `u = 9`, mapped to its u-coordinate. `B` has order L, so the
/// clamped scalar may be reduced mod L; it is never 0 mod L, so the result is
/// never the identity.
fn fiat_x25519_base(scalar: &[u8; 32]) -> [u8; 32] {
    let mut clamped = clamp(scalar);
    let mut s = Scalar::from_bytes_mod_order(&clamped);
    clamped.zeroize();
    let u = Point::fiat_mul_base(s).to_montgomery_u();
    s.zeroize();
    u
}

impl montgomery::LadderField for Fe {
    type Loose = Loose;
    const ZERO: Self = Self::ZERO;

    #[inline]
    fn add(self, rhs: Self) -> Loose {
        self.add_loose(rhs)
    }

    #[inline]
    fn sub(self, rhs: Self) -> Loose {
        self.sub_loose(rhs)
    }

    #[inline]
    fn relax(self) -> Loose {
        Self::relax(self)
    }

    #[inline]
    fn mul(a: Loose, b: Loose) -> Self {
        a.mul(b)
    }

    #[inline]
    fn square(a: Loose) -> Self {
        a.square()
    }

    #[inline]
    fn negate(self) -> Self {
        Self::negate(self)
    }

    #[inline]
    fn invert(self) -> Self {
        Self::invert(self)
    }

    #[inline]
    fn swap(a: &Self, b: &Self, c: Blinded) -> (Self, Self) {
        Self::swap(a, b, c)
    }

    /// `a24 = 121665`, so `AA + a24 E = BB + 121666 E`: fiat has a
    /// carrying multiply by 121666.
    #[inline]
    fn aa_plus_a24_e(_: Self, bb: Self, e: Loose) -> Loose {
        bb.add_loose(e.mul_121666())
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
