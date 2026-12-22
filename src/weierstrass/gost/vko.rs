//! VKO (RFC 7836 §4.3), GOST R 34.10-2012's key agreement, before its hash.

use super::dsa::reduce;
use crate::error::Unspecified;
use crate::field::{Field, MAX_LEN};
use crate::platform::dit::Guard;
use crate::platform::zeroize::Zeroize;
use crate::weierstrass::point::Point;
use crate::weierstrass::{Affine, Curve};

/// `K = (m/q · UKM · d mod q) · Q`, as little-endian `X || Y` into the
/// first `2 LEN` bytes of `out`, for a valid big-endian private key `d`, a
/// peer key `q` on the curve and a little-endian `ukm`.
///
/// `[m/q]Q` comes first: it is in the subgroup for any `Q` on the curve,
/// as the constant-time multiplication requires.
///
/// # Errors
///
/// [`Unspecified`] if `ukm` is longer than half a scalar or zero, or
/// `[m/q]Q` is the identity.
pub(crate) fn agree<C: Curve>(
    d: &[u8],
    q: &Affine<C>,
    ukm: &[u8],
    out: &mut [u8],
    _: &Guard,
) -> Result<(), Unspecified> {
    if ukm.len() > C::Scalar::LEN >> 1 {
        return Err(Unspecified);
    }
    let mut ukm_be = [0; MAX_LEN];
    let ukm_be = ukm_be.get_mut(..C::Scalar::LEN).unwrap_or_default();
    for (o, &b) in ukm_be.iter_mut().rev().zip(ukm) {
        *o = b;
    }
    let ukm = reduce::<C>(ukm_be);
    if ukm.is_zero().declassify() {
        return Err(Unspecified);
    }
    let cleared = (0..C::COFACTOR_LOG2).fold(Point::from_affine(q), |p, _| p.double());
    let (cleared, identity) = cleared.to_affine();
    if identity.declassify() {
        return Err(Unspecified);
    }
    let (mut d, _) = C::Scalar::from_be_ct(d);
    let mut k = d.mul(&ukm);
    let (mut shared, identity) = C::mul(&k, &cleared);
    d.zeroize();
    k.zeroize();
    let written = (!identity.declassify())
        .then(|| shared.encode_le(out))
        .flatten();
    shared.x.zeroize();
    shared.y.zeroize();
    written.ok_or(Unspecified)
}
