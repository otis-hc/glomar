//! GOST R 34.10-2012 signatures (RFC 7091 §6; GOST 34.10-2018).
//!
//! The standard draws `k` at random; here it comes from ECDSA's hedged
//! RFC 6979 `HMAC_DRBG` ([`crate::weierstrass::ecdsa`]), with Streebog,
//! keyed with the private key and `e`, so a failed generator still gives a
//! sound nonce.

use crate::digest;
use crate::field::{Field, MAX_LEN};
use crate::platform::ct::{Choice, Select};
use crate::platform::dit::Guard;
use crate::platform::zeroize::Zeroize;
use crate::weierstrass::ecdsa::{candidate, nonce_drbg};
use crate::weierstrass::point::Point;
use crate::weierstrass::{Affine, Curve};

/// `x mod q` for any big-endian `x` of `LEN` bytes: with cofactor 4, digests
/// and coordinates reach `4q`, past [`Scalar::reduce_be`]. Constant time.
pub(super) fn reduce<C: Curve>(x: &[u8]) -> C::Scalar {
    let half = C::Scalar::LEN >> 1;
    let part = |bytes: &[u8]| {
        let mut padded = [0; MAX_LEN];
        let padded = padded.get_mut(..C::Scalar::LEN).unwrap_or_default();
        for (p, &b) in padded.iter_mut().rev().zip(bytes.iter().rev()) {
            *p = b;
        }
        let (scalar, _) = C::Scalar::from_be_ct(padded);
        padded.zeroize();
        scalar
    };
    let (high, low) = x.split_at(half.min(x.len()));
    // `2^(4 LEN)`: a one, then `LEN / 2` zero bytes.
    let mut shift = [0; MAX_LEN];
    if let Some(byte) = shift.get_mut(half) {
        *byte = 1;
    }
    let shift = part(
        shift
            .get(half..C::Scalar::LEN.saturating_add(1))
            .unwrap_or_default(),
    );
    part(high).mul(&shift).add(&part(low))
}

/// `e` (§6.1 steps 1 and 2): the digest, whose bytes are the standard's
/// vector in reverse order, mod `q`, or 1 if that is zero.
fn message_scalar<C: Curve>(h: &digest::Digest) -> C::Scalar {
    let mut be = [0; MAX_LEN];
    let be = be.get_mut(..C::Scalar::LEN).unwrap_or_default();
    for (o, &b) in be.iter_mut().rev().zip(h.as_ref()) {
        *o = b;
    }
    let e = reduce::<C>(be);
    be.zeroize();
    C::Scalar::select(&e, &C::Scalar::ONE, e.is_zero())
}

/// `x_C mod q` (§6.1 step 4).
fn point_scalar<C: Curve>(point: &Affine<C>) -> C::Scalar {
    let mut x = point.x.to_be();
    let r = reduce::<C>(x.get(..C::Fe::LEN).unwrap_or_default());
    x.zeroize();
    r
}

/// Signs the digest `h` with the big-endian private key `d` (§6.1), writing
/// `r` and `s`, big-endian, into the first `LEN` bytes of each. `z`, `LEN`
/// random bytes if present, hedges the nonce.
///
/// Constant time in `d`, `z` and the nonce, except that it reveals whether
/// a candidate nonce was rejected, which for these curves says nothing
/// about the ones kept.
#[allow(clippy::many_single_char_names, reason = "the standard's names")]
pub(crate) fn sign<C: Curve>(
    d: &[u8],
    h: &digest::Digest,
    z: Option<&[u8]>,
    r_out: &mut [u8],
    s_out: &mut [u8],
    _: &Guard,
) -> Option<()> {
    let len = C::Scalar::LEN;
    let (mut key, _) = C::Scalar::from_be_ct(d);
    let e = message_scalar::<C>(h);
    let mut e_octets = [0; MAX_LEN];
    let e_octets = e_octets.get_mut(..len)?;
    e.write_be(e_octets)?;

    let mut drbg = nonce_drbg(h.algorithm(), z, d.get(..len)?, e_octets)?;
    let mut result = None;
    // A candidate is in range with probability over 1/2: 100 rejections
    // in a row never happen.
    for _ in 0..100 {
        let (mut k, in_range) = candidate::<C>(&mut drbg);
        if in_range.declassify() {
            let (point, _) = C::mul_base(&k);
            let r = point_scalar(&point);
            let s = r.mul(&key).add(&k.mul(&e));
            if !Choice::from_bit(r.is_zero().bit() | s.is_zero().bit()).declassify() {
                result = Some((r, s));
            }
        }
        k.zeroize();
        if result.is_some() {
            break;
        }
        drbg.update(&[]);
    }
    key.zeroize();
    let (r, s) = result?;
    r.write_be(r_out)?;
    s.write_be(s_out)
}

/// Whether `(r, s)`, big-endian, signs the digest `h` for `q` (§6.2).
/// Variable time: public inputs only.
#[allow(clippy::many_single_char_names, reason = "the standard's names")]
pub(crate) fn verify<C: Curve>(q: &Affine<C>, h: &digest::Digest, r: &[u8], s: &[u8]) -> bool {
    let in_range = |bytes| C::Scalar::from_be(bytes).filter(|v| !v.is_zero().declassify());
    let (Some(r), Some(s)) = (in_range(r), in_range(s)) else {
        return false;
    };
    let v = message_scalar::<C>(h).invert();
    let sum = Point::vartime_mul_double_base(&s.mul(&v), &r.negate().mul(&v), q);
    let (point, identity) = sum.to_affine();
    !identity.declassify() && point_scalar(&point).vartime_eq(&r)
}
