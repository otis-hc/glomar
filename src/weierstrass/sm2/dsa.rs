//! SM2 signatures (GB/T 32918.2-2016 §6.1 and §7.1).
//!
//! The standard draws `k` at random from `[1, n - 1]`; here it comes from
//! ECDSA's hedged RFC 6979 `HMAC_DRBG` ([`crate::weierstrass::ecdsa`]),
//! with SM3, keyed with the private key and `e`, so a failed generator
//! still gives a sound nonce.

use super::{Scalar, Sm2};
use crate::digest;
use crate::field::{Field, Scalar as _};
use crate::platform::ct::Choice;
use crate::platform::dit::Guard;
use crate::platform::zeroize::Zeroize;
use crate::weierstrass::ecdsa::{candidate, nonce_drbg};
use crate::weierstrass::point::Point;
use crate::weierstrass::{Affine, Curve};

/// `Z_A` (§5.5), `SM3(ENTL || ID || a || b || x_G || y_G || x_A || y_A)`,
/// for the identifier `id` and an uncompressed public key `q`. `None` if
/// `id` is too long for `ENTL`, its length in bits in two bytes.
pub(crate) fn za(id: &[u8], q: &[u8]) -> Option<digest::Digest> {
    let entl = u16::try_from(id.len())
        .ok()
        .and_then(|len| len.checked_mul(8))?;
    let xy = q.strip_prefix(&[0x04]).filter(|xy| xy.len() == 64)?;
    let mut ctx = digest::Context::new(&digest::SM3);
    for part in [
        &entl.to_be_bytes()[..],
        id,
        &Sm2::A_BYTES,
        &Sm2::B_BYTES,
        &Sm2::G_BYTES,
        xy,
    ] {
        ctx.update(part);
    }
    Some(ctx.finish())
}

/// `e = SM3(Z_A || M)` (§6.1 A1 and A2).
pub(crate) fn message_digest(id: &[u8], q: &[u8], msg: &[u8]) -> Option<digest::Digest> {
    let za = za(id, q)?;
    let mut ctx = digest::Context::new(&digest::SM3);
    ctx.update(za.as_ref());
    ctx.update(msg);
    Some(ctx.finish())
}

/// Whether `d` is an SM2 private key: 32 bytes encoding a scalar in
/// `[1, n - 2]` (GB/T 32918.1-2016 §6.1). Constant time but for the result.
pub(crate) fn usable(d: &[u8], _: &Guard) -> bool {
    let (mut da, valid) = Scalar::from_be_ct(d);
    let mut one_plus_d = Scalar::ONE.add(&da);
    let ok = valid.bit() & (da.is_zero().bit() ^ 1) & (one_plus_d.is_zero().bit() ^ 1);
    da.zeroize();
    one_plus_d.zeroize();
    Choice::from_bit(ok).declassify()
}

/// Signs `e` with private key `d`, writing `r` and `s` into the first 32
/// bytes of each; `z`, 32 random bytes if present, hedges the nonce.
/// `None` for `d = n - 1`, which has no `(1 + d)^-1` (GB/T 32918.1 §6.1
/// keeps private keys in `[1, n - 2]`).
///
/// Constant time in `d`, `z` and the nonce, except that it reveals whether
/// a candidate nonce was rejected, which happens with probability below
/// `2^-32`.
#[allow(clippy::many_single_char_names, reason = "the standard's names")]
pub(crate) fn sign(
    d: &[u8],
    e: &digest::Digest,
    z: Option<&[u8]>,
    r_out: &mut [u8],
    s_out: &mut [u8],
    _: &Guard,
) -> Option<()> {
    let (mut da, valid) = Scalar::from_be_ct(d);
    let mut inverse = Scalar::ONE.add(&da).invert();
    let usable = Choice::from_bit(valid.bit() & (inverse.is_zero().bit() ^ 1));
    let e = Scalar::reduce_be(e.as_ref());
    let mut e_octets = [0; 32];
    e.write_be(&mut e_octets)?;

    let mut drbg = nonce_drbg(&digest::SM3, z, d.get(..32)?, &e_octets)?;
    let mut result = None;
    // §6.1 A3 to A6; a rejected nonce moves the generator on, as in ECDSA.
    for _ in 0..16 {
        let (mut k, in_range) = candidate::<Sm2>(&mut drbg);
        if in_range.declassify() {
            let (point, _) = Sm2::mul_base(&k);
            let r = e.add(&x_mod_n(&point.x));
            let rejected = r.is_zero().bit() | r.add(&k).is_zero().bit();
            let s = inverse.mul(&k.sub(&r.mul(&da)));
            if !Choice::from_bit(rejected | s.is_zero().bit()).declassify() {
                result = Some((r, s));
            }
        }
        k.zeroize();
        if result.is_some() {
            break;
        }
        drbg.update(&[]);
    }
    da.zeroize();
    inverse.zeroize();
    if !usable.declassify() {
        return None;
    }
    let (r, s) = result?;
    r.write_be(r_out)?;
    s.write_be(s_out)
}

/// §7.1 for a public key `q`. Variable time: public inputs only.
#[allow(clippy::many_single_char_names, reason = "the standard's names")]
pub(crate) fn verify(q: &Affine<Sm2>, e: &digest::Digest, r: &[u8], s: &[u8]) -> bool {
    let in_range = |bytes| Scalar::from_be(bytes).filter(|v| !v.is_zero().declassify());
    let (Some(r), Some(s)) = (in_range(r), in_range(s)) else {
        return false;
    };
    let t = r.add(&s);
    if t.is_zero().declassify() {
        return false;
    }
    let (point, identity) =
        Point::vartime_mul_double_base(&s, &t, &Point::from_affine(q)).to_affine();
    let e = Scalar::reduce_be(e.as_ref());
    !identity.declassify() && e.add(&x_mod_n(&point.x)).vartime_eq(&r)
}

/// `x mod n` for a coordinate `x < p < 2n`.
fn x_mod_n(x: &<Sm2 as Curve>::Fe) -> Scalar {
    let mut bytes = x.to_be();
    let v = Scalar::reduce_be(bytes.get(..32).unwrap_or_default());
    bytes.zeroize();
    v
}
