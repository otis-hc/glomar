//! ECDSA (FIPS 186-5 §6.4) with RFC 6979 §3.2 nonces, hedged with fresh
//! randomness as draft-irtf-cfrg-det-sigs-with-noise-05 §4 specifies.

use super::point::Point;
use super::{Affine, Curve};
use crate::digest;
use crate::field::{Field, MAX_LEN, Scalar};
use crate::platform::ct::Choice;
use crate::platform::dit::Guard;
use crate::platform::zeroize::Zeroize;
use crate::rand::hmac_drbg::HmacDrbg;

/// Signs the hash `h1` with private key `d`, which must be a valid key,
/// writing `r` and `s` into the first `LEN` bytes of each. `z`,
/// `LEN` random bytes if present, hedges the nonce; without it the nonce is
/// RFC 6979's deterministic one.
///
/// Constant time in `d`, `z` and the nonce, except that it reveals whether
/// a nonce candidate was out of range (FIPS 186-5 §A.3.2 rejection
/// sampling), which happens with probability below `2^-32`.
#[allow(
    clippy::many_single_char_names,
    reason = "FIPS 186-5's and RFC 6979's names"
)]
pub(crate) fn sign<C: Curve>(
    d: &[u8],
    h1: &digest::Digest,
    z: Option<&[u8]>,
    r_out: &mut [u8],
    s_out: &mut [u8],
    dit: &Guard,
) -> Option<()> {
    let len = C::Scalar::LEN;
    let (mut x, _) = C::Scalar::from_be_ct(d);
    let digest = h1.algorithm();
    let e = hash_to_scalar::<C>(h1.as_ref());
    let mut h1_octets = [0; MAX_LEN];
    let h1_octets = h1_octets.get_mut(..len)?;
    e.write_be(h1_octets)?;

    let mut drbg = nonce_drbg(digest, z, d.get(..len)?, h1_octets)?;

    // Step h. A nonce out of range, or one giving `r = 0` or `s = 0`, moves
    // the state on (step h.3). Sixteen rejections in a row never happen.
    let mut result = None;
    for _ in 0..16 {
        let (mut k, in_range) = candidate::<C>(&mut drbg);
        if in_range.declassify() {
            let (r, s) = sign_with_nonce::<C>(&x, &k, &e, dit);
            if !r.is_zero().declassify() && !s.is_zero().declassify() {
                result = Some((r, s));
            }
        }
        k.zeroize();
        if result.is_some() {
            break;
        }
        drbg.update(&[]);
    }
    x.zeroize();
    let (r, s) = result?;
    r.write_be(r_out)?;
    s.write_be(s_out)
}

/// RFC 6979 §3.2 steps b to g for private key `x` and `bits2octets(h1)`,
/// both `x.len()` bytes: `HMAC_DRBG` keyed for the nonce, `provided_data`
/// hedged with `z` (as many random bytes) if present, as
/// draft-irtf-cfrg-det-sigs-with-noise-05 §4 does it.
pub(crate) fn nonce_drbg(
    digest: &'static digest::Algorithm,
    z: Option<&[u8]>,
    x: &[u8],
    h1_octets: &[u8],
) -> Option<HmacDrbg> {
    let mut drbg = HmacDrbg::new(digest);
    let zeros = [0; digest::MAX_BLOCK_LEN];
    let pad = |used: usize| zeros.get(..pad_len(used, digest.block_len()));
    match z {
        None => drbg.update(&[x, h1_octets]),
        Some(z) => {
            let used = digest.output_len().wrapping_add(1).wrapping_add(x.len());
            drbg.update(&[z, pad(used)?, x, pad(x.len())?, h1_octets]);
        }
    }
    Some(drbg)
}

/// Zero bytes taking `used` to a multiple of `block` (not a power of two
/// for SHA-3). Both are public.
const fn pad_len(used: usize, block: usize) -> usize {
    let mut padded = 0usize;
    while padded < used {
        padded = padded.wrapping_add(block);
    }
    padded.wrapping_sub(used)
}

/// FIPS 186-5 §6.4.1 steps 4 to 9 for nonce `k`: `(r, s)`, either of
/// which may be zero. Constant time.
#[allow(clippy::many_single_char_names, reason = "FIPS 186-5's names")]
pub(crate) fn sign_with_nonce<C: Curve>(
    x: &C::Scalar,
    k: &C::Scalar,
    e: &C::Scalar,
    _: &Guard,
) -> (C::Scalar, C::Scalar) {
    let (point, _) = C::mul_base(k);
    let r = field_to_scalar::<C>(&point.x);
    let s = k.invert().mul(&e.add(&r.mul(x)));
    (r, s)
}

/// FIPS 186-5 §6.4.2 for a public key `q` and message hash `h`. Variable time: public inputs
/// only.
#[allow(clippy::many_single_char_names, reason = "FIPS 186-5's names")]
pub(crate) fn verify<C: Curve>(q: &Affine<C>, h: &digest::Digest, r: &[u8], s: &[u8]) -> bool {
    let in_range = |bytes| C::Scalar::from_be(bytes).filter(|v| !v.is_zero().declassify());
    let (Some(r), Some(s)) = (in_range(r), in_range(s)) else {
        return false;
    };
    let e = hash_to_scalar::<C>(h.as_ref());
    let w = s.invert();
    let sum = Point::vartime_mul_double_base(&e.mul(&w), &r.mul(&w), &Point::from_affine(q));
    // `x mod n = r` almost always means `x = r`, which needs no inversion.
    let r_bytes = r.to_be();
    let r_as_x = C::Fe::from_be(r_bytes.get(..C::Fe::LEN).unwrap_or_default());
    if r_as_x.is_some_and(|x| sum.vartime_has_x(&x)) {
        return true;
    }
    let (point, identity) = sum.to_affine();
    !identity.declassify() && field_to_scalar::<C>(&point.x).vartime_eq(&r)
}

/// `bits2int(h) mod n` (RFC 6979 §2.3.2 and §2.3.4).
fn hash_to_scalar<C: Curve>(hash: &[u8]) -> C::Scalar {
    let mut int = [0; MAX_LEN];
    let int = int.get_mut(..C::Scalar::LEN).unwrap_or_default();
    bits2int::<C>(hash, int);
    // `bits2int` gives fewer than `qlen` bits, so less than `2n`.
    let e = C::Scalar::reduce_be(int);
    int.zeroize();
    e
}

/// `x mod n` for a coordinate `x < p < 2n`.
fn field_to_scalar<C: Curve>(x: &C::Fe) -> C::Scalar {
    let mut bytes = x.to_be();
    let v = C::Scalar::reduce_be(bytes.get(..C::Fe::LEN).unwrap_or_default());
    bytes.zeroize();
    v
}

/// RFC 6979 §2.3.2: the leftmost `qlen` bits of `input` as an integer, into
/// the `ceil(qlen / 8)` bytes of `out`.
fn bits2int<C: Curve>(input: &[u8], out: &mut [u8]) {
    out.fill(0);
    if let Some(prefix) = input.get(..out.len()) {
        out.copy_from_slice(prefix);
        // P-521: `8 * LEN - qlen = 7` bits to drop.
        let shift = C::N_BITS.wrapping_neg() & 7;
        let mut carry = 0;
        for byte in out.iter_mut() {
            let next = byte.checked_shl(8u32.wrapping_sub(shift)).unwrap_or(0);
            *byte = (*byte >> shift) | carry;
            carry = next;
        }
    } else {
        let start = out.len().saturating_sub(input.len());
        out.iter_mut()
            .skip(start)
            .zip(input)
            .for_each(|(o, &b)| *o = b);
    }
}

/// RFC 6979 §3.2 steps h.1 and h.2: a candidate nonce, and whether it is in
/// `[1, n - 1]`. Constant time.
pub(crate) fn candidate<C: Curve>(drbg: &mut HmacDrbg) -> (C::Scalar, Choice) {
    // `bits2int` reads only the first `LEN` bytes of `T`.
    let mut t = [0; MAX_LEN];
    let t = t.get_mut(..C::Scalar::LEN).unwrap_or_default();
    drbg.squeeze(t);
    let mut k = [0; MAX_LEN];
    let k = k.get_mut(..t.len()).unwrap_or_default();
    bits2int::<C>(t, k);
    t.zeroize();
    let (nonce, below_n) = C::Scalar::from_be_ct(k);
    k.zeroize();
    let in_range = below_n.bit() & (nonce.is_zero().bit() ^ 1);
    (nonce, Choice::from_bit(in_range))
}

#[cfg(test)]
mod tests;
