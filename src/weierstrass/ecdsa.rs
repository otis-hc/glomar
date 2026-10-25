//! ECDSA (FIPS 186-5 §6.4) with RFC 6979 §3.2 nonces, hedged with fresh
//! randomness as draft-irtf-cfrg-det-sigs-with-noise-05 §4 specifies.

use super::point::Point;
use super::{Affine, Curve};
use crate::field::{Field, MAX_LEN, Scalar};
use crate::platform::ct::Choice;
use crate::platform::zeroize::Zeroize;
use crate::{digest, hmac};

/// Signs `msg` with private key `d`, which must be a valid key, and hash
/// `digest`, writing `r` and `s` into the first `LEN` bytes of each. `z`,
/// `LEN` random bytes if present, hedges the nonce; without it the nonce is
/// RFC 6979's deterministic one. `digest` must be a SHA-2 hash, whose blocks
/// are 64 or 128 bytes.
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
    digest: &'static digest::Algorithm,
    msg: &[u8],
    z: Option<&[u8]>,
    r_out: &mut [u8],
    s_out: &mut [u8],
) -> Option<()> {
    let len = C::Scalar::LEN;
    let (mut x, _) = C::Scalar::from_be_ct(d);
    let h1 = digest::digest(digest, msg);
    let e = hash_to_scalar::<C>(h1.as_ref());
    let mut h1_octets = [0; MAX_LEN];
    let h1_octets = h1_octets.get_mut(..len)?;
    e.write_be(h1_octets);

    // RFC 6979 §3.2 steps b to g; `provided` is HMAC_DRBG's provided_data.
    let mut drbg = HmacDrbg::new(digest);
    let zeros = [0; 128];
    let block = digest.block_len();
    let pad = |used: usize| zeros.get(..used.wrapping_neg() & block.wrapping_sub(1));
    let d = d.get(..len)?;
    match z {
        None => drbg.seed(&[d, h1_octets]),
        Some(z) => {
            let used = digest.output_len().wrapping_add(1).wrapping_add(len);
            drbg.seed(&[z, pad(used)?, d, pad(len)?, h1_octets]);
        }
    }

    // Step h. A nonce out of range, or one giving `r = 0` or `s = 0`, moves
    // the state on (step h.3). Sixteen rejections in a row never happen.
    let mut result = None;
    for _ in 0..16 {
        let (mut k, in_range) = drbg.candidate::<C>();
        if in_range.bit() == 1 {
            let (r, s) = sign_with_nonce::<C>(&x, &k, &e);
            if r.is_zero().bit() == 0 && s.is_zero().bit() == 0 {
                result = Some((r, s));
            }
        }
        k.zeroize();
        if result.is_some() {
            break;
        }
        drbg.update(0x00, &[]);
    }
    x.zeroize();
    let (r, s) = result?;
    r.write_be(r_out);
    s.write_be(s_out);
    Some(())
}

/// FIPS 186-5 §6.4.1 steps 4 to 9 for nonce `k`: `(r, s)`, either of
/// which may be zero. Constant time.
#[allow(clippy::many_single_char_names, reason = "FIPS 186-5's names")]
pub(crate) fn sign_with_nonce<C: Curve>(
    x: &C::Scalar,
    k: &C::Scalar,
    e: &C::Scalar,
) -> (C::Scalar, C::Scalar) {
    let (point, _) = C::mul(k, &C::G);
    let r = field_to_scalar::<C>(&point.x);
    let s = k.invert().mul(&e.add(&r.mul(x)));
    (r, s)
}

/// FIPS 186-5 §6.4.2 for a public key `q`. Variable time: public inputs
/// only.
#[allow(clippy::many_single_char_names, reason = "FIPS 186-5's names")]
pub(crate) fn verify<C: Curve>(
    q: &Affine<C>,
    digest: &'static digest::Algorithm,
    msg: &[u8],
    r: &[u8],
    s: &[u8],
) -> bool {
    let in_range = |bytes| C::Scalar::from_be(bytes).filter(|v| v.is_zero().bit() == 0);
    let (Some(r), Some(s)) = (in_range(r), in_range(s)) else {
        return false;
    };
    let e = hash_to_scalar::<C>(digest::digest(digest, msg).as_ref());
    let w = s.invert();
    let sum = Point::vartime_mul_double_base(&e.mul(&w), &r.mul(&w), &Point::from_affine(q));
    let (point, identity) = sum.to_affine();
    identity.bit() == 0 && field_to_scalar::<C>(&point.x).vartime_eq(&r)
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
    let mut bytes = [0; MAX_LEN];
    let bytes = bytes.get_mut(..C::Fe::LEN).unwrap_or_default();
    x.write_be(bytes);
    let v = C::Scalar::reduce_be(bytes);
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

/// RFC 6979 §3.2's `HMAC_DRBG` (SP 800-90A §10.1.2). Its state is secret and
/// wiped on drop (best effort).
pub(crate) struct HmacDrbg {
    algorithm: hmac::Algorithm,
    k: hmac::Key,
    v: [u8; digest::MAX_OUTPUT_LEN],
}

impl HmacDrbg {
    /// Steps b and c: `V = 0x01 0x01 ...`, `K = 0x00 0x00 ...`.
    pub(crate) fn new(digest: &'static digest::Algorithm) -> Self {
        let algorithm = hmac::Algorithm::new(digest);
        let hlen = digest.output_len();
        let mut v = [0; digest::MAX_OUTPUT_LEN];
        v.iter_mut().take(hlen).for_each(|b| *b = 1);
        let zeros = [0; digest::MAX_OUTPUT_LEN];
        Self {
            algorithm,
            k: hmac::Key::new(algorithm, zeros.get(..hlen).unwrap_or_default()),
            v,
        }
    }

    fn v(&self) -> &[u8] {
        let hlen = self.algorithm.digest_algorithm().output_len();
        self.v.get(..hlen).unwrap_or_default()
    }

    /// `HMAC_K(V || sep || parts...)`, or `HMAC_K(V)` without `sep`.
    fn mac(&self, sep: Option<u8>, parts: &[&[u8]]) -> hmac::Tag {
        let mut ctx = hmac::Context::with_key(&self.k);
        ctx.update(self.v());
        if let Some(sep) = sep {
            ctx.update(&[sep]);
        }
        for part in parts {
            ctx.update(part);
        }
        ctx.sign()
    }

    /// `K = HMAC_K(V || sep || parts...)`, then `V = HMAC_K(V)`.
    fn update(&mut self, sep: u8, parts: &[&[u8]]) {
        let mut k = self.mac(Some(sep), parts);
        self.k = hmac::Key::new(self.algorithm, k.as_ref());
        k.zeroize();
        self.next_v();
    }

    fn next_v(&mut self) {
        let mut v = self.mac(None, &[]);
        self.v.iter_mut().zip(v.as_ref()).for_each(|(o, &b)| *o = b);
        v.zeroize();
    }

    /// Steps d to g.
    pub(crate) fn seed(&mut self, provided: &[&[u8]]) {
        self.update(0x00, provided);
        self.update(0x01, provided);
    }

    /// Steps h.1 and h.2: a candidate nonce, and whether it is in
    /// `[1, n - 1]`. Constant time.
    pub(crate) fn candidate<C: Curve>(&mut self) -> (C::Scalar, Choice) {
        let len = C::Scalar::LEN;
        // At least `qlen` bits: `LEN` bytes plus one more output's worth.
        let mut t = [0; MAX_LEN + digest::MAX_OUTPUT_LEN];
        let mut filled = 0;
        while filled < len {
            self.next_v();
            let v = self.v;
            let hlen = self.algorithm.digest_algorithm().output_len();
            t.iter_mut()
                .skip(filled)
                .zip(v.iter().take(hlen))
                .for_each(|(o, &b)| *o = b);
            filled = filled.wrapping_add(hlen);
        }
        let mut k = [0; MAX_LEN];
        let k = k.get_mut(..len).unwrap_or_default();
        bits2int::<C>(t.get(..filled).unwrap_or_default(), k);
        t.zeroize();
        let (nonce, below_n) = C::Scalar::from_be_ct(k);
        k.zeroize();
        let in_range = below_n.bit() & (nonce.is_zero().bit() ^ 1);
        (nonce, Choice::from_bit(in_range))
    }
}

impl Drop for HmacDrbg {
    fn drop(&mut self) {
        self.v.zeroize();
    }
}

#[cfg(test)]
mod tests;
