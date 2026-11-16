//! Ed448 (RFC 8032 §5.2): pure `EdDSA` with an empty context.

use super::edwards::Point;
use super::scalar::{Scalar, from_canonical_le, from_le_mod_order, from_wide_le, to_le};
use crate::field::Field;
use crate::keccak::sponge::{RATE_256, SHAKE_SUFFIX, Sponge};
use crate::platform::dit::Guard;
use crate::platform::zeroize::Zeroize;

/// `dom4(0, "")` (RFC 8032 §5.2): `"SigEd448"`, phflag 0, an empty context.
pub(super) const DOM4: [u8; 10] = *b"SigEd448\x00\x00";

/// SHAKE256 of the concatenation of `parts`, 114 bytes.
pub(super) fn shake256(parts: &[&[u8]]) -> [u8; 114] {
    let mut sponge = Sponge::<RATE_256>::new();
    for part in parts {
        sponge.update(part);
    }
    let mut out = [0; 114];
    sponge.finish(SHAKE_SUFFIX).squeeze(&mut out);
    out
}

/// The two 57-byte halves of `bytes`.
fn halves(bytes: &[u8; 114]) -> [[u8; 57]; 2] {
    let mut out = [[0; 57]; 2];
    for (half, chunk) in out.iter_mut().zip(bytes.as_chunks::<57>().0) {
        *half = *chunk;
    }
    out
}

/// The secret half of a key pair, derived from a 57-byte seed. Wiped on
/// drop (best effort).
#[derive(Clone)]
pub(crate) struct ExpandedSecret {
    pub(super) scalar: Scalar,
    prefix: [u8; 57],
}

impl ExpandedSecret {
    /// RFC 8032 §5.2.5 steps 1 to 3. The clamped scalar is kept mod L, which
    /// changes neither `[s]B` nor `S`.
    pub(crate) fn from_seed(seed: &[u8; 57], _: &Guard) -> Self {
        let mut h = shake256(&[seed]);
        let [mut clamped, prefix] = halves(&h);
        h.zeroize();
        clamped[0] &= 0xfc;
        clamped[55] |= 0x80;
        clamped[56] = 0;
        let scalar = from_le_mod_order(&clamped);
        clamped.zeroize();
        Self { scalar, prefix }
    }

    /// RFC 8032 §5.2.5 step 4: `A = [s]B`, encoded.
    pub(crate) fn public_key(&self, _: &Guard) -> [u8; 57] {
        Point::mul_base(&self.scalar).encode()
    }

    /// RFC 8032 §5.2.6, deterministic: `r = SHAKE256(dom4 || prefix || M)`.
    pub(crate) fn sign(&self, public_key: &[u8; 57], msg: &[u8], _: &Guard) -> [u8; 114] {
        self.sign_with_prefix(&self.prefix, public_key, msg)
    }

    /// RFC 8032 §5.2.6 with step 2 hedged as in
    /// draft-irtf-cfrg-det-sigs-with-noise-05 §3: `prefix' =
    /// SHAKE256(prefix || Z, 114)[..57]` for 57 random bytes `Z`.
    pub(crate) fn sign_hedged(
        &self,
        public_key: &[u8; 57],
        msg: &[u8],
        z: &[u8; 57],
        _: &Guard,
    ) -> [u8; 114] {
        let mut digest = shake256(&[&self.prefix, z]);
        let [mut hedged, mut rest] = halves(&digest);
        digest.zeroize();
        rest.zeroize();
        let signature = self.sign_with_prefix(&hedged, public_key, msg);
        hedged.zeroize();
        signature
    }

    fn sign_with_prefix(&self, prefix: &[u8; 57], public_key: &[u8; 57], msg: &[u8]) -> [u8; 114] {
        let mut r_wide = shake256(&[&DOM4, prefix, msg]);
        let mut r = from_wide_le(&r_wide);
        r_wide.zeroize();
        let big_r = Point::mul_base(&r).encode();
        let k = from_wide_le(&shake256(&[&DOM4, &big_r, public_key, msg]));
        let s = r.add(&k.mul(&self.scalar));
        r.zeroize();
        let mut out = [0; 114];
        out.iter_mut()
            .zip(big_r.iter().chain(&to_le(&s)))
            .for_each(|(o, &b)| *o = b);
        out
    }
}

impl Drop for ExpandedSecret {
    fn drop(&mut self) {
        self.scalar.zeroize();
        self.prefix.zeroize();
    }
}

/// RFC 8032 §5.2.7 with the cofactorless equation `[S]B = R + [k]A`, as for
/// Ed25519: `S` must be below L, `A` canonical, and the encoding of
/// `[S]B - [k]A` must equal `R` byte for byte.
pub(crate) fn verify(public_key: &[u8; 57], msg: &[u8], signature: &[u8; 114]) -> bool {
    let [big_r, s] = halves(signature);
    let Some(s) = from_canonical_le(&s) else {
        return false;
    };
    let Some(a) = Point::decode(public_key).filter(|a| !a.has_small_order()) else {
        return false;
    };
    let k = from_wide_le(&shake256(&[&DOM4, &big_r, public_key, msg]));
    let expected_r = Point::vartime_mul_double_base(&s, &k, &a.negate());
    expected_r.encode() == big_r && !expected_r.has_small_order()
}
