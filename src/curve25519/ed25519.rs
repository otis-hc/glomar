//! Ed25519 (RFC 8032 §5.1), pure `EdDSA` without context or prehash.

use super::edwards::{Point, decode_affine};
use super::scalar::Scalar;
use crate::platform::dit::Guard;
use crate::platform::zeroize::Zeroize;
use crate::sha2::sha512;

/// The secret half of a key pair, derived from a 32-byte seed. Wiped on drop
/// (best effort).
#[derive(Clone)]
pub(crate) struct ExpandedSecret {
    scalar: Scalar,
    prefix: [u8; 32],
}

impl ExpandedSecret {
    /// RFC 8032 §5.1.5 steps 1–3. The clamped scalar is kept mod L, which
    /// changes neither `[s]B` nor `S`.
    pub(crate) fn from_seed(seed: &[u8; 32], _: &Guard) -> Self {
        let mut h = sha512(&[seed]);
        let [mut clamped, prefix] = halves(&h);
        h.zeroize();
        clamped[0] &= 0xf8;
        clamped[31] &= 0x7f;
        clamped[31] |= 0x40;
        let scalar = Scalar::from_bytes_mod_order(&clamped);
        clamped.zeroize();
        Self { scalar, prefix }
    }

    /// RFC 8032 §5.1.5 step 4: `A = [s]B`, encoded.
    pub(crate) fn public_key(&self, _: &Guard) -> [u8; 32] {
        Point::mul_base(self.scalar).encode()
    }

    /// RFC 8032 §5.1.6, deterministic: `r = SHA-512(prefix || M)`.
    pub(crate) fn sign(&self, public_key: &[u8; 32], msg: &[u8], _: &Guard) -> [u8; 64] {
        self.sign_with_prefix(&self.prefix, public_key, msg)
    }

    /// RFC 8032 §5.1.6 with step 2 hedged as in
    /// draft-irtf-cfrg-det-sigs-with-noise-05 §3: `prefix' = SHA-512(prefix
    /// || Z)[..32]`, then `r = SHA-512(prefix' || M)`, for 32 random bytes
    /// `Z`. A fault during signing then no longer yields two signatures with
    /// the same `r`, which would reveal the secret scalar. The signature
    /// verifies as any RFC 8032 signature does.
    pub(crate) fn sign_hedged(
        &self,
        public_key: &[u8; 32],
        msg: &[u8],
        z: &[u8; 32],
        _: &Guard,
    ) -> [u8; 64] {
        let mut digest = sha512(&[&self.prefix, z]);
        let [mut hedged, mut rest] = halves(&digest);
        digest.zeroize();
        rest.zeroize();
        let signature = self.sign_with_prefix(&hedged, public_key, msg);
        hedged.zeroize();
        signature
    }

    fn sign_with_prefix(&self, prefix: &[u8; 32], public_key: &[u8; 32], msg: &[u8]) -> [u8; 64] {
        sign_with_nonce_hash(&[prefix, msg], self.scalar, public_key, msg)
    }

    /// The secret scalar, which Red25519 takes from an Ed25519 seed.
    pub(super) const fn scalar(&self) -> Scalar {
        self.scalar
    }
}

/// RFC 8032 §5.1.6 steps 2–6, with `r = SHA-512(nonce_input) mod L`.
pub(super) fn sign_with_nonce_hash(
    nonce_input: &[&[u8]],
    scalar: Scalar,
    public_key: &[u8; 32],
    msg: &[u8],
) -> [u8; 64] {
    let mut r_wide = sha512(nonce_input);
    let mut r = Scalar::from_bytes_wide(&r_wide);
    r_wide.zeroize();
    let big_r = Point::mul_base(r).encode();
    let k = Scalar::from_bytes_wide(&sha512(&[&big_r, public_key, msg]));
    let s = k * scalar + r;
    r.zeroize();
    concat(big_r, s.to_bytes())
}

impl Drop for ExpandedSecret {
    fn drop(&mut self) {
        self.scalar.zeroize();
        self.prefix.zeroize();
    }
}

/// RFC 8032 §5.1.7 with the cofactorless equation `[S]B = R + [k]A`, as
/// `ring` and `BoringSSL` check it: `S` must be below `L`, and the encoding of
/// `[S]B - [k]A` must equal `R` byte for byte.
///
/// `A` must be a canonical encoding (RFC 8032 §5.1.3); `ring` also accepts
/// non-canonical ones. `A` and `R` of small order are rejected, as in
/// `ed25519-dalek`'s `verify_strict`: `ring` accepts them, and with them one
/// signature can verify for many messages. No honest signer produces either.
pub(crate) fn verify(public_key: &[u8; 32], msg: &[u8], signature: &[u8; 64]) -> bool {
    let [big_r, s] = halves(signature);
    let Some(s) = Scalar::from_canonical_bytes(&s) else {
        return false;
    };
    let Some((x, y)) = decode_affine(public_key) else {
        return false;
    };
    let minus_a = Point::from_affine((x.negate(), y));
    if minus_a.has_small_order() {
        return false;
    }
    let k = Scalar::from_bytes_wide(&sha512(&[&big_r, public_key, msg]));
    let expected_r = Point::vartime_mul_double_base(s, k, &minus_a);
    expected_r.encode() == big_r && !expected_r.has_small_order()
}

pub(crate) fn halves(bytes: &[u8; 64]) -> [[u8; 32]; 2] {
    let mut out = [[0; 32]; 2];
    for (half, chunk) in out.iter_mut().zip(bytes.as_chunks::<32>().0) {
        *half = *chunk;
    }
    out
}

fn concat(a: [u8; 32], b: [u8; 32]) -> [u8; 64] {
    let mut out = [0; 64];
    for (chunk, half) in out.as_chunks_mut::<32>().0.iter_mut().zip([a, b]) {
        *chunk = half;
    }
    out
}

#[cfg(test)]
mod tests;
