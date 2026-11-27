//! Ed25519 (RFC 8032 §5.1), pure `EdDSA` without context or prehash.

use super::edwards::{Point, decode_affine, encode_affine};
use super::scalar::Scalar;
use crate::platform::dit::Guard;
use crate::platform::zeroize::Zeroize;
use crate::sha2::sha512;

pub(crate) mod blind;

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

    /// An expanded secret key as Tor stores it: the scalar (little-endian,
    /// reduced mod L here), then the prefix. `None` if the scalar is 0 mod L.
    pub(crate) fn from_bytes(bytes: &[u8; 64], _: &Guard) -> Option<Self> {
        let [mut scalar, prefix] = halves(bytes);
        let secret = Self {
            scalar: Scalar::from_bytes_mod_order(&scalar),
            prefix,
        };
        scalar.zeroize();
        let mut reduced = secret.scalar.to_bytes();
        let zero = crate::platform::ct::is_zero_public(&reduced);
        reduced.zeroize();
        (!zero).then_some(secret)
    }

    /// The inverse of [`Self::from_bytes`], with the scalar reduced mod L.
    pub(crate) fn to_bytes(&self) -> [u8; 64] {
        concat(self.scalar.to_bytes(), self.prefix)
    }

    /// RFC 8032 §5.1.5 step 4: `A = [s]B`, encoded.
    pub(crate) fn public_key(&self, _: &Guard) -> [u8; 32] {
        encode_affine(Point::mul_base_affine(self.scalar))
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
    let big_r = encode_affine(Point::mul_base_affine(r));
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
/// Each must be canonical to verify, so its encoding is looked up in
/// [`SMALL_ORDER`].
pub(crate) fn verify(public_key: &[u8; 32], msg: &[u8], signature: &[u8; 64]) -> bool {
    let [big_r, s] = halves(signature);
    if SMALL_ORDER.contains(public_key) || SMALL_ORDER.contains(&big_r) {
        return false;
    }
    let Some(s) = Scalar::from_canonical_bytes(&s) else {
        return false;
    };
    let Some((x, y)) = decode_affine(public_key) else {
        return false;
    };
    let k = Scalar::from_bytes_wide(&sha512(&[&big_r, public_key, msg]));
    let expected_r = Point::vartime_mul_double_base(s, k, (x.negate(), y));
    encode_affine(expected_r) == big_r
}

/// The canonical encodings of the eight points of order dividing 8.
const SMALL_ORDER: [[u8; 32]; 8] = {
    use crate::field::hex;
    [
        hex("0100000000000000000000000000000000000000000000000000000000000000"),
        hex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        hex("0000000000000000000000000000000000000000000000000000000000000000"),
        hex("0000000000000000000000000000000000000000000000000000000000000080"),
        hex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
        hex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"),
        hex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
        hex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"),
    ]
};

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
