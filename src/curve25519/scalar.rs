//! Integers modulo the group order L = 2^252 + 27742317777372353535851937790883648493,
//! on fiat-crypto's verified Montgomery arithmetic (R = 2^256).
//!
//! fiat requires every input to be below L. A [`Scalar`] can only be built
//! reduced, so that holds by construction. Constant time.

use super::fiat::scalar::{
    fiat_25519_scalar_add, fiat_25519_scalar_from_montgomery,
    fiat_25519_scalar_montgomery_domain_field_element as Montgomery, fiat_25519_scalar_mul,
    fiat_25519_scalar_non_montgomery_domain_field_element as Plain, fiat_25519_scalar_to_bytes,
    fiat_25519_scalar_to_montgomery,
};
use crate::platform::zeroize::{Zeroize, overwrite};
use core::ops::{Add, Mul};

/// An integer mod L, in Montgomery form.
#[derive(Clone, Copy)]
pub(crate) struct Scalar(Montgomery);

/// 2^252 and 2^504 mod L, computed by fiat at compile time.
const TWO_252: Scalar = Scalar::from_u252([0, 0, 0, 1 << 60]);
const TWO_504: Scalar = Scalar(montgomery_mul(&TWO_252.0, &TWO_252.0));

const LOW_60: u64 = (1 << 60) - 1;

impl Scalar {
    const ZERO: Self = Self(Montgomery([0; 4]));

    /// `words` (little-endian) must be below 2^252, hence below L.
    const fn from_u252(words: [u64; 4]) -> Self {
        let mut out = Montgomery([0; 4]);
        fiat_25519_scalar_to_montgomery(&mut out, &Plain(words));
        Self(out)
    }

    /// `x mod L` for a 512-bit little-endian `x` (RFC 8032 §5.1.6 steps 2 and 4).
    pub(crate) fn from_bytes_wide(bytes: &[u8; 64]) -> Self {
        let mut w = [0u64; 8];
        for (word, chunk) in w.iter_mut().zip(bytes.as_chunks::<8>().0) {
            *word = u64::from_le_bytes(*chunk);
        }
        // x = lo + mid * 2^252 + hi * 2^504, each part below 2^252.
        let lo = [w[0], w[1], w[2], w[3] & LOW_60];
        let mid = [
            w[3] >> 60 | w[4] << 4,
            w[4] >> 60 | w[5] << 4,
            w[5] >> 60 | w[6] << 4,
            (w[6] >> 60 | w[7] << 4) & LOW_60,
        ];
        let hi = [w[7] >> 56, 0, 0, 0];
        Self::from_u252(lo) + Self::from_u252(mid) * TWO_252 + Self::from_u252(hi) * TWO_504
    }

    /// `x mod L` for a 256-bit little-endian `x`.
    pub(crate) fn from_bytes_mod_order(bytes: &[u8; 32]) -> Self {
        let mut wide = [0; 64];
        wide.iter_mut()
            .zip(bytes)
            .for_each(|(dst, &src)| *dst = src);
        let scalar = Self::from_bytes_wide(&wide);
        wide.zeroize();
        scalar
    }

    /// `None` unless `bytes` encodes a value below L. Variable time: public
    /// inputs only.
    pub(crate) fn from_canonical_bytes(bytes: &[u8; 32]) -> Option<Self> {
        let scalar = Self::from_bytes_mod_order(bytes);
        (scalar.to_bytes() == *bytes).then_some(scalar)
    }

    /// The canonical little-endian encoding.
    pub(crate) const fn to_bytes(self) -> [u8; 32] {
        let mut plain = Plain([0; 4]);
        fiat_25519_scalar_from_montgomery(&mut plain, &self.0);
        let mut out = [0; 32];
        fiat_25519_scalar_to_bytes(&mut out, &plain.0);
        out
    }
}

impl Add for Scalar {
    type Output = Self;

    fn add(self, rhs: Self) -> Self {
        let mut out = Montgomery([0; 4]);
        fiat_25519_scalar_add(&mut out, &self.0, &rhs.0);
        Self(out)
    }
}

impl Mul for Scalar {
    type Output = Self;

    fn mul(self, rhs: Self) -> Self {
        Self(montgomery_mul(&self.0, &rhs.0))
    }
}

impl Zeroize for Scalar {
    fn zeroize(&mut self) {
        overwrite(self, Self::ZERO);
    }
}

const fn montgomery_mul(a: &Montgomery, b: &Montgomery) -> Montgomery {
    let mut out = Montgomery([0; 4]);
    fiat_25519_scalar_mul(&mut out, a, b);
    out
}
