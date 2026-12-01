//! Finite-field cryptography's arithmetic for DSA and ElGamal: numbers
//! modulo a public odd `p` of up to `64 * L` bits, on [`bignum`]'s
//! constant-time Montgomery arithmetic. Values are in normal form, little-
//! endian limbs; lengths are public.
//!
//! [`bignum`]: crate::bignum

use crate::bignum::Modulus;
use crate::field::{words_from_be, words_to_be};
use crate::platform::ct::{self, Choice};

/// A public odd modulus `p`.
#[derive(Clone)]
pub(crate) struct Group<const L: usize> {
    p: Modulus<L>,
    bits: usize,
}

impl<const L: usize> Group<L> {
    /// `p`, a minimal big-endian encoding (no leading zero byte) of an odd
    /// number of `min_bits` to `max_bits` bits, with `max_bits <= 64 * L`.
    /// Variable time: `p` is public.
    pub(crate) fn new(p: &[u8], min_bits: usize, max_bits: usize) -> Option<Self> {
        let bits = bit_len(p)?;
        let max_len = L.saturating_mul(8);
        if bits < min_bits.max(2) || bits > max_bits || p.len() > max_len {
            return None;
        }
        let limbs = words_from_be::<L>(p);
        if limbs.first().is_none_or(|low| low & 1 == 0) {
            return None;
        }
        Some(Self {
            p: Modulus::new(&limbs, bits),
            bits,
        })
    }

    pub(crate) const fn bits(&self) -> usize {
        self.bits
    }

    /// The length of `p` in bytes.
    pub(crate) const fn len(&self) -> usize {
        self.bits.div_ceil(8)
    }

    /// `p - 1`: `p` is odd, so its low bit cleared.
    pub(crate) const fn p_minus_1(&self) -> [u64; L] {
        let mut x = *self.p.limbs();
        if let Some(low) = x.first_mut() {
            *low ^= 1;
        }
        x
    }

    /// Whether `x` is 0, 1 or `p - 1`. Variable time: public values only.
    pub(crate) fn is_trivial(&self, x: &[u64; L]) -> bool {
        // Not `==` (`bcmp`) and kept scalar (no `vptest`), for asm-audit.
        let differs = x
            .iter()
            .zip(&self.p_minus_1())
            .fold(0, |acc, (a, b)| acc | (a ^ b));
        at_most_one(x) || ct::opaque(differs) == 0
    }

    /// The big-endian `be`, of any length, if it is below `p`; leading zero
    /// bytes are allowed. Constant time but for the result.
    pub(crate) fn element(&self, be: &[u8]) -> Option<[u64; L]> {
        let start = be.len().saturating_sub(L.saturating_mul(8));
        let (high, low) = be.split_at(start);
        let x = words_from_be::<L>(low);
        let fits = Choice::is_zero(high.iter().fold(0, |acc, &b| acc | u64::from(b)));
        let below = self.p.contains(&x);
        Choice::from_bit(fits.bit() & below.bit())
            .declassify()
            .then_some(x)
    }

    /// `x`, below `p`, as `len()` big-endian bytes into `out`.
    pub(crate) fn write_be(&self, x: &[u64; L], out: &mut [u8]) {
        words_to_be(x, out.get_mut(..self.len()).unwrap_or_default());
    }

    /// `a * b mod p`, for `a, b < p`.
    pub(crate) fn mul(&self, a: &[u64; L], b: &[u64; L]) -> [u64; L] {
        self.p.mul(&self.p.mont_form(a), b)
    }

    /// `a - b mod p`, for `a, b < p`.
    pub(crate) fn sub(&self, a: &[u64; L], b: &[u64; L]) -> [u64; L] {
        self.p.sub(a, b)
    }

    /// `base^e mod p` for `base < p` and `e < 2^e_bits`. Constant time in
    /// `base` and `e`.
    pub(crate) fn pow(&self, base: &[u64; L], e: &[u64; L], e_bits: usize) -> [u64; L] {
        self.multi_pow([base], [e], e_bits)
    }

    /// `2^e mod p`, as [`Self::pow`].
    pub(crate) fn pow_of_two(&self, e: &[u64; L], e_bits: usize) -> [u64; L] {
        self.p.normal_form(&self.p.pow_of_two(e, e_bits))
    }

    /// `base[0]^e[0] * base[1]^e[1] * ... mod p`, as [`Self::pow`] with the
    /// squarings shared.
    pub(crate) fn multi_pow<const N: usize>(
        &self,
        base: [&[u64; L]; N],
        e: [&[u64; L]; N],
        e_bits: usize,
    ) -> [u64; L] {
        let base = base.map(|x| self.p.mont_form(x));
        let power = self.p.multi_pow(base.each_ref(), e, e_bits);
        self.p.normal_form(&power)
    }
}

/// Whether `x` is zero. Constant time.
pub(crate) fn is_zero<const L: usize>(x: &[u64; L]) -> Choice {
    Choice::is_zero(x.iter().fold(0, |acc, &limb| acc | limb))
}

/// Whether `x` is 0 or 1. Variable time: public values only.
pub(crate) fn at_most_one<const L: usize>(x: &[u64; L]) -> bool {
    x.split_first()
        .is_some_and(|(&low, high)| low <= 1 && high.iter().all(|&limb| limb == 0))
}

/// The bit length of a minimal big-endian number: `None` if it is empty or
/// has a leading zero byte.
pub(crate) fn bit_len(be: &[u8]) -> Option<usize> {
    let (&first, _) = be.split_first().filter(|(first, _)| **first != 0)?;
    // Neither `leading_zeros` (`bsr`) nor a vectorised count (`movmskps`,
    // `popcnt`): asm-audit takes DOIT instructions only, public or not.
    let top = (0..8).fold(0u64, |top, i| {
        ct::opaque(top.wrapping_add(u64::from(first >> i != 0)))
    });
    let top = usize::try_from(top).ok()?;
    be.len().checked_sub(1)?.checked_mul(8)?.checked_add(top)
}

/// `x` with its leading zero bytes removed.
pub(crate) fn strip_zeros(x: &[u8]) -> &[u8] {
    let start = x.iter().position(|&b| b != 0).unwrap_or(x.len());
    x.get(start..).unwrap_or_default()
}
