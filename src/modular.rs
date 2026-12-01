//! Arithmetic modulo a public odd number of up to 4096 bits.
//!
//! For protocols built on raw finite-field operations: Telegram's `MTProto`
//! Diffie-Hellman and SRP, raw RSA encryption with a protocol's own
//! padding. Neither `ring` nor `aws-lc-rs` exposes it.
//!
//! Values are big-endian bytes below the modulus; leading zero bytes are
//! allowed. Results are written as exactly [`Modulus::byte_len`] bytes.
//! Every operation is constant time in the values; lengths are public.
//! Nothing here checks group membership or ranges a protocol requires:
//! the caller does.
//!
//! Prefer [`dhe`](crate::dhe) for Diffie-Hellman in a named group, and
//! [`rsa`](crate::rsa) for standard RSA padding.
//!
//! # Example
//!
//! SRP's `t^a * (t^u)^x mod p`, which avoids exponent arithmetic:
//!
//! ```
//! use glomar::hazmat::modular::Modulus;
//!
//! let p = Modulus::new(&[0xff, 0xff, 0xff, 0xc5])?; // 2^32 - 59, prime
//! let (t, a, u, x) = ([0x12, 0x34], [0x56; 3], [0x78; 2], [0x9a; 4]);
//! let mut t_a = [0; 4];
//! let mut t_u = [0; 4];
//! let mut s = [0; 4];
//! p.pow(&t, &a, &mut t_a)?;
//! p.pow(&t, &u, &mut t_u)?;
//! p.pow(&t_u, &x, &mut s)?;
//! p.mul(&t_a, &s.clone(), &mut s)?;
//! # Ok::<(), glomar::error::Unspecified>(())
//! ```

use crate::bignum::Secret;
use crate::error::Unspecified;
use crate::ffc::Group;
use crate::field::words_from_be;
use crate::platform::dit;
use crate::platform::stack::{self, scrubbed};
use core::fmt;

/// The largest modulus, in bits.
pub const MAX_BITS: usize = 4096;

const LIMBS: usize = MAX_BITS >> 6;

/// A public odd modulus `m > 2`.
#[derive(Clone)]
pub struct Modulus(Group<LIMBS>);

impl Modulus {
    /// The modulus from its minimal big-endian encoding, without a leading
    /// zero byte.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `m` is even, has a leading zero byte, is below 3
    /// or longer than [`MAX_BITS`].
    pub fn new(m: &[u8]) -> Result<Self, Unspecified> {
        Group::new(m, 2, MAX_BITS).map(Self).ok_or(Unspecified)
    }

    /// The modulus's length in bits.
    #[must_use]
    pub const fn bits(&self) -> usize {
        self.0.bits()
    }

    /// The modulus's length in bytes, which every result has.
    #[must_use]
    pub const fn byte_len(&self) -> usize {
        self.0.len()
    }

    /// `base^exponent mod m` into `out`. `exponent` is big-endian, of up to
    /// [`MAX_BITS`] bits; only its length is public.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `base` is not below the modulus, `exponent` is
    /// longer than [`MAX_BITS`], or `out` is not [`Self::byte_len`] bytes.
    pub fn pow(&self, base: &[u8], exponent: &[u8], out: &mut [u8]) -> Result<(), Unspecified> {
        scrubbed::<{ stack::RSA_OP }, _>(|| {
            let _dit = dit::enable();
            let bits = exponent.len().checked_mul(8).filter(|&b| b <= MAX_BITS);
            let (Some(bits), Some(out)) = (bits, self.output(out)) else {
                return Err(Unspecified);
            };
            let base = self.element(base)?;
            let exponent = Secret(words_from_be(exponent));
            let power = Secret(self.0.pow(&base.0, &exponent.0, bits));
            self.0.write_be(&power.0, out);
            Ok(())
        })
    }

    /// `a * b mod m` into `out`.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `a` or `b` is not below the modulus, or `out` is
    /// not [`Self::byte_len`] bytes.
    pub fn mul(&self, a: &[u8], b: &[u8], out: &mut [u8]) -> Result<(), Unspecified> {
        self.binary(a, b, out, Group::mul)
    }

    /// `a - b mod m` into `out`.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `a` or `b` is not below the modulus, or `out` is
    /// not [`Self::byte_len`] bytes.
    pub fn sub(&self, a: &[u8], b: &[u8], out: &mut [u8]) -> Result<(), Unspecified> {
        self.binary(a, b, out, Group::sub)
    }

    fn binary(
        &self,
        a: &[u8],
        b: &[u8],
        out: &mut [u8],
        op: impl Fn(&Group<LIMBS>, &[u64; LIMBS], &[u64; LIMBS]) -> [u64; LIMBS],
    ) -> Result<(), Unspecified> {
        scrubbed::<{ stack::PRIVATE_OP }, _>(|| {
            let _dit = dit::enable();
            let out = self.output(out).ok_or(Unspecified)?;
            let (a, b) = (self.element(a)?, self.element(b)?);
            let result = Secret(op(&self.0, &a.0, &b.0));
            self.0.write_be(&result.0, out);
            Ok(())
        })
    }

    fn element(&self, be: &[u8]) -> Result<Secret<LIMBS>, Unspecified> {
        self.0.element(be).map(Secret).ok_or(Unspecified)
    }

    fn output<'a>(&self, out: &'a mut [u8]) -> Option<&'a mut [u8]> {
        (out.len() == self.byte_len()).then_some(out)
    }
}

impl fmt::Debug for Modulus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Modulus")
            .field("bits", &self.bits())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    fn random_bytes(len: usize) -> Vec<u8> {
        (0..len).map(|_| rand::random()).collect()
    }

    fn random_modulus(bits: usize) -> (Modulus, Vec<u8>) {
        let unused_top_bits = bits.wrapping_neg() & 7;
        let mut encoded = random_bytes(bits.div_ceil(8));
        encoded[0] |= 0x80 >> unused_top_bits;
        encoded[0] &= 0xff >> unused_top_bits;
        *encoded.last_mut().unwrap() |= 1;
        (Modulus::new(&encoded).unwrap(), encoded)
    }

    /// A random value below `modulus`: one byte shorter.
    fn below(modulus: &Modulus) -> Vec<u8> {
        random_bytes(modulus.byte_len() - 1)
    }

    fn to_u128(be: &[u8]) -> u128 {
        be.iter().fold(0, |acc, &byte| acc << 8 | u128::from(byte))
    }

    /// On random moduli of up to 64 bits, against `u128` arithmetic.
    #[test]
    fn matches_u128_arithmetic() {
        for _ in 0..500 {
            let (modulus, encoded) = random_modulus(rand::random_range(2..=64));
            let n = to_u128(&encoded);
            let (a, b) = (below(&modulus), below(&modulus));
            let exponent = random_bytes(rand::random_range(0..=8));
            let (a_n, b_n) = (to_u128(&a), to_u128(&b));
            let exponent_bits = exponent
                .iter()
                .flat_map(|&byte| (0..8).rev().map(move |bit| byte >> bit & 1));
            let expected_pow = exponent_bits.fold(1u128.rem_euclid(n), |acc, bit| {
                let acc = (acc * acc).rem_euclid(n);
                if bit == 1 {
                    (acc * a_n).rem_euclid(n)
                } else {
                    acc
                }
            });

            let mut out = std::vec![0; modulus.byte_len()];
            modulus.pow(&a, &exponent, &mut out).unwrap();
            assert_eq!(to_u128(&out), expected_pow);
            modulus.mul(&a, &b, &mut out).unwrap();
            assert_eq!(to_u128(&out), (a_n * b_n).rem_euclid(n));
            modulus.sub(&a, &b, &mut out).unwrap();
            assert_eq!(to_u128(&out), (a_n + n - b_n).rem_euclid(n));
        }
    }

    /// On random moduli of up to 4096 bits: `a^e * a^f = a^(e + f)` and
    /// `a(b - c) = ab - ac`, which hold modulo any `m`.
    #[test]
    fn large_moduli_obey_ring_identities() {
        for _ in 0..8 {
            let (modulus, _) = random_modulus(rand::random_range(65..=MAX_BITS));
            let (a, b, c) = (below(&modulus), below(&modulus), below(&modulus));
            let (exp_e, exp_f) = (below(&modulus), below(&modulus));
            let mut exp_sum = std::vec![0; exp_e.len() + 1];
            let mut carry = 0u16;
            for i in (0..exp_e.len()).rev() {
                let sum = u16::from(exp_e[i]) + u16::from(exp_f[i]) + carry;
                exp_sum[i + 1] = sum.to_le_bytes()[0];
                carry = sum >> 8;
            }
            exp_sum[0] = carry.to_le_bytes()[0];

            let len = modulus.byte_len();
            let [mut lhs, mut rhs, mut tmp] = [(); 3].map(|()| std::vec![0; len]);
            modulus.pow(&a, &exp_e, &mut lhs).unwrap();
            modulus.pow(&a, &exp_f, &mut rhs).unwrap();
            modulus.mul(&lhs.clone(), &rhs, &mut lhs).unwrap();
            modulus.pow(&a, &exp_sum, &mut rhs).unwrap();
            assert_eq!(lhs, rhs);

            modulus.sub(&b, &c, &mut lhs).unwrap();
            modulus.mul(&a, &lhs.clone(), &mut lhs).unwrap();
            modulus.mul(&a, &b, &mut rhs).unwrap();
            modulus.mul(&a, &c, &mut tmp).unwrap();
            modulus.sub(&rhs.clone(), &tmp, &mut rhs).unwrap();
            assert_eq!(lhs, rhs);
        }
    }

    #[test]
    fn rejects_invalid_input() {
        let (modulus, encoded) = random_modulus(rand::random_range(65..=MAX_BITS));
        let mut even = encoded.clone();
        *even.last_mut().unwrap() &= 0xfe;
        let too_long = [random_modulus(MAX_BITS).1, std::vec![1]].concat();
        let bad: [&[u8]; 5] = [&even, &[0, 3], &[1], &[], &too_long];
        for bad in bad {
            assert!(Modulus::new(bad).is_err());
        }

        let (ok, mut out) = (below(&modulus), std::vec![0; modulus.byte_len()]);
        let not_below = [&[0][..], &encoded].concat();
        let too_long_exponent = random_bytes((MAX_BITS >> 3) + 1);
        assert!(modulus.mul(&not_below, &ok, &mut out).is_err());
        assert!(modulus.sub(&ok, &not_below, &mut out).is_err());
        assert!(modulus.pow(&not_below, &ok, &mut out).is_err());
        assert!(modulus.pow(&ok, &too_long_exponent, &mut out).is_err());
        assert!(modulus.mul(&ok, &ok, &mut out[1..]).is_err());
    }
}
