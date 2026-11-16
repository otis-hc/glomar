//! RSA key generation with `e = 65537`: FIPS 186-5 §A.1.3 (random probable
//! primes) and §A.1.1's `d = e^-1 mod lcm(p - 1, q - 1)`, as `aws-lc`'s
//! `rsa_generate_key_impl` does it.
//!
//! Constant time, except that rejecting a candidate reveals why: below the
//! `√2` bound, too close to `p`, divisible by a small prime, `e | w - 1`,
//! or a Miller-Rabin witness found. Rejected candidates are discarded, and
//! each is drawn independently, so that reveals nothing about the primes
//! kept. Miller-Rabin bases are drawn with 64 extra bits and reduced in
//! constant time (FIPS 186-5 §A.4.1's method): uniform to within `2^-64`,
//! with no rejection loop.

use super::crt::{N_LIMBS, PRIME_LIMBS};
use super::keypair::{KeyPair, Parts};
use super::primes::{PRIMES, SQRT2};
use super::{PublicKey, RSA_PKCS1_SHA256};
use crate::bignum::division::{self, SmallDivisor};
use crate::bignum::{self, Modulus, Secret};
use crate::error::{KeyRejected, Unspecified};
use crate::field::{words_from_be, words_to_be};
use crate::platform::ct::Choice;
use crate::platform::dit::Guard;
use crate::platform::zeroize::Zeroize;
use crate::rand::SecureRandom;

/// An RSA modulus length for key generation.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeySize {
    /// 2048 bits.
    Rsa2048,
    /// 3072 bits.
    Rsa3072,
    /// 4096 bits.
    Rsa4096,
    /// 8192 bits.
    Rsa8192,
}

impl KeySize {
    /// Always false; `len` is never zero.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        false
    }

    /// The modulus length in bytes.
    #[must_use]
    pub const fn len(self) -> usize {
        match self {
            Self::Rsa2048 => 256,
            Self::Rsa3072 => 384,
            Self::Rsa4096 => 512,
            Self::Rsa8192 => 1024,
        }
    }
}

const E: u64 = 65537;
/// `E` as a minimal big-endian `INTEGER` magnitude.
const E_BYTES: [u8; 3] = [1, 0, 1];
const E_MINUS_2: u64 = 65535;
static E_DIVISOR: SmallDivisor = SmallDivisor::new(E);
static DIVISORS: [SmallDivisor; 1024] = divisors();

const fn divisors() -> [SmallDivisor; 1024] {
    let mut out = [SmallDivisor::new(3); 1024];
    let (mut src, mut dst): (&[u64], &mut [SmallDivisor]) = (&PRIMES, &mut out);
    while let ([p, more @ ..], [slot, rest @ ..]) = (src, dst) {
        *slot = SmallDivisor::new(*p);
        src = more;
        dst = rest;
    }
    out
}

/// Miller-Rabin rounds for a `bits`-bit candidate: `aws-lc`'s
/// `BN_prime_checks_for_size`, for an error of at most `2^-128` or the
/// key's security level, whichever is lower.
const fn rounds(bits: usize) -> usize {
    if bits >= 3747 {
        3
    } else if bits >= 1345 {
        4
    } else {
        5
    }
}

/// A fresh key pair, checked by [`KeyPair::from_parts`] and a signature.
pub(super) fn generate(size: KeySize, rng: &dyn SecureRandom) -> Result<KeyPair, Unspecified> {
    let dit = crate::platform::dit::enable();
    let half = size.len() << 2;
    let bound = sqrt2_bound(half);
    // Start again if a prime search runs out (about 2^-12 per prime) or `d`
    // is too small (FIPS 186-5 §A.1.1, negligible).
    for _ in 0..8 {
        let Some(p) = prime(rng, half, &bound, None)? else {
            continue;
        };
        let Some(q) = prime(rng, half, &bound, Some(&p))? else {
            continue;
        };
        if let Some(key) = assemble(p, q, half, &dit)? {
            // A pairwise consistency test; signing checks its own result.
            let mut sig = [0; super::MAX_LEN];
            let sig = sig.get_mut(..size.len()).ok_or(Unspecified)?;
            key.sign(&RSA_PKCS1_SHA256, rng, b"pairwise consistency", sig)?;
            return Ok(key);
        }
    }
    Err(Unspecified)
}

/// [`KeyPair::from_primes`]: [`assemble`] on given primes.
pub(super) fn from_primes(
    p: Secret<PRIME_LIMBS>,
    q: Secret<PRIME_LIMBS>,
    half: usize,
) -> Result<KeyPair, KeyRejected> {
    let dit = crate::platform::dit::enable();
    match assemble(p, q, half, &dit) {
        Ok(Some(key)) => Ok(key),
        _ => Err(KeyRejected::inconsistent_components()),
    }
}

/// The key from `p` and `q`, or `None` if `d <= 2^half`.
fn assemble(
    p: Secret<PRIME_LIMBS>,
    q: Secret<PRIME_LIMBS>,
    half: usize,
    dit: &Guard,
) -> Result<Option<KeyPair>, Unspecified> {
    let limbs = half >> 6;
    let (pm1, qm1) = (minus_one(&p), minus_one(&q));
    let lambda = lcm(&pm1, &qm1, limbs);
    let d: Secret<N_LIMBS> = inverse_of_e(lambda.0.get(..limbs << 1).unwrap_or_default());
    if !bignum::at_least_pow2(&d.0, half).declassify() {
        return Ok(None);
    }
    let dp = inverse_of_e(pm1.0.get(..limbs).unwrap_or_default());
    let dq = inverse_of_e(qm1.0.get(..limbs).unwrap_or_default());

    // `qInv = q^(p - 2) mod p`, as `p` is prime.
    let modulus = Modulus::new(&p.0, half);
    let mut p_minus_2 = Secret(p.0);
    let mut two = [0; PRIME_LIMBS];
    two[0] = 2;
    division::sub(&mut p_minus_2.0, &two);
    let q_mod_p = Secret(modulus.reduce_once(&q.0));
    let power = Secret(modulus.pow(&modulus.mont_form(&q_mod_p.0), &p_minus_2.0, half));
    let q_inv = Secret(modulus.normal_form(&power.0));

    let mut n_limbs = [0; N_LIMBS];
    bignum::mul_add(
        n_limbs.get_mut(..limbs << 1).unwrap_or_default(),
        p.0.get(..limbs).unwrap_or_default(),
        q.0.get(..limbs).unwrap_or_default(),
    );
    let mut n_bytes = [0; super::MAX_LEN];
    let n_bytes = n_bytes.get_mut(..limbs << 4).unwrap_or_default();
    words_to_be(&n_limbs, n_bytes);
    // `n_limbs` has `2 * half` bits: both primes exceed `2^(half - 1) * √2`.
    let public = PublicKey::new(n_bytes, &E_BYTES, E).map_err(|_| Unspecified)?;
    let parts = Parts {
        p,
        q,
        d,
        dp,
        dq,
        q_inv,
    };
    KeyPair::from_parts(public, parts, dit)
        .map(Some)
        .map_err(|_| Unspecified)
}

/// A random prime of `bits` bits (§A.1.3 steps 4 and 5): above `bound`,
/// and, if `other` is given, more than `2^(bits - 100)` from it. `None`
/// after `5 * bits` candidates, the standard's FAILURE.
fn prime(
    rng: &dyn SecureRandom,
    bits: usize,
    bound: &[u64; PRIME_LIMBS],
    other: Option<&Secret<PRIME_LIMBS>>,
) -> Result<Option<Secret<PRIME_LIMBS>>, Unspecified> {
    let k = bits >> 6;
    let mut bytes = [0; PRIME_LIMBS * 8];
    let bytes = bytes.get_mut(..bits >> 3).ok_or(Unspecified)?;
    // Steps 4.7 and 5.8: each candidate is above `bound` and prime with
    // probability about `0.59 * 2 / ln(2^bits)`, so this fails with
    // probability about `e^-8.4 = 2^-12` at any size.
    for _ in 0..bits.saturating_mul(5) {
        rng.fill(bytes)?;
        let mut w = Secret(words_from_be::<PRIME_LIMBS>(bytes));
        bytes.zeroize();
        if let Some(top) = w.0.get_mut(k.saturating_sub(1)) {
            *top |= 1 << 63;
        }
        w.0[0] |= 1;
        // Rejections from here on concern only the discarded candidate.
        if let Some(p) = other {
            // Step 5.4, stricter: `|w - p| >= 2^(bits - 99)`, not only
            // `> 2^(bits - 100)`; the extra rejections have probability
            // about `2^-98`.
            let mut diff = Secret([0; PRIME_LIMBS]);
            division::abs_diff(&w.0, &p.0, &mut diff.0);
            if !bignum::at_least_pow2(&diff.0, bits.saturating_sub(99)).declassify() {
                continue;
            }
        }
        // Steps 4.4 and 5.5.
        if !bignum::less_than(bound, &w.0).declassify()
            || obviously_composite(w.0.get(..k).unwrap_or_default(), bits)
            || E_DIVISOR.rem(&minus_one(&w).0) == 0
        {
            continue;
        }
        if miller_rabin(rng, &w, bits)? {
            return Ok(Some(w));
        }
    }
    Ok(None)
}

/// Whether a small prime divides `w`, which exceeds them all. `aws-lc`
/// tries half the table below 1025 bits.
fn obviously_composite(w: &[u64], bits: usize) -> bool {
    let count = if bits <= 1024 { 512 } else { 1024 };
    DIVISORS.iter().take(count).any(|d| d.rem(w) == 0)
}

/// Miller-Rabin (FIPS 186-5 §B.3.1) with [`rounds`] uniform bases in
/// `[2, w - 2]`. Constant time until a witness is found. The loop over the
/// powers runs to `bits`, not to the secret count of 2s in `w - 1`, as in
/// `aws-lc`'s `bn_miller_rabin_iteration`.
fn miller_rabin(
    rng: &dyn SecureRandom,
    w: &Secret<PRIME_LIMBS>,
    bits: usize,
) -> Result<bool, Unspecified> {
    let limbs = bits >> 6;
    let modulus = Modulus::new(&w.0, bits);
    let w1 = minus_one(w);
    let twos = division::trailing_zeros(w1.0.get(..limbs).unwrap_or_default(), bits);
    let mut odd = Secret(w1.0);
    division::shr_secret(odd.0.get_mut(..limbs).unwrap_or_default(), twos, 13);
    let one = modulus.mont_form(&bignum::one());
    let minus_one = modulus.sub(&[0; PRIME_LIMBS], &one);
    let equal = |x: &[u64; PRIME_LIMBS], y: &[u64; PRIME_LIMBS]| bignum::equal(x, y).bit();

    for _ in 0..rounds(bits) {
        let base = Secret(modulus.mont_form(&random_base(rng, w, limbs)?.0));
        let mut z = Secret(modulus.pow(&base.0, &odd.0, bits));
        let mut maybe_prime = equal(&z.0, &one) | equal(&z.0, &minus_one);
        for j in (1u64..).take(bits.saturating_sub(1)) {
            let past_a = Choice::is_zero(j ^ twos).bit();
            if Choice::from_bit(past_a & (maybe_prime ^ 1)).declassify() {
                break;
            }
            z.0 = modulus.mul(&z.0, &z.0);
            maybe_prime |= equal(&z.0, &minus_one);
            // A square root of 1 other than ±1: composite.
            if Choice::from_bit(equal(&z.0, &one) & (maybe_prime ^ 1)).declassify() {
                break;
            }
        }
        if !Choice::from_bit(maybe_prime).declassify() {
            return Ok(false);
        }
    }
    Ok(true)
}

/// A base uniform in `[2, w - 2]` to within `2^-64`: `2 + x mod (w - 3)`
/// for a random `x` 64 bits longer than `w`.
fn random_base(
    rng: &dyn SecureRandom,
    w: &Secret<PRIME_LIMBS>,
    k: usize,
) -> Result<Secret<PRIME_LIMBS>, Unspecified> {
    const WIDE: usize = PRIME_LIMBS + 1;
    let mut bytes = [0; WIDE * 8];
    let bytes = bytes
        .get_mut(..k.saturating_add(1) << 3)
        .ok_or(Unspecified)?;
    rng.fill(bytes)?;
    let x = Secret(words_from_be::<WIDE>(bytes));
    bytes.zeroize();
    let mut w3 = Secret(w.0);
    let mut small = [0; PRIME_LIMBS];
    small[0] = 3;
    division::sub(&mut w3.0, &small);
    let mut quotient = Secret([0; WIDE]);
    let mut base = Secret([0; PRIME_LIMBS]);
    division::div_rem(
        x.0.get(..k.saturating_add(1)).unwrap_or_default(),
        w3.0.get(..k).unwrap_or_default(),
        quotient
            .0
            .get_mut(..k.saturating_add(1))
            .unwrap_or_default(),
        base.0.get_mut(..k).unwrap_or_default(),
    );
    small[0] = 2;
    division::add(&mut base.0, &small);
    Ok(base)
}

/// `x - 1` for odd `x`.
const fn minus_one(x: &Secret<PRIME_LIMBS>) -> Secret<PRIME_LIMBS> {
    let mut out = Secret(x.0);
    out.0[0] &= !1;
    out
}

/// `lcm(a, b)` for nonzero `a` and `b` of `k` limbs: `a * b / g >> shift`
/// with `gcd(a, b) = g * 2^shift`, as `aws-lc`'s `bn_lcm_consttime`.
fn lcm(a: &Secret<PRIME_LIMBS>, b: &Secret<PRIME_LIMBS>, limbs: usize) -> Secret<N_LIMBS> {
    let mut product = Secret([0; N_LIMBS]);
    bignum::mul_add(
        product.0.get_mut(..limbs << 1).unwrap_or_default(),
        a.0.get(..limbs).unwrap_or_default(),
        b.0.get(..limbs).unwrap_or_default(),
    );
    let (mut scratch, mut g) = (Secret(a.0), Secret(b.0));
    let shift = division::gcd(
        scratch.0.get_mut(..limbs).unwrap_or_default(),
        g.0.get_mut(..limbs).unwrap_or_default(),
    );
    let mut lambda = Secret([0; N_LIMBS]);
    let mut rem = Secret([0; PRIME_LIMBS]);
    division::div_rem(
        product.0.get(..limbs << 1).unwrap_or_default(),
        g.0.get(..limbs).unwrap_or_default(),
        lambda.0.get_mut(..limbs << 1).unwrap_or_default(),
        rem.0.get_mut(..limbs).unwrap_or_default(),
    );
    // `shift` is below `64 * limbs <= 4096 < 2^13`.
    division::shr_secret(
        lambda.0.get_mut(..limbs << 1).unwrap_or_default(),
        shift,
        13,
    );
    lambda
}

/// `y = e^-1 mod x` for an even `x` with `gcd(e, x) = 1`: `y = (1 + c * x)
/// / e` with `c = -x^-1 mod e`, which is exact and below `x`.
fn inverse_of_e<const L: usize>(x: &[u64]) -> Secret<L> {
    let t = E_DIVISOR.rem(x);
    let c = E.wrapping_sub(pow_mod_e(t, E_MINUS_2));
    let mut y = Secret([0; N_LIMBS + 1]);
    let y_len = x.len().saturating_add(1);
    let y_used = y.0.get_mut(..y_len).unwrap_or_default();
    bignum::mul_add(y_used, x, &[c]);
    // `c * x` is even, so adding 1 sets the low bit.
    if let Some(low) = y_used.first_mut() {
        *low |= 1;
    }
    E_DIVISOR.div_rem(y_used);
    let mut out = Secret([0; L]);
    out.0.iter_mut().zip(&y.0).for_each(|(o, &v)| *o = v);
    out
}

/// `t^exp mod e` for `t < e`; `exp` is public.
fn pow_mod_e(t: u64, exp: u64) -> u64 {
    let mut acc = 1u64;
    for i in (0..64u32.saturating_sub(exp.leading_zeros())).rev() {
        acc = E_DIVISOR.rem(&[acc.wrapping_mul(acc)]);
        if (exp >> i) & 1 == 1 {
            acc = E_DIVISOR.rem(&[acc.wrapping_mul(t)]);
        }
    }
    acc
}

/// `⌊2^(bits - 1) × √2⌋` for the prime lengths here (multiples of 512 up to
/// 2048), rounded up for 4096 (as `aws-lc` does), so the product of two
/// primes above it has exactly `2 * bits` bits.
fn sqrt2_bound(bits: usize) -> [u64; PRIME_LIMBS] {
    let mut out = [0; PRIME_LIMBS];
    if bits <= 2048 {
        let drop = 2048usize.saturating_sub(bits) >> 6;
        out.iter_mut()
            .zip(SQRT2.iter().skip(drop))
            .for_each(|(o, &x)| *o = x);
    } else {
        // `(SQRT2 + 1) * 2^(bits - 2048)`; its low limb is not all ones, so
        // adding 1 does not carry.
        let skip = bits.saturating_sub(2048) >> 6;
        out.iter_mut()
            .skip(skip)
            .zip(SQRT2)
            .for_each(|(o, x)| *o = x);
        if let Some(low) = out.get_mut(skip) {
            *low = low.wrapping_add(1);
        }
    }
    out
}

#[cfg(test)]
mod tests;
