//! RSADP with the Chinese Remainder Theorem and Garner's recombination
//! (RFC 8017 §5.1.2, two primes): the constant-time core of signing.

use crate::bignum::{self, Modulus, Secret};
use crate::error::KeyRejected;
use crate::platform::dit::Guard;
use crate::platform::zeroize::{Zeroize, Zeroizing};

/// 4096 bits, the largest prime of an 8192-bit modulus.
pub(crate) const PRIME_LIMBS: usize = 64;
/// 8192 bits, the largest private-key modulus.
pub(crate) const N_LIMBS: usize = 2 * PRIME_LIMBS;

type Limbs = [u64; PRIME_LIMBS];

/// A prime with its CRT exponent.
#[derive(Clone)]
struct Prime {
    modulus: Modulus<PRIME_LIMBS>,
    /// `R^3 mod p`.
    rrr: Limbs,
    exponent: Limbs,
}

impl Prime {
    fn new(p: &Limbs, exponent: &Limbs, bits: usize) -> Self {
        let modulus = Modulus::new(p, bits);
        Self {
            rrr: modulus.mul(modulus.rr(), modulus.rr()),
            modulus,
            exponent: *exponent,
        }
    }

    /// `c^exponent mod p` for `c` below `R^2`.
    fn exp(&self, c: &[u64; N_LIMBS], bits: usize) -> Secret<PRIME_LIMBS> {
        let m = &self.modulus;
        let k = m.len();
        let (mut lo, mut hi) = (Secret([0; PRIME_LIMBS]), Secret([0; PRIME_LIMBS]));
        lo.0.iter_mut().take(k).zip(c).for_each(|(o, &x)| *o = x);
        hi.0.iter_mut()
            .take(k)
            .zip(c.iter().skip(k))
            .for_each(|(o, &x)| *o = x);
        // `c = hi * R + lo`, and each half is below `R < 2p`, since `p` fills
        // its top limb. In Montgomery form, `hi * R^2 + lo * R`.
        let (lo, hi) = (Secret(m.reduce_once(&lo.0)), Secret(m.reduce_once(&hi.0)));
        let x = Secret(m.add(&m.mul(&hi.0, &self.rrr), &m.mul(&lo.0, m.rr())));
        let power = Secret(m.pow(&x.0, &self.exponent, bits));
        Secret(m.normal_form(&power.0))
    }
}

impl Drop for Prime {
    fn drop(&mut self) {
        self.modulus.zeroize();
        self.rrr.zeroize();
        self.exponent.zeroize();
    }
}

/// The private key: primes `p` and `q` of `bits` bits each, a multiple of
/// 64, their CRT exponents `dP` and `dQ`, and `qInv = q^-1 mod p`.
#[derive(Clone)]
pub(crate) struct Crt {
    p: Prime,
    q: Prime,
    q_inv: Zeroizing<Limbs>,
    bits: usize,
}

impl Crt {
    /// Unvalidated: see [`Self::check`]. Constant time.
    pub(crate) fn new(
        [p, q]: [&Limbs; 2],
        [dp, dq]: [&Limbs; 2],
        q_inv: &Limbs,
        bits: usize,
    ) -> Self {
        Self {
            p: Prime::new(p, dp, bits),
            q: Prime::new(q, dq, bits),
            q_inv: Zeroizing(*q_inv),
            bits,
        }
    }

    /// `ring`'s checks (SP 800-56B rev. 1 §6.4.1.4.3 step 7, in part):
    /// `qInv < p`, `qInv * q = 1 mod p`, and `dP < p`, `dQ < q`, both odd.
    /// Only the verdict is revealed.
    pub(crate) fn check(&self, _: &Guard) -> Result<(), KeyRejected> {
        let p = &self.p.modulus;
        if !p.contains(&self.q_inv).declassify() {
            return Err(KeyRejected::invalid_component());
        }
        let q_mod_p = Secret(p.reduce_once(self.q.modulus.limbs()));
        let product = Secret(p.mul(&p.mont_form(&self.q_inv), &q_mod_p.0));
        let exponents_ok = [&self.p, &self.q].iter().all(|prime| {
            let odd = prime.exponent.first().is_some_and(|low| low & 1 == 1);
            prime.modulus.contains(&prime.exponent).declassify() && odd
        });
        if bignum::equal(&product.0, &bignum::one::<PRIME_LIMBS>()).declassify() && exponents_ok {
            Ok(())
        } else {
            Err(KeyRejected::inconsistent_components())
        }
    }

    /// `p`, `q`, `dP`, `dQ` and `qInv`.
    pub(crate) const fn components(&self) -> [&Limbs; 5] {
        [
            self.p.modulus.limbs(),
            self.q.modulus.limbs(),
            &self.p.exponent,
            &self.q.exponent,
            &self.q_inv.0,
        ]
    }

    pub(crate) const fn prime_bits(&self) -> usize {
        self.bits
    }

    /// `base^d mod n` for `base < n = p * q`.
    pub(crate) fn private_op(&self, base: &[u64; N_LIMBS], _: &Guard) -> Secret<N_LIMBS> {
        let p = &self.p.modulus;
        let limbs = p.len();
        let m1 = self.p.exp(base, self.bits);
        let m2 = self.q.exp(base, self.bits);
        // `m2 < q < 2p`: the primes have the same length.
        let m2_mod_p = Secret(p.reduce_once(&m2.0));
        let diff = Secret(p.sub(&m1.0, &m2_mod_p.0));
        let h = Secret(p.mul(&p.mul(&diff.0, &self.q_inv), p.rr()));
        // `m2 + q * h < q * p`, without reduction.
        let mut out = Secret([0; N_LIMBS]);
        out.0.iter_mut().zip(&m2.0).for_each(|(o, &x)| *o = x);
        bignum::mul_add(
            out.0.get_mut(..limbs << 1).unwrap_or_default(),
            self.q.modulus.limbs().get(..limbs).unwrap_or_default(),
            h.0.get(..limbs).unwrap_or_default(),
        );
        out
    }
}
