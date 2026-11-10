//! RSA key pairs: parsing, `ring`'s validation, and signing.

use super::crt::{Crt, N_LIMBS, PRIME_LIMBS};
use super::eme;
use super::keygen::KeySize;
use super::padding::RsaSignatureEncoding;
use super::{PublicKey, PublicKeyComponents, RsaEncoding, bit_len, byte_len};
use crate::bignum::{self, Modulus, Secret};
use crate::der::{self, Reader, Writer};
use crate::digest;
use crate::encoding::{AsDer, Pkcs8V1Der};
use crate::error::{KeyRejected, Unspecified};
use crate::field::{words_from_be, words_to_be};
use crate::hmac;
use crate::pkcs8;
use crate::platform::ct::Choice;
use crate::platform::dit::Guard;
use crate::platform::stack::{self, scrubbed};
use crate::platform::zeroize::{Zeroize, Zeroizing};
use crate::rand::{SecureRandom, SystemRandom};
use core::fmt;

/// `rsaEncryption` (RFC 8017 §A.1) with `NULL` parameters, as the
/// `AlgorithmIdentifier` of a PKCS#8 document.
pub(super) const RSA_ENCRYPTION: [u8; 13] = [
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
];

/// The components of an RSA private key (RFC 8017 §A.1.2), each
/// big-endian.
#[derive(Clone, Copy)]
#[allow(non_snake_case, reason = "ring's field names, which are RFC 8017's")]
pub struct KeyPairComponents<Public, Private = Public> {
    /// The public key.
    pub public_key: PublicKeyComponents<Public>,
    /// The private exponent.
    pub d: Private,
    /// The first prime.
    pub p: Private,
    /// The second prime.
    pub q: Private,
    /// `d mod (p - 1)`.
    pub dP: Private,
    /// `d mod (q - 1)`.
    pub dQ: Private,
    /// `q^-1 mod p`.
    pub qInv: Private,
}

impl<Public, Private> fmt::Debug for KeyPairComponents<Public, Private>
where
    PublicKeyComponents<Public>: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyPairComponents")
            .field("public_key", &self.public_key)
            .finish_non_exhaustive()
    }
}

/// An RSA key pair, for signing. Its private key is wiped from memory on
/// drop (best effort).
#[derive(Clone)]
pub struct KeyPair {
    crt: Crt,
    /// Kept only to serialize the key.
    d: Secret<N_LIMBS>,
    public: PublicKey,
}

/// A private key's secret components as limbs, encodings already checked.
pub(super) struct Parts {
    pub(super) p: Secret<PRIME_LIMBS>,
    pub(super) q: Secret<PRIME_LIMBS>,
    pub(super) d: Secret<N_LIMBS>,
    pub(super) dp: Secret<PRIME_LIMBS>,
    pub(super) dq: Secret<PRIME_LIMBS>,
    pub(super) q_inv: Secret<PRIME_LIMBS>,
}

impl KeyPair {
    /// Parses a PKCS#8 v1 document (RFC 5958) holding an `RSAPrivateKey`, as
    /// `openssl genpkey -algorithm RSA` writes after `openssl pkcs8 -topk8
    /// -nocrypt -outform der`. See [`Self::from_components`] for the
    /// checks.
    ///
    /// # Errors
    ///
    /// [`KeyRejected`] for malformed or unsupported input.
    pub fn from_pkcs8(pkcs8: &[u8]) -> Result<Self, KeyRejected> {
        scrubbed::<{ stack::RSA_KEY }, _>(|| {
            Self::from_der(pkcs8::unwrap_v1(pkcs8, &RSA_ENCRYPTION)?)
        })
    }

    /// Parses a DER `RSAPrivateKey` (RFC 8017 §A.1.2) of two primes. See
    /// [`Self::from_components`] for the checks.
    ///
    /// # Errors
    ///
    /// [`KeyRejected`] for malformed or unsupported input.
    pub fn from_der(input: &[u8]) -> Result<Self, KeyRejected> {
        scrubbed::<{ stack::RSA_KEY }, _>(|| {
            let bad = KeyRejected::invalid_encoding;
            let mut outer = Reader::new(input);
            let mut key = Reader::new(outer.read(der::SEQUENCE).ok_or_else(bad)?);
            if !outer.is_empty() {
                return Err(bad());
            }
            match key.read(der::INTEGER) {
                Some([0]) => {}
                Some([v]) if v & 0x80 == 0 => return Err(KeyRejected::version_not_supported()),
                _ => return Err(bad()),
            }
            let mut next = || key.read_unsigned().ok_or_else(bad);
            let components = KeyPairComponents {
                public_key: PublicKeyComponents {
                    n: next()?,
                    e: next()?,
                },
                d: next()?,
                p: next()?,
                q: next()?,
                dP: next()?,
                dQ: next()?,
                qInv: next()?,
            };
            if !key.is_empty() {
                return Err(bad());
            }
            Self::from_components(&components)
        })
    }

    /// Builds a key pair from its components, with `ring`'s checks
    /// (SP 800-56B rev. 1 §6.4.1.4.3, in part):
    ///
    /// - `n` of 2048 to 8192 bits (`ring` takes at most 4096, `aws-lc-rs`
    ///   8192); `e` odd, from 65537 to `2^33 - 1`;
    /// - `p` and `q` odd, each half as long as `n`, a multiple of 512 bits,
    ///   and `p * q = n`;
    /// - `d` odd, with `2^(bits(n) / 2) < d < n`;
    /// - `qInv < p` and `qInv * q = 1 mod p`;
    /// - `dP < p` and `dQ < q`, both odd;
    /// - beyond `ring`, one trial private operation, so `dP` and `dQ`
    ///   inconsistent with `e` fail here and not at the first signature.
    ///
    /// Primality is not tested. `d` is never used.
    ///
    /// # Errors
    ///
    /// [`KeyRejected`] if a check fails.
    pub fn from_components<Public: AsRef<[u8]>, Private: AsRef<[u8]>>(
        components: &KeyPairComponents<Public, Private>,
    ) -> Result<Self, KeyRejected> {
        scrubbed::<{ stack::RSA_KEY }, _>(|| {
            let dit = crate::platform::dit::enable();
            let (public, parts) = Self::parse_components(components)?;
            Self::from_parts(public, parts, &dit)
        })
    }

    /// Builds the key pair with `e = 65537` from its primes `p` and `q`
    /// (big-endian), deriving `n`, `d`, `dP`, `dQ` and `qInv` as
    /// [`Self::generate`] does. This suits formats that store the primes but
    /// not the CRT exponents, such as OpenSSH's (`PROTOCOL.key`); compare
    /// [`Self::public`] with the stored `n`. Not in `ring` or `aws-lc-rs`.
    ///
    /// # Errors
    ///
    /// [`KeyRejected`] if `p` and `q` aren't odd and of the same length, a
    /// multiple of 512 bits from 1024 to 4096, or fail the checks of
    /// [`Self::from_components`].
    pub fn from_primes(p: &[u8], q: &[u8]) -> Result<Self, KeyRejected> {
        scrubbed::<{ stack::RSA_KEY }, _>(|| {
            let half = p.first().map_or(0, |&first| bit_len(p.len(), first));
            if half & 511 != 0 || !(1024..=4096).contains(&half) {
                return Err(KeyRejected::invalid_component());
            }
            super::keygen::from_primes(prime(p, half)?, prime(q, half)?, half)
        })
    }

    /// The components of [`Self::from_components`], each checked on its own.
    pub(super) fn parse_components<Public: AsRef<[u8]>, Private: AsRef<[u8]>>(
        components: &KeyPairComponents<Public, Private>,
    ) -> Result<(PublicKey, Parts), KeyRejected> {
        let c = components;
        let public = PublicKey::new(c.public_key.n.as_ref(), c.public_key.e.as_ref(), 65537)?;
        let half = public.bits.saturating_add(1) >> 1;
        let (p, q) = (prime(c.p.as_ref(), half)?, prime(c.q.as_ref(), half)?);
        let d = parse_d(c.d.as_ref(), &public)?;
        let q_inv = padded(c.qInv.as_ref(), half).ok_or_else(KeyRejected::invalid_component)?;
        let exponent =
            |d: &Private| padded(d.as_ref(), half).ok_or_else(KeyRejected::inconsistent_components);
        let (dp, dq) = (exponent(&c.dP)?, exponent(&c.dQ)?);
        Ok((
            public,
            Parts {
                p,
                q,
                d,
                dp,
                dq,
                q_inv,
            },
        ))
    }

    /// The checks of [`Self::from_components`] across components, on primes
    /// of half the modulus's length, a multiple of 512 bits.
    pub(super) fn from_parts(
        public: PublicKey,
        parts: Parts,
        dit: &Guard,
    ) -> Result<Self, KeyRejected> {
        let key = Self::without_trial(public, parts, dit)?;
        let mut two = [0; N_LIMBS];
        two[0] = 2;
        key.private(&two, dit)
            .ok_or_else(KeyRejected::inconsistent_components)?;
        Ok(key)
    }

    /// [`Self::from_parts`] short of its trial private operation.
    pub(super) fn without_trial(
        public: PublicKey,
        parts: Parts,
        dit: &Guard,
    ) -> Result<Self, KeyRejected> {
        let half = public.bits.saturating_add(1) >> 1;
        let k = half >> 6;
        let mut product = Secret([0; N_LIMBS]);
        bignum::mul_add(
            product.0.get_mut(..k << 1).unwrap_or_default(),
            parts.p.0.get(..k).unwrap_or_default(),
            parts.q.0.get(..k).unwrap_or_default(),
        );
        let d_in_range =
            bignum::at_least_pow2(&parts.d.0, half).bit() & public.n.contains(&parts.d.0).bit();
        if !Choice::from_bit(bignum::equal(&product.0, public.n.limbs()).bit() & d_in_range)
            .declassify()
        {
            return Err(KeyRejected::inconsistent_components());
        }
        let crt = Crt::new(
            [&parts.p.0, &parts.q.0],
            [&parts.dp.0, &parts.dq.0],
            &parts.q_inv.0,
            half,
        );
        crt.check(dit)?;
        Ok(Self {
            crt,
            d: parts.d,
            public,
        })
    }

    /// Generates a key pair with `e = 65537` (FIPS 186-5 §A.1.3, as
    /// `aws-lc` does), from [`SystemRandom`]. Serialize it with
    /// [`AsDer`]. As in `aws-lc-rs`; not in `ring`.
    ///
    /// Slow: about a second for 4096 bits, and minutes for 8192 bits in
    /// unoptimized builds.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the RNG fails or no prime is found within FIPS
    /// 186-5's iteration limit (probability about `2^-20`).
    pub fn generate(size: KeySize) -> Result<Self, Unspecified> {
        scrubbed::<{ stack::RSA_KEY }, _>(|| super::keygen::generate(size, &SystemRandom::new()))
    }

    /// The public key.
    #[must_use]
    pub const fn public(&self) -> &PublicKey {
        &self.public
    }

    /// The length of the modulus, and of signatures, in bytes.
    #[must_use]
    pub const fn public_modulus_len(&self) -> usize {
        self.public.modulus_len()
    }

    /// Signs `msg` into `signature`, which must be [`Self::public_modulus_len`]
    /// bytes, with `padding_alg`'s padding and digest. PSS salts come from
    /// `rng`.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `signature` has the wrong length, `rng` fails, or
    /// the self-check fails (a fault). `signature` is then zeroed.
    pub fn sign(
        &self,
        padding_alg: &'static dyn RsaEncoding,
        rng: &dyn SecureRandom,
        msg: &[u8],
        signature: &mut [u8],
    ) -> Result<(), Unspecified> {
        let encoding = padding_alg.encoding();
        let hash = digest::digest(encoding.digest(), msg);
        self.sign_hash(encoding, hash.as_ref(), rng, signature)
    }

    /// Signs a precomputed `digest`, which must be of `padding_alg`'s digest
    /// algorithm, as [`Self::sign`] does. PSS salts come from
    /// [`SystemRandom`]. As in `aws-lc-rs`; not in `ring`.
    ///
    /// # Errors
    ///
    /// As [`Self::sign`], and [`Unspecified`] for a digest of another
    /// algorithm.
    pub fn sign_digest(
        &self,
        padding_alg: &'static dyn RsaEncoding,
        digest: &digest::Digest,
        signature: &mut [u8],
    ) -> Result<(), Unspecified> {
        let encoding = padding_alg.encoding();
        if digest.algorithm() != encoding.digest() {
            return Err(Unspecified);
        }
        self.sign_hash(encoding, digest.as_ref(), &SystemRandom::new(), signature)
    }

    /// RSASSA-PKCS1-v1_5-SIGN (§8.2.1) or RSASSA-PSS-SIGN (§8.1.1).
    fn sign_hash(
        &self,
        encoding: &RsaSignatureEncoding,
        hash: &[u8],
        rng: &dyn SecureRandom,
        signature: &mut [u8],
    ) -> Result<(), Unspecified> {
        scrubbed::<{ stack::RSA_OP }, _>(|| {
            let dit = crate::platform::dit::enable();
            if signature.len() != self.public.modulus_len() {
                return Err(Unspecified);
            }
            let signed = self.sign_into(encoding, hash, rng, signature, &dit);
            if signed.is_none() {
                signature.zeroize();
            }
            signed.ok_or(Unspecified)
        })
    }

    fn sign_into(
        &self,
        encoding: &RsaSignatureEncoding,
        hash: &[u8],
        rng: &dyn SecureRandom,
        signature: &mut [u8],
        dit: &Guard,
    ) -> Option<()> {
        encoding
            .encode(hash, signature, self.public.bits, rng)
            .ok()?;
        let s = self.private(&words_from_be(signature), dit)?;
        words_to_be(&s.0, signature);
        Some(())
    }

    /// RSADP (§5.1.2) of `ciphertext`, as long as the modulus, into `out`, of
    /// the same length.
    pub(super) fn decrypt_raw(&self, ciphertext: &[u8], out: &mut [u8], dit: &Guard) -> Option<()> {
        let k = self.public.modulus_len();
        if ciphertext.len() != k || out.len() != k {
            return None;
        }
        let c = words_from_be(ciphertext);
        if !ciphertext_in_range(&self.public.n, &c) {
            return None;
        }
        let m = self.private(&c, dit)?;
        words_to_be(&m.0, out);
        Some(())
    }

    /// The implicit-rejection key for `ciphertext` (draft-irtf-cfrg-rsa-guidance-08
    /// §7.2 step 3.1): `HMAC-SHA256(SHA256(d as k bytes), ciphertext)`. `d`
    /// is used as stored, never recomputed, as the draft asks.
    pub(super) fn rejection_key(&self, ciphertext: &[u8]) -> Option<[u8; eme::KDK_LEN]> {
        let mut d = Zeroizing([0; super::MAX_LEN]);
        let d = d.get_mut(..self.public.modulus_len())?;
        words_to_be(&self.d.0, d);
        let mut d_hash = digest::digest(&digest::SHA256, d);
        // The key is private-key equivalent (§7.2 step 3.1.b).
        let key = hmac::Key::unscrubbed(hmac::HMAC_SHA256, d_hash.as_ref());
        d_hash.zeroize();
        let mut kdk = [0; eme::KDK_LEN];
        kdk.iter_mut()
            .zip(hmac::tag(&key, ciphertext).as_ref())
            .for_each(|(k, &t)| *k = t);
        Some(kdk)
    }

    /// `x^d mod n` for public `x < n`, blinded as `BoringSSL` and `aws-lc`
    /// do: the CRT core gets `x * r^e` for a fresh random `r`, uniform and
    /// unrelated to `x`, and its result `y * r` is multiplied by `r^-1`.
    /// Released only if its `e`-th power is `x`: a faulty CRT half would
    /// otherwise give a result `y` with `gcd(y^e - x, n)` a prime. `None` also
    /// if the system RNG fails.
    fn private(&self, x: &[u64; N_LIMBS], dit: &Guard) -> Option<Secret<N_LIMBS>> {
        let n = &self.public.n;
        if !n.contains(x).declassify() {
            return None;
        }
        let (r, r_inv) = self.blinding()?;
        let r_e = Secret(n.pow_vartime(&r.0, self.public.e));
        let blinded = Secret(n.mul(&n.mont_form(x), &r_e.0));
        let y_r = self.crt.private_op(&blinded.0, dit);
        let y = Secret(n.mul(&n.mont_form(&y_r.0), &r_inv.0));
        let check = n.pow_vartime(&y.0, self.public.e);
        bignum::equal(&check, x).declassify().then_some(y)
    }

    /// A random `r` in `[1, n)` and `r^-1 mod n`. Draws whose top bits put
    /// them at or above `n` (fewer than half) are discarded; whether one
    /// was says nothing about the `r` kept.
    fn blinding(&self) -> Option<(Secret<N_LIMBS>, Secret<N_LIMBS>)> {
        let n = &self.public.n;
        let k = self.public.modulus_len();
        let mut bytes = [0; super::MAX_LEN];
        let bytes = bytes.get_mut(..k)?;
        let excess = (k << 3).saturating_sub(self.public.bits);
        for _ in 0..64 {
            crate::rand::fill(bytes).ok()?;
            *bytes.first_mut()? &= 0xff >> (excess & 7);
            let r = Secret(words_from_be::<N_LIMBS>(bytes));
            bytes.zeroize();
            if !n.contains(&r.0).declassify() {
                continue;
            }
            // Zero, or a factor of `n`, is not invertible.
            let (r_inv, invertible) = n.invert(&r.0);
            let r_inv = Secret(r_inv);
            if invertible.declassify() {
                return Some((r, r_inv));
            }
        }
        None
    }
}

/// `1 < c < n - 1` (SP 800-56B rev. 2 §7.1.2.1): 0, 1 and `n - 1` are their
/// own `d`-th powers. Variable time: `c` is public.
pub(super) fn ciphertext_in_range(n: &Modulus<N_LIMBS>, c: &[u64; N_LIMBS]) -> bool {
    let mut n_minus_1 = *n.limbs();
    if let Some(low) = n_minus_1.first_mut() {
        *low &= !1;
    }
    let above_one = bignum::less_than(&bignum::one::<N_LIMBS>(), c).bit();
    Choice::from_bit(above_one & bignum::less_than(c, &n_minus_1).bit()).declassify()
}

impl crate::encoding::sealed::Sealed for KeyPair {}

impl AsDer<Pkcs8V1Der<'static>> for KeyPair {
    /// A PKCS#8 v1 document holding the `RSAPrivateKey`, which
    /// [`Self::from_pkcs8`] reads.
    fn as_der(&self) -> Result<Pkcs8V1Der<'static>, Unspecified> {
        scrubbed::<{ stack::RSA_KEY }, _>(|| {
            let _dit = crate::platform::dit::enable();
            let mut key = Zeroizing([0; crate::encoding::MAX_PKCS8_LEN]);
            let mut w = Writer::new(&mut key.0);
            w.bytes(&[der::INTEGER, 1, 0]);
            let (k, half) = (self.public.modulus_len(), byte_len(self.crt.prime_bits()));
            integer(&mut w, self.public.n.limbs(), k);
            w.unsigned(&self.public.e.to_be_bytes());
            integer(&mut w, &self.d.0, k);
            for component in self.crt.components() {
                integer(&mut w, component, half);
            }
            let key_len = w.finish().ok_or(Unspecified)?;
            let mut wrapped = Zeroizing([0; crate::encoding::MAX_PKCS8_LEN]);
            let mut w = Writer::new(&mut wrapped.0);
            w.header(der::SEQUENCE, key_len);
            w.bytes(key.0.get(..key_len).unwrap_or_default());
            let wrapped_len = w.finish().ok_or(Unspecified)?;
            let info_len = 3usize
                .saturating_add(der::tlv_len(RSA_ENCRYPTION.len()))
                .saturating_add(der::tlv_len(wrapped_len));
            Pkcs8V1Der::from_writer(|w| {
                w.header(der::SEQUENCE, info_len);
                w.bytes(&[der::INTEGER, 1, 0]);
                w.header(der::SEQUENCE, RSA_ENCRYPTION.len());
                w.bytes(&RSA_ENCRYPTION);
                w.header(der::OCTET_STRING, wrapped_len);
                w.bytes(wrapped.0.get(..wrapped_len).unwrap_or_default());
            })
        })
    }
}

/// `x` as a DER `INTEGER`, from its `len` low bytes.
fn integer<const L: usize>(w: &mut Writer<'_>, x: &[u64; L], len: usize) {
    let mut be = [0; super::MAX_LEN];
    let used = be.get_mut(..len).unwrap_or_default();
    words_to_be(x, used);
    w.unsigned(used);
    be.zeroize();
}

impl crate::signature::KeyPair for KeyPair {
    type PublicKey = PublicKey;

    fn public_key(&self) -> &PublicKey {
        &self.public
    }
}

impl fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RsaKeyPair")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

/// A prime factor with `ring`'s checks: no leading zeros, odd, `half` bits,
/// a multiple of 512. Its length is public once it is valid.
fn prime(p: &[u8], half: usize) -> Result<Secret<PRIME_LIMBS>, KeyRejected> {
    if p.len() > super::MAX_LEN {
        return Err(KeyRejected::too_large());
    }
    let (Some(&first), Some(&last)) = (p.first(), p.last()) else {
        return Err(KeyRejected::invalid_encoding());
    };
    if first == 0 {
        return Err(KeyRejected::invalid_encoding());
    }
    if last & 1 == 0 {
        return Err(KeyRejected::invalid_component());
    }
    let bits = bit_len(p.len(), first);
    if bits != half {
        return Err(KeyRejected::inconsistent_components());
    }
    if bits & 511 != 0 {
        return Err(KeyRejected::private_modulus_len_not_multiple_of_512_bits());
    }
    Ok(Secret(words_from_be(p)))
}

/// `d` odd, without leading zeros, no longer than `n`; its range is
/// checked by [`KeyPair::from_parts`].
fn parse_d(d: &[u8], public: &PublicKey) -> Result<Secret<N_LIMBS>, KeyRejected> {
    let (Some(&first), Some(&last)) = (d.first(), d.last()) else {
        return Err(KeyRejected::invalid_component());
    };
    if first == 0 || last & 1 == 0 || d.len() > super::MAX_LEN {
        return Err(KeyRejected::invalid_component());
    }
    if d.len() > public.modulus_len() {
        return Err(KeyRejected::inconsistent_components());
    }
    Ok(Secret(words_from_be(d)))
}

/// `x`, which may have leading zeros, if it is no longer than a
/// `half`-bit prime.
fn padded(x: &[u8], half: usize) -> Option<Secret<PRIME_LIMBS>> {
    (x.len() <= byte_len(half)).then(|| Secret(words_from_be(x)))
}
