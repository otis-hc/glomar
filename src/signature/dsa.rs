//! DSA (FIPS 186-4 §4) with RFC 6979 nonces, hedged as ECDSA's are. FIPS
//! 186-5 withdrew it for signing; it is here for the keys and signatures of
//! older OpenPGP and X.509 data.

use super::Signature;
use super::ecdsa::parse_asn1;
use crate::bignum::{Modulus, Secret, division};
use crate::der::{self, Reader, Writer};
use crate::digest;
use crate::error::{KeyRejected, Unspecified};
use crate::ffc::{self, Group};
use crate::field::{words_from_be, words_to_be};
use crate::platform::array::{ArrayBuf, copy};
use crate::platform::ct::Choice;
use crate::platform::stack::{self, scrubbed};
use crate::platform::zeroize::{Zeroize, Zeroizing};
use crate::rand::{SecureRandom, SystemRandom};
use crate::weierstrass::ecdsa::nonce_drbg;
use core::fmt;

/// FIPS 186-4's largest `p`, 3072 bits.
const P_LIMBS: usize = 48;
const P_LEN: usize = P_LIMBS * 8;
/// Its largest `q`, 256 bits.
const Q_LIMBS: usize = 4;
const Q_LEN: usize = Q_LIMBS * 8;

/// `id-dsa` (RFC 3279 §2.3.2), as an encoded `OBJECT IDENTIFIER`.
const DSA_OID: [u8; 9] = [0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x38, 0x04, 0x01];

/// How a DSA signature is encoded.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DsaSignatureFormat {
    /// `r || s`, each big-endian and as long as `q` (IEEE P1363). OpenPGP's
    /// two MPIs, left-padded to that length.
    Fixed,
    /// `Dss-Sig-Value`, a DER `SEQUENCE` of two `INTEGER`s (RFC 3279
    /// §2.2.2).
    Asn1,
}

/// DSA domain parameters `p`, `q` and `g`.
///
/// Only FIPS 186-4's sizes: `(L, N)` of `(1024, 160)` (verification only),
/// `(2048, 224)`, `(2048, 256)` and `(3072, 256)`. `q` must divide `p - 1`
/// and `g` have order `q`. `p` and `q` are not proven prime: FIPS 186-4
/// §A.1.1.3 needs the seed they were generated from, which OpenPGP and
/// X.509 do not carry. Parameters from an attacker can only make that
/// attacker's own signatures verify.
///
/// # Security
///
/// **Legacy.** FIPS 186-5 no longer allows DSA signatures, and 1024-bit `p`
/// gives about 80-bit security. Verify old signatures; sign with Ed25519 or
/// ECDSA instead.
#[derive(Clone)]
pub struct DsaParameters {
    p: Group<P_LIMBS>,
    q: Modulus<Q_LIMBS>,
    q_bits: usize,
    g: [u64; P_LIMBS],
    encoded: [ArrayBuf<P_LEN>; 3],
}

impl DsaParameters {
    /// Validates `p`, `q` and `g`, big-endian; leading zero bytes are
    /// ignored.
    ///
    /// # Errors
    ///
    /// [`KeyRejected`] for sizes other than FIPS 186-4's, an even `p` or `q`,
    /// `q` not dividing `p - 1`, or `g` not of order `q`.
    pub fn new(p: &[u8], q: &[u8], g: &[u8]) -> Result<Self, KeyRejected> {
        scrubbed::<{ stack::RSA_OP }, _>(|| {
            let (p, q, g) = (
                ffc::strip_zeros(p),
                ffc::strip_zeros(q),
                ffc::strip_zeros(g),
            );
            let bad = KeyRejected::invalid_component;
            let group = Group::new(p, 1024, 3072).ok_or_else(bad)?;
            let q_bits = ffc::bit_len(q).ok_or_else(bad)?;
            if !matches!(
                (group.bits(), q_bits),
                (1024, 160) | (2048, 224 | 256) | (3072, 256)
            ) {
                return Err(KeyRejected::invalid_component());
            }
            let q_limbs = words_from_be::<Q_LIMBS>(q);
            if q_limbs.first().is_none_or(|low| low & 1 == 0) {
                return Err(bad());
            }
            let params = Self {
                q: Modulus::new(&q_limbs, q_bits),
                q_bits,
                g: group.element(g).ok_or_else(bad)?,
                encoded: [
                    ArrayBuf::from_slice(p).ok_or_else(bad)?,
                    ArrayBuf::from_slice(q).ok_or_else(bad)?,
                    ArrayBuf::from_slice(g).ok_or_else(bad)?,
                ],
                p: group,
            };
            let order_ok = is_one(&params.pow_q(&params.g, &q_limbs));
            let divides = ffc::is_zero(&params.reduce_q(&params.p.p_minus_1())).declassify();
            if !divides || params.p.is_trivial(&params.g) || !order_ok {
                return Err(bad());
            }
            Ok(params)
        })
    }

    /// `p`, `q` and `g`, minimal big-endian.
    #[must_use]
    pub fn components(&self) -> [&[u8]; 3] {
        let [p, q, g] = &self.encoded;
        [p.as_ref(), q.as_ref(), g.as_ref()]
    }

    /// The bit length of `p`.
    #[must_use]
    pub const fn p_bits(&self) -> usize {
        self.p.bits()
    }

    /// The length of `q`, and of each of `r`, `s` and the private key, in
    /// bytes.
    const fn q_len(&self) -> usize {
        self.q_bits.div_ceil(8)
    }

    /// `x mod q`, for `x < p`. Constant time.
    fn reduce_q(&self, x: &[u64; P_LIMBS]) -> [u64; Q_LIMBS] {
        let (p_len, q_len) = (self.p.len().div_ceil(8), self.q.len());
        let mut quotient = [0; P_LIMBS];
        let mut rem = [0; Q_LIMBS];
        division::div_rem(
            x.get(..p_len).unwrap_or_default(),
            self.q.limbs().get(..q_len).unwrap_or_default(),
            quotient.get_mut(..p_len).unwrap_or_default(),
            rem.get_mut(..q_len).unwrap_or_default(),
        );
        quotient.zeroize();
        rem
    }

    /// `base^e mod p` for `e < q`. Constant time.
    fn pow_q(&self, base: &[u64; P_LIMBS], e: &[u64; Q_LIMBS]) -> [u64; P_LIMBS] {
        let mut wide = [0; P_LIMBS];
        copy(&mut wide, e);
        let power = self.p.pow(base, &wide, self.q_bits);
        wide.zeroize();
        power
    }

    /// `a * b mod q`, for `a, b < q`.
    fn mul_q(&self, a: &[u64; Q_LIMBS], b: &[u64; Q_LIMBS]) -> [u64; Q_LIMBS] {
        self.q.mul(&self.q.mont_form(a), b)
    }

    /// RFC 6979 §2.3.2 and §2.3.4: `bits2int(h) mod q`. Every allowed `N` is
    /// a whole number of bytes, so `bits2int` keeps the hash's first `N / 8`
    /// bytes.
    fn hash_to_q(&self, hash: &[u8]) -> [u64; Q_LIMBS] {
        let len = self.q_len();
        let int = words_from_be::<Q_LIMBS>(hash.get(..len).unwrap_or(hash));
        // Below `2^N <= 2q`.
        self.q.reduce_once(&int)
    }

    /// The big-endian `be`, at most `q_len` bytes, if it is in `[1, q - 1]`.
    fn scalar(&self, be: &[u8]) -> Option<[u64; Q_LIMBS]> {
        if be.len() > self.q_len() {
            return None;
        }
        let x = words_from_be::<Q_LIMBS>(be);
        let valid = self.q.contains(&x).bit() & (ffc::is_zero(&x).bit() ^ 1);
        Choice::from_bit(valid).declassify().then_some(x)
    }
}

impl fmt::Debug for DsaParameters {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DsaParameters")
            .field("p_bits", &self.p.bits())
            .field("q_bits", &self.q_bits)
            .finish_non_exhaustive()
    }
}

/// A DSA public key: domain parameters and `y`.
///
/// # Security
///
/// **Legacy.** See [`DsaParameters`].
#[derive(Clone)]
pub struct DsaPublicKey {
    params: DsaParameters,
    y: [u64; P_LIMBS],
    encoded: ArrayBuf<P_LEN>,
}

impl DsaPublicKey {
    /// `y` under `params`, big-endian. As SP 800-89 §5.3.1 checks a public
    /// key, `y` must be in `[2, p - 2]` with `y^q = 1 mod p`.
    ///
    /// # Errors
    ///
    /// [`KeyRejected`] if `y` is not.
    pub fn new(params: DsaParameters, y: &[u8]) -> Result<Self, KeyRejected> {
        scrubbed::<{ stack::RSA_OP }, _>(|| {
            let y = ffc::strip_zeros(y);
            let bad = KeyRejected::invalid_component;
            let value = params.p.element(y).ok_or_else(bad)?;
            let order_ok = is_one(&params.pow_q(&value, params.q.limbs()));
            if params.p.is_trivial(&value) || !order_ok {
                return Err(bad());
            }
            Ok(Self {
                encoded: ArrayBuf::from_slice(y).ok_or_else(bad)?,
                params,
                y: value,
            })
        })
    }

    /// The key from its components, big-endian, as OpenPGP stores them
    /// (RFC 9580 §5.5.5.2).
    ///
    /// # Errors
    ///
    /// [`KeyRejected`] as [`DsaParameters::new`] and [`Self::new`].
    pub fn from_components(p: &[u8], q: &[u8], g: &[u8], y: &[u8]) -> Result<Self, KeyRejected> {
        Self::new(DsaParameters::new(p, q, g)?, y)
    }

    /// An X.509 `SubjectPublicKeyInfo` with `id-dsa` and its `Dss-Parms`
    /// (RFC 3279 §2.3.2).
    ///
    /// # Errors
    ///
    /// [`KeyRejected`] for malformed DER, another algorithm, or a key that
    /// [`Self::from_components`] rejects.
    pub fn from_der(spki: &[u8]) -> Result<Self, KeyRejected> {
        let bad = KeyRejected::invalid_encoding;
        let mut outer = Reader::new(spki);
        let mut info = Reader::new(outer.read(der::SEQUENCE).ok_or_else(bad)?);
        let algorithm = info.read(der::SEQUENCE).ok_or_else(bad)?;
        let parms = algorithm
            .strip_prefix(&DSA_OID)
            .ok_or_else(KeyRejected::wrong_algorithm)?;
        let mut parms_reader = Reader::new(parms);
        let mut parms = Reader::new(parms_reader.read(der::SEQUENCE).ok_or_else(bad)?);
        let (p, q, g) = (
            parms.read_unsigned().ok_or_else(bad)?,
            parms.read_unsigned().ok_or_else(bad)?,
            parms.read_unsigned().ok_or_else(bad)?,
        );
        let key = info
            .read(der::BIT_STRING)
            .and_then(|bits| bits.strip_prefix(&[0]))
            .ok_or_else(bad)?;
        let mut key = Reader::new(key);
        let y = key.read_unsigned().ok_or_else(bad)?;
        let rest = [outer, info, parms_reader, parms, key];
        if !rest.iter().all(Reader::is_empty) {
            return Err(bad());
        }
        Self::from_components(p, q, g, y)
    }

    /// The domain parameters.
    #[must_use]
    pub const fn parameters(&self) -> &DsaParameters {
        &self.params
    }

    /// `y`, minimal big-endian.
    #[must_use]
    pub fn y(&self) -> &[u8] {
        self.encoded.as_ref()
    }

    /// Verifies `signature` over `msg`, hashed with `digest_alg`.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the signature is malformed or invalid.
    pub fn verify(
        &self,
        digest_alg: &'static digest::Algorithm,
        msg: &[u8],
        format: DsaSignatureFormat,
        signature: &[u8],
    ) -> Result<(), Unspecified> {
        self.verify_digest(&digest::digest(digest_alg, msg), format, signature)
    }

    /// Verifies `signature` over a message whose hash is `digest`. A hash
    /// longer than `q` is truncated, as FIPS 186-4 §4.6 says.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the signature is malformed or invalid.
    pub fn verify_digest(
        &self,
        digest: &digest::Digest,
        format: DsaSignatureFormat,
        signature: &[u8],
    ) -> Result<(), Unspecified> {
        scrubbed::<{ stack::RSA_OP }, _>(|| {
            let len = self.params.q_len();
            let (mut r, mut s) = ([0; Q_LEN], [0; Q_LEN]);
            let (r, s) = (r.get_mut(..len), s.get_mut(..len));
            let (Some(r), Some(s)) = (r, s) else {
                return Err(Unspecified);
            };
            let parsed = match format {
                DsaSignatureFormat::Fixed => signature.split_at_checked(len).and_then(|(a, b)| {
                    (b.len() == len).then(|| {
                        copy(r, a);
                        copy(s, b);
                    })
                }),
                DsaSignatureFormat::Asn1 => parse_asn1(signature, r, s),
            };
            parsed.ok_or(Unspecified)?;
            self.verify_rs(digest.as_ref(), r, s)
                .then_some(())
                .ok_or(Unspecified)
        })
    }

    /// FIPS 186-4 §4.7. Variable time: every input is public.
    #[allow(clippy::many_single_char_names, reason = "FIPS 186-4's names")]
    fn verify_rs(&self, hash: &[u8], r: &[u8], s: &[u8]) -> bool {
        let params = &self.params;
        let (Some(r), Some(s)) = (params.scalar(r), params.scalar(s)) else {
            return false;
        };
        let z = params.hash_to_q(hash);
        let (w, invertible) = params.q.invert(&s);
        if !invertible.declassify() {
            return false;
        }
        let (mut u1, mut u2) = ([0; P_LIMBS], [0; P_LIMBS]);
        copy(&mut u1, &params.mul_q(&z, &w));
        copy(&mut u2, &params.mul_q(&r, &w));
        let v = params
            .p
            .multi_pow([&params.g, &self.y], [&u1, &u2], params.q_bits);
        params.reduce_q(&v) == r
    }
}

impl fmt::Debug for DsaPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DsaPublicKey")
            .field("parameters", &self.params)
            .finish_non_exhaustive()
    }
}

/// A DSA key pair. Its private key is wiped from memory on drop (best
/// effort).
///
/// Only `p` of 2048 bits or more: SP 800-131A has not allowed signing with
/// 1024-bit DSA since 2013.
///
/// # Security
///
/// **Legacy.** FIPS 186-5 withdrew DSA for signing. Use it only where an
/// existing key has to sign; prefer Ed25519 or ECDSA.
#[derive(Clone)]
pub struct DsaKeyPair {
    public: DsaPublicKey,
    x: Zeroizing<[u8; Q_LEN]>,
}

impl DsaKeyPair {
    /// A fresh key pair under `params` (FIPS 186-4 §B.1.2).
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `p` is shorter than 2048 bits or the random number
    /// generator fails.
    pub fn generate(params: DsaParameters) -> Result<Self, Unspecified> {
        scrubbed::<{ stack::RSA_KEY }, _>(|| {
            let len = params.q_len();
            let rng = SystemRandom::new();
            let mut x = Zeroizing([0; Q_LEN]);
            let candidate = x.get_mut(..len).ok_or(Unspecified)?;
            // `q` is at least `2^(N-1)`, so each try succeeds with probability
            // over 1/2.
            for _ in 0..100 {
                rng.fill(candidate)?;
                if params.scalar(candidate).is_some() {
                    return Self::from_private_key(params, candidate, None)
                        .map_err(|_| Unspecified);
                }
            }
            Err(Unspecified)
        })
    }

    /// The key pair with private key `x`, big-endian, and its public key,
    /// checked against `y` if given.
    ///
    /// # Errors
    ///
    /// [`KeyRejected`] if `p` is shorter than 2048 bits, `x` is not in
    /// `[1, q - 1]`, or `y` does not match.
    pub fn from_private_key(
        params: DsaParameters,
        x: &[u8],
        y: Option<&[u8]>,
    ) -> Result<Self, KeyRejected> {
        scrubbed::<{ stack::RSA_KEY }, _>(|| {
            if params.p.bits() < 2048 {
                return Err(KeyRejected::too_small());
            }
            let len = params.q_len();
            let x = ffc::strip_zeros(x);
            let value = Secret(
                params
                    .scalar(x)
                    .ok_or_else(KeyRejected::invalid_component)?,
            );
            let mut y_value = params.pow_q(&params.g, &value.0);
            let mut y_be = Zeroizing([0; P_LEN]);
            let y_be = y_be.get_mut(..params.p.len()).unwrap_or_default();
            params.p.write_be(&y_value, y_be);
            y_value.zeroize();
            let computed = ffc::strip_zeros(y_be);
            if y.is_some_and(|y| ffc::strip_zeros(y) != computed) {
                return Err(KeyRejected::inconsistent_components());
            }
            let mut key = Self {
                public: DsaPublicKey::new(params, computed)?,
                x: Zeroizing([0; Q_LEN]),
            };
            words_to_be(&value.0, key.x.get_mut(..len).unwrap_or_default());
            Ok(key)
        })
    }

    /// The public key.
    #[must_use]
    pub const fn public_key(&self) -> &DsaPublicKey {
        &self.public
    }

    /// The private key `x`, big-endian, as long as `q`.
    #[must_use]
    pub fn private_key(&self) -> &[u8] {
        self.x.get(..self.public.params.q_len()).unwrap_or_default()
    }

    /// Signs `msg`, hashed with `digest_alg`.
    ///
    /// # Errors
    ///
    /// Never fails in practice.
    pub fn sign(
        &self,
        digest_alg: &'static digest::Algorithm,
        msg: &[u8],
        format: DsaSignatureFormat,
    ) -> Result<Signature, Unspecified> {
        self.sign_digest(&digest::digest(digest_alg, msg), format)
    }

    /// Signs a message whose hash is `digest`. The nonce is RFC 6979's,
    /// hedged with fresh random bytes (draft-irtf-cfrg-det-sigs-with-noise-05
    /// §4); if the random number generator fails, the deterministic RFC 6979
    /// nonce is used.
    ///
    /// # Errors
    ///
    /// Never fails in practice.
    pub fn sign_digest(
        &self,
        digest: &digest::Digest,
        format: DsaSignatureFormat,
    ) -> Result<Signature, Unspecified> {
        scrubbed::<{ stack::RSA_OP }, _>(|| {
            let _dit = crate::platform::dit::enable();
            let len = self.public.params.q_len();
            let mut noise = [0; Q_LEN];
            let noise = noise.get_mut(..len).ok_or(Unspecified)?;
            let hedge = SystemRandom::new().fill(noise).is_ok().then_some(&*noise);
            let (mut r, mut s) = ([0; Q_LEN], [0; Q_LEN]);
            let (r, s) = (
                r.get_mut(..len).ok_or(Unspecified)?,
                s.get_mut(..len).ok_or(Unspecified)?,
            );
            let signed = self.sign_rs(digest, hedge, r, s);
            noise.zeroize();
            signed.ok_or(Unspecified)?;
            encode(format, r, s)
        })
    }

    /// FIPS 186-4 §4.6 with RFC 6979 §3.2's nonce, as `weierstrass::ecdsa`
    /// signs. Constant time in `x` and the nonce, except that it reveals
    /// whether a nonce candidate was rejected, which happens with
    /// probability below 1/2 and reveals nothing of the nonce kept.
    #[allow(clippy::many_single_char_names, reason = "FIPS 186-4's names")]
    pub(crate) fn sign_rs(
        &self,
        digest: &digest::Digest,
        z: Option<&[u8]>,
        r_out: &mut [u8],
        s_out: &mut [u8],
    ) -> Option<()> {
        let params = &self.public.params;
        let len = params.q_len();
        let x_be = self.x.get(..len)?;
        let x = Secret(words_from_be::<Q_LIMBS>(x_be));
        let e = params.hash_to_q(digest.as_ref());
        let mut h1 = [0; Q_LEN];
        let h1 = h1.get_mut(..len)?;
        words_to_be(&e, h1);
        let mut drbg = nonce_drbg(digest.algorithm(), z, x_be, h1)?;
        let mut result = None;
        for _ in 0..64 {
            let mut t = Zeroizing([0; Q_LEN]);
            let t = t.get_mut(..len)?;
            drbg.squeeze(t);
            let k = Secret(words_from_be::<Q_LIMBS>(t));
            let in_range = params.q.contains(&k.0).bit() & (ffc::is_zero(&k.0).bit() ^ 1);
            if Choice::from_bit(in_range).declassify() {
                let r = params.reduce_q(&params.pow_q(&params.g, &k.0));
                let k_inv = Secret(params.q.invert(&k.0).0);
                let xr = Secret(params.mul_q(&x.0, &r));
                let s = params.mul_q(&k_inv.0, &params.q.add(&e, &xr.0));
                if !ffc::is_zero(&r).declassify() && !ffc::is_zero(&s).declassify() {
                    result = Some((r, s));
                    break;
                }
            }
            drbg.update(&[]);
        }
        let (r, s) = result?;
        words_to_be(&r, r_out);
        words_to_be(&s, s_out);
        Some(())
    }
}

impl fmt::Debug for DsaKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DsaKeyPair")
            .field("public_key", &self.public)
            .finish_non_exhaustive()
    }
}

/// Signing `digest` with private key `x` and noise `z` under `params`, for
/// `tools/ct-audit`: the key pair is built without deriving `y`, which is
/// public. `r || s` goes into `out`.
#[cfg(glomar_audit)]
pub(crate) fn audit_sign(
    params: DsaParameters,
    x: &[u8],
    digest: &digest::Digest,
    z: &[u8],
    out: &mut [u8; 2 * Q_LEN],
) {
    let len = params.q_len();
    let public = DsaPublicKey {
        y: params.g,
        encoded: ArrayBuf::from_array([]),
        params,
    };
    let mut key = DsaKeyPair {
        public,
        x: Zeroizing([0; Q_LEN]),
    };
    copy(key.x.get_mut(..len).unwrap_or_default(), x);
    let (r, s) = out.split_at_mut(Q_LEN);
    let (r, s) = (r.get_mut(..len), s.get_mut(..len));
    if let (Some(r), Some(s)) = (r, s) {
        let _ = key.sign_rs(digest, Some(z), r, s);
    }
}

/// `r` and `s` in `format`.
fn encode(format: DsaSignatureFormat, r: &[u8], s: &[u8]) -> Result<Signature, Unspecified> {
    ArrayBuf::from_fn(|out| match format {
        DsaSignatureFormat::Fixed => {
            let (r_out, s_out) = out.split_at_mut_checked(r.len())?;
            copy(r_out, r);
            copy(s_out, s);
            r.len().checked_add(s.len())
        }
        DsaSignatureFormat::Asn1 => {
            let mut pair = [0; super::MAX_LEN];
            let mut w = Writer::new(&mut pair);
            w.unsigned(r);
            w.unsigned(s);
            let pair_len = w.finish()?;
            let mut w = Writer::new(out);
            w.header(der::SEQUENCE, pair_len);
            w.bytes(pair.get(..pair_len).unwrap_or_default());
            w.finish()
        }
    })
    .map(Signature)
    .ok_or(Unspecified)
}

/// Whether `x` is 1. Variable time: public values only.
fn is_one<const L: usize>(x: &[u64; L]) -> bool {
    x.split_first()
        .is_some_and(|(&low, high)| low == 1 && high.iter().all(|&limb| limb == 0))
}

#[cfg(test)]
pub(crate) mod tests;
