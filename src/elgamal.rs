//! ElGamal encryption as OpenPGP used it (RFC 4880 §5.1 and §13.1): a
//! message in EME-PKCS1-v1_5 padding, encrypted to `(c1, c2) = (g^k, m y^k)`
//! mod `p`. Not in `ring` or `aws-lc-rs`.
//!
//! # Security
//!
//! **Legacy.** RFC 9580 §12.6 deprecates OpenPGP's ElGamal: implementations
//! must not generate its keys or encrypt to them, and may still decrypt old
//! messages. Its PKCS#1 v1.5 padding invites padding-oracle attacks, so
//! [`PrivateKey::decrypt`] never reports bad padding (see there). Nothing
//! here proves `p` prime or `g` a generator of a large subgroup, as OpenPGP
//! keys carry no proof; an attacker's key can only weaken messages to that
//! key. Prefer [`crate::hpke`] for anything new.
//!
//! # Example
//!
//! ```
//! # use glomar::elgamal::{PrivateKey, PublicKey};
//! # fn example(p: &[u8], g: &[u8], y: &[u8], x: &[u8]) -> Result<(), Box<dyn core::error::Error>> {
//! let public = PublicKey::from_components(p, g, y)?;
//! let (mut c1, mut c2) = (vec![0; public.key_size_bytes()], vec![0; public.key_size_bytes()]);
//! public.encrypt(b"session key", &mut c1, &mut c2)?;
//!
//! let private = PrivateKey::from_components(p, g, y, x)?;
//! let mut plaintext = vec![0; private.public_key().key_size_bytes()];
//! assert_eq!(private.decrypt(&c1, &c2, &mut plaintext)?, b"session key");
//! # Ok(())
//! # }
//! ```

use crate::bignum::{MAX_LIMBS, Secret, division};
use crate::digest;
use crate::error::{KeyRejected, Unspecified};
use crate::ffc::{self, Group};
use crate::field::words_to_be;
use crate::hmac;
use crate::platform::array::{ArrayBuf, copy};
use crate::platform::ct::Choice;
use crate::platform::stack::{self, scrubbed};
use crate::platform::zeroize::{Zeroize, Zeroizing};
use crate::rand::{SecureRandom, SystemRandom};
use crate::rsa::eme;
use core::fmt;

/// 8192 bits, the largest `p`.
const LIMBS: usize = MAX_LIMBS;
const MAX_LEN: usize = LIMBS * 8;
/// The smallest `p` to decrypt with, and to encrypt to.
const MIN_DECRYPT_BITS: usize = 1024;
const MIN_ENCRYPT_BITS: usize = 2048;

/// An ElGamal public key `(p, g, y)`.
#[derive(Clone)]
pub struct PublicKey {
    group: Group<LIMBS>,
    g: [u64; LIMBS],
    y: [u64; LIMBS],
    encoded: [ArrayBuf<MAX_LEN>; 3],
}

impl PublicKey {
    /// The key from its components, big-endian, as OpenPGP stores them
    /// (RFC 9580 §5.5.5.3); leading zero bytes are ignored. `p` must be odd
    /// and of 1024 to 8192 bits, and `g` and `y` in `[2, p - 2]`.
    ///
    /// # Errors
    ///
    /// [`KeyRejected`] if a component is out of range.
    pub fn from_components(p: &[u8], g: &[u8], y: &[u8]) -> Result<Self, KeyRejected> {
        scrubbed::<{ stack::RSA_KEY }, _>(|| {
            let (p, g, y) = (
                ffc::strip_zeros(p),
                ffc::strip_zeros(g),
                ffc::strip_zeros(y),
            );
            let bad = KeyRejected::invalid_component;
            let group = Group::new(p, MIN_DECRYPT_BITS, LIMBS * 64).ok_or_else(bad)?;
            let in_range = |be| group.element(be).filter(|x| !group.is_trivial(x));
            Ok(Self {
                g: in_range(g).ok_or_else(bad)?,
                y: in_range(y).ok_or_else(bad)?,
                encoded: [
                    ArrayBuf::from_slice(p).ok_or_else(bad)?,
                    ArrayBuf::from_slice(g).ok_or_else(bad)?,
                    ArrayBuf::from_slice(y).ok_or_else(bad)?,
                ],
                group,
            })
        })
    }

    /// `p`, `g` and `y`, minimal big-endian.
    #[must_use]
    pub fn components(&self) -> [&[u8]; 3] {
        let [p, g, y] = &self.encoded;
        [p.as_ref(), g.as_ref(), y.as_ref()]
    }

    /// The length of `p`, and of each of `c1` and `c2`, in bytes.
    #[must_use]
    pub const fn key_size_bytes(&self) -> usize {
        self.group.len()
    }

    /// The length of `p` in bits.
    #[must_use]
    pub const fn key_size_bits(&self) -> usize {
        self.group.bits()
    }

    /// The longest message [`Self::encrypt`] takes: the key size less 11
    /// bytes of padding.
    #[must_use]
    pub const fn max_plaintext_size(&self) -> usize {
        self.key_size_bytes().saturating_sub(11)
    }

    /// Encrypts `plaintext` in EME-PKCS1-v1_5 padding (RFC 4880 §13.1),
    /// writing `c1` and `c2`, each [`Self::key_size_bytes`] long. `k` is
    /// uniform in `[1, p - 2]`.
    ///
    /// # Security
    ///
    /// RFC 9580 forbids encrypting to ElGamal keys. Only for software that
    /// can read nothing else, and only to keys of 2048 bits or more.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `p` is shorter than 2048 bits, `plaintext` is
    /// longer than [`Self::max_plaintext_size`], `c1` or `c2` is not
    /// [`Self::key_size_bytes`] long, or the random number generator fails.
    pub fn encrypt(
        &self,
        plaintext: &[u8],
        c1: &mut [u8],
        c2: &mut [u8],
    ) -> Result<(), Unspecified> {
        scrubbed::<{ stack::RSA_KEY }, _>(|| {
            let _dit = crate::platform::dit::enable();
            let len = self.key_size_bytes();
            if self.key_size_bits() < MIN_ENCRYPT_BITS || c1.len() != len || c2.len() != len {
                return Err(Unspecified);
            }
            let rng = SystemRandom::new();
            let mut em = Zeroizing([0; MAX_LEN]);
            let em = em.get_mut(..len).ok_or(Unspecified)?;
            eme::pkcs1_encode(plaintext, em, &rng)?;
            // `00 02 ...` is below `2^(8 len - 8) <= p`.
            let m = Secret(self.group.element(em).ok_or(Unspecified)?);
            let k = self.random_exponent(&rng)?;
            let bits = self.key_size_bits();
            self.group
                .write_be(&self.group.pow(&self.g, &k.0, bits), c1);
            let shared = Secret(self.group.pow(&self.y, &k.0, bits));
            self.group.write_be(&self.group.mul(&m.0, &shared.0), c2);
            Ok(())
        })
    }

    /// A uniform exponent in `[1, p - 2]`, by rejection sampling: each try
    /// succeeds with probability above 1/2.
    fn random_exponent(&self, rng: &dyn SecureRandom) -> Result<Secret<LIMBS>, Unspecified> {
        let len = self.key_size_bytes();
        let mut bytes = Zeroizing([0; MAX_LEN]);
        let bytes = bytes.get_mut(..len).ok_or(Unspecified)?;
        // Clears the leading byte's bits above `p`'s length, 0 to 7 of them.
        let unused = len.saturating_mul(8).saturating_sub(self.key_size_bits());
        let top_mask = u8::MAX.wrapping_shr(u32::try_from(unused).unwrap_or(0));
        for _ in 0..100 {
            rng.fill(bytes)?;
            if let Some(first) = bytes.first_mut() {
                *first &= top_mask;
            }
            if let Some(k) = self.group.element(bytes).map(Secret)
                && is_exponent(&self.group, &k.0)
            {
                return Ok(k);
            }
        }
        Err(Unspecified)
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicKey")
            .field("bits", &self.key_size_bits())
            .finish_non_exhaustive()
    }
}

/// An ElGamal private key `x` with its public key. Wiped from memory on
/// drop (best effort).
///
/// # Security
///
/// **Legacy.** For decrypting old OpenPGP messages; see the [module
/// documentation](self).
#[derive(Clone)]
pub struct PrivateKey {
    public: PublicKey,
    x: Secret<LIMBS>,
}

impl PrivateKey {
    /// The key from its components, big-endian, as OpenPGP stores them
    /// (RFC 9580 §5.5.5.3). `x` must be in `[1, p - 2]` with `y = g^x mod
    /// p`.
    ///
    /// # Errors
    ///
    /// [`KeyRejected`] if the public key is invalid, `x` is out of range, or
    /// `y` does not match it.
    pub fn from_components(p: &[u8], g: &[u8], y: &[u8], x: &[u8]) -> Result<Self, KeyRejected> {
        scrubbed::<{ stack::RSA_KEY }, _>(|| {
            let public = PublicKey::from_components(p, g, y)?;
            let group = &public.group;
            let x = Secret(
                group
                    .element(x)
                    .ok_or_else(KeyRejected::invalid_component)?,
            );
            if !is_exponent(group, &x.0) {
                return Err(KeyRejected::invalid_component());
            }
            let y = group.pow(&public.g, &x.0, group.bits());
            if !crate::bignum::equal(&y, &public.y).declassify() {
                return Err(KeyRejected::inconsistent_components());
            }
            Ok(Self { public, x })
        })
    }

    /// The public key.
    #[must_use]
    pub const fn public_key(&self) -> &PublicKey {
        &self.public
    }

    /// Decrypts `(c1, c2)`, each big-endian and below `p`, into
    /// `plaintext`, at least [`PublicKey::key_size_bytes`] long, returning
    /// its prefix that holds the message.
    ///
    /// Invalid padding is rejected implicitly, as
    /// [`Pkcs1PrivateDecryptingKey::decrypt`] does for RSA: instead of an
    /// error, the result is a pseudo-random message of pseudo-random length,
    /// the same for the same key and ciphertext, so neither the result nor
    /// its timing tells an attacker whether the padding was valid. The key
    /// that draws it is draft-irtf-cfrg-rsa-guidance-08 §7.2 step 3.1's,
    /// with `x` in place of `d`: `HMAC-SHA256(SHA256(x), c1 || c2)`, each
    /// as long as `p`. OpenPGP then rejects the message by its checksum.
    ///
    /// [`Pkcs1PrivateDecryptingKey::decrypt`]: crate::rsa::Pkcs1PrivateDecryptingKey::decrypt
    ///
    /// # Errors
    ///
    /// [`Unspecified`], from public facts only: `c1` outside `[2, p - 2]`,
    /// `c2` outside `[1, p - 1]`, or a short `plaintext`.
    pub fn decrypt<'p>(
        &self,
        c1: &[u8],
        c2: &[u8],
        plaintext: &'p mut [u8],
    ) -> Result<&'p mut [u8], Unspecified> {
        scrubbed::<{ stack::RSA_KEY }, _>(|| {
            let _dit = crate::platform::dit::enable();
            let group = &self.public.group;
            let len = group.len();
            if plaintext.len() < len {
                return Err(Unspecified);
            }
            let c1 = group.element(c1).filter(|c| !group.is_trivial(c));
            let c2 = group.element(c2).filter(|c| !ffc::is_zero(c).declassify());
            let (Some(c1), Some(c2)) = (c1, c2) else {
                return Err(Unspecified);
            };
            // `m = c2 / c1^x = c2 c1^(p - 1 - x)`.
            let mut e = Secret(group.p_minus_1());
            division::sub(&mut e.0, &self.x.0);
            let mut m = Secret(group.mul(&c2, &group.pow(&c1, &e.0, group.bits())));
            let mut em = Zeroizing([0; MAX_LEN]);
            let em = em.get_mut(..len).ok_or(Unspecified)?;
            group.write_be(&m.0, em);
            m.0.zeroize();
            e.0.zeroize();
            let mut kdk = self.rejection_key(&c1, &c2);
            let start = eme::pkcs1_decode_implicit(em, &kdk);
            kdk.zeroize();
            // The whole block, shifted, as RSA does: copying just the
            // message would take time in its length.
            let mut message_len = len.wrapping_sub(start);
            eme::shift_out(em, start);
            // A `memcpy`: an SVE copy loop divides its length by the vector
            // length, which asm-audit can't always prove.
            let n = plaintext.len().min(em.len());
            if let (Some(dst), Some(src)) = (plaintext.get_mut(..n), em.get(..n)) {
                dst.copy_from_slice(src);
            }
            crate::platform::ct::declassify(&mut message_len);
            plaintext.get_mut(..message_len).ok_or(Unspecified)
        })
    }

    /// `HMAC-SHA256(SHA256(x), c1 || c2)`, `x`, `c1` and `c2` each as long
    /// as `p`.
    fn rejection_key(&self, c1: &[u64; LIMBS], c2: &[u64; LIMBS]) -> [u8; eme::KDK_LEN] {
        let group = &self.public.group;
        let len = group.len();
        let mut x = Zeroizing([0; MAX_LEN]);
        let x = x.get_mut(..len).unwrap_or_default();
        words_to_be(&self.x.0, x);
        let mut x_hash = digest::digest(&digest::SHA256, x);
        let key = hmac::Key::unscrubbed(hmac::HMAC_SHA256, x_hash.as_ref());
        x_hash.zeroize();
        let mut ctx = hmac::Context::with_key(&key);
        let mut c = [0; MAX_LEN];
        for value in [c1, c2] {
            let c = c.get_mut(..len).unwrap_or_default();
            group.write_be(value, c);
            ctx.update(c);
        }
        let mut kdk = [0; eme::KDK_LEN];
        copy(&mut kdk, ctx.sign().as_ref());
        kdk
    }
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateKey")
            .field("public_key", &self.public)
            .finish_non_exhaustive()
    }
}

/// Decryption under the private key `x`, for `tools/ct-audit`, without the
/// key import's checks: the public key's `y` is `g`.
#[cfg(glomar_audit)]
pub(crate) fn audit_decrypt(p: &[u8], g: &[u8], x: &[u8], c: [&[u8]; 2], out: &mut [u8]) {
    let Ok(public) = PublicKey::from_components(p, g, g) else {
        return;
    };
    let Some(x) = public.group.element(x) else {
        return;
    };
    let key = PrivateKey {
        public,
        x: Secret(x),
    };
    let [c1, c2] = c;
    let _ = key.decrypt(c1, c2, out);
}

/// Whether `x`, below `p`, is in `[1, p - 2]`. Constant time but for the
/// result.
fn is_exponent(group: &Group<LIMBS>, x: &[u64; LIMBS]) -> bool {
    let zero = ffc::is_zero(x);
    let top = crate::bignum::equal(x, &group.p_minus_1());
    !Choice::from_bit(zero.bit() | top.bit()).declassify()
}

#[cfg(test)]
mod tests;
