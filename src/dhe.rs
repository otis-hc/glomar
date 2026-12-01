//! Finite-field Diffie-Hellman (DHE) over named safe-prime groups. Not in
//! `ring` or `aws-lc-rs`.
//!
//! The groups are RFC 7919's `ffdhe2048` to `ffdhe8192` (TLS) and RFC
//! 3526's 2048- to 8192-bit MODP groups 14 to 18 (SSH, IKE), all with `g =
//! 2`; the shared secret is SP 800-56A Rev. 3 §5.7.1.1's.
//!
//! Private keys are short exponents, `2s` bits for the group's security
//! strength `s` (SP 800-56A Rev. 3 §5.6.1.1.4) and at least RFC 7919
//! Appendix A's sizes. Peer keys must be in `[2, p - 2]` (RFC 7919 §5.1,
//! SP 800-56A §5.6.2.3.2): in a safe-prime group that keeps them out of the
//! small subgroups, so no shared secret is 1. Shared secrets are `p`'s
//! length, zero-padded as SP 800-56A and TLS 1.3 want them.
//!
//! # Security
//!
//! Prefer [`crate::agreement`]'s X25519, or a hybrid [`crate::kem`]: these
//! groups are many times slower for the same strength, and `ffdhe2048`'s
//! is about 103 bits. TLS 1.2 strips the shared secret's leading zero bytes
//! (RFC 5246 §8.1.2), whose number then shows in the key derivation's
//! timing (the Raccoon attack): never reuse a private key there.
//!
//! # Example
//!
//! ```
//! use glomar::{dhe, rand};
//!
//! let rng = rand::SystemRandom::new();
//! let alice = dhe::PrivateKey::generate(&dhe::FFDHE3072, &rng)?;
//! let bob = dhe::PrivateKey::generate(&dhe::FFDHE3072, &rng)?;
//! let (alice_public, bob_public) = (alice.compute_public_key()?, bob.compute_public_key()?);
//!
//! let alice_secret = alice.agree(bob_public.as_ref(), |z| z.to_vec())?;
//! let bob_secret = bob.agree(alice_public.as_ref(), |z| z.to_vec())?;
//! assert_eq!(alice_secret, bob_secret);
//! # Ok::<(), glomar::error::Unspecified>(())
//! ```

mod groups;

use crate::bignum::less_than;
use crate::error::{KeyRejected, Unspecified};
use crate::ffc;
use crate::field::words_from_be;
use crate::platform::array::{ArrayBuf, copy};
use crate::platform::ct::Choice;
use crate::platform::stack::{self, scrubbed};
use crate::platform::zeroize::{Zeroize, Zeroizing};
use crate::rand::SecureRandom;
use core::fmt;

/// The largest `p`, in bytes.
const MAX_LEN: usize = 1024;

/// A named group: a safe prime `p` and `g = 2`.
pub struct Group {
    name: &'static str,
    p: &'static [u8],
    /// The private exponent's length in bits.
    exponent_bits: usize,
}

impl Group {
    /// `p`, big-endian, for protocols that send it (TLS 1.2's
    /// `ServerDHParams`).
    #[must_use]
    pub const fn prime(&self) -> &'static [u8] {
        self.p
    }

    /// The generator, 2.
    #[must_use]
    pub const fn generator(&self) -> u8 {
        2
    }

    /// The length of `p`, of public keys and of shared secrets, in bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.p.len()
    }

    /// Never: every group has a prime. For `len`'s sake.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.p.is_empty()
    }
}

impl PartialEq for Group {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
    }
}

impl Eq for Group {}

impl fmt::Debug for Group {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name)
    }
}

macro_rules! groups {
    ($($(#[$doc:meta])* $name:ident: $p:ident, $bits:literal;)+) => {
        $(
            $(#[$doc])*
            pub static $name: Group = Group {
                name: stringify!($name),
                p: &groups::$p,
                exponent_bits: $bits,
            };
        )+
    };
}

groups! {
    /// `ffdhe2048` (RFC 7919 Appendix A.1): about 103-bit strength, 225-bit
    /// exponents.
    FFDHE2048: FFDHE2048, 225;
    /// `ffdhe3072` (RFC 7919 Appendix A.2): about 125-bit strength, 275-bit
    /// exponents.
    FFDHE3072: FFDHE3072, 275;
    /// `ffdhe4096` (RFC 7919 Appendix A.3): about 150-bit strength, 325-bit
    /// exponents.
    FFDHE4096: FFDHE4096, 325;
    /// `ffdhe6144` (RFC 7919 Appendix A.4): about 175-bit strength, 375-bit
    /// exponents.
    FFDHE6144: FFDHE6144, 375;
    /// `ffdhe8192` (RFC 7919 Appendix A.5): about 192-bit strength, 400-bit
    /// exponents.
    FFDHE8192: FFDHE8192, 400;
    /// The 2048-bit MODP group, IKE's group 14 (RFC 3526 §3) and SSH's
    /// `diffie-hellman-group14-sha256`.
    MODP2048: MODP2048, 225;
    /// The 3072-bit MODP group 15 (RFC 3526 §4).
    MODP3072: MODP3072, 275;
    /// The 4096-bit MODP group 16 (RFC 3526 §5), SSH's
    /// `diffie-hellman-group16-sha512`.
    MODP4096: MODP4096, 325;
    /// The 6144-bit MODP group 17 (RFC 3526 §6).
    MODP6144: MODP6144, 375;
    /// The 8192-bit MODP group 18 (RFC 3526 §7), SSH's
    /// `diffie-hellman-group18-sha512`.
    MODP8192: MODP8192, 400;
}

/// A private key `x`, for any number of agreements. Wiped on drop (best
/// effort).
pub struct PrivateKey {
    group: &'static Group,
    x: Zeroizing<[u8; MAX_LEN]>,
    /// `x`'s length in bytes, which is public.
    len: usize,
}

impl PrivateKey {
    /// A random exponent of the group's exponent length (see the module
    /// docs), not zero.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `rng` fails.
    pub fn generate(group: &'static Group, rng: &dyn SecureRandom) -> Result<Self, Unspecified> {
        scrubbed::<{ stack::KEY }, _>(|| {
            let len = group.exponent_bits.div_ceil(8);
            let top = 0xffu8 >> (len.wrapping_mul(8).wrapping_sub(group.exponent_bits) & 7);
            let mut key = Self {
                group,
                x: Zeroizing([0; MAX_LEN]),
                len,
            };
            let x = key.x.get_mut(..len).ok_or(Unspecified)?;
            loop {
                rng.fill(x)?;
                if let Some(first) = x.first_mut() {
                    *first &= top;
                }
                let zero = x.iter().fold(0, |acc, &b| acc | u64::from(b));
                if !Choice::is_zero(zero).declassify() {
                    return Ok(key);
                }
            }
        })
    }

    /// The key from its big-endian exponent `x`, at most `p`'s length, with
    /// `1 <= x < (p - 1) / 2`.
    ///
    /// # Errors
    ///
    /// [`KeyRejected`] if `x` is longer than `p` or out of range.
    pub fn from_private_key(group: &'static Group, x: &[u8]) -> Result<Self, KeyRejected> {
        scrubbed::<{ stack::RSA_KEY }, _>(|| {
            let _dit = crate::platform::dit::enable();
            if x.len() > group.len() {
                return Err(KeyRejected::invalid_encoding());
            }
            let valid = match group.len() {
                256 => in_range::<32>(group, x),
                384 => in_range::<48>(group, x),
                512 => in_range::<64>(group, x),
                768 => in_range::<96>(group, x),
                _ => in_range::<128>(group, x),
            };
            if !valid.declassify() {
                return Err(KeyRejected::invalid_component());
            }
            let mut key = Self {
                group,
                x: Zeroizing([0; MAX_LEN]),
                len: x.len(),
            };
            copy(&mut *key.x, x);
            Ok(key)
        })
    }

    /// The group this key is for.
    #[must_use]
    pub const fn group(&self) -> &'static Group {
        self.group
    }

    /// `g^x mod p`, [`Group::len`] bytes, big-endian.
    ///
    /// # Errors
    ///
    /// Never fails in practice; the `Result` matches [`crate::agreement`].
    pub fn compute_public_key(&self) -> Result<PublicKey, Unspecified> {
        scrubbed::<{ stack::RSA_KEY }, _>(|| {
            let _dit = crate::platform::dit::enable();
            let mut public = PublicKey {
                group: self.group,
                bytes: ArrayBuf::zeroed(self.group.len()).ok_or(Unspecified)?,
            };
            self.power(None, public.bytes.as_mut())?;
            Ok(public)
        })
    }

    /// `Z = peer^x mod p`, passed to `kdf`, then wiped. `peer` is
    /// big-endian; leading zero bytes are allowed.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `peer` is not in `[2, p - 2]`.
    pub fn agree<R>(&self, peer: &[u8], kdf: impl FnOnce(&[u8]) -> R) -> Result<R, Unspecified> {
        scrubbed::<{ stack::RSA_KEY }, _>(|| {
            let _dit = crate::platform::dit::enable();
            let mut z = [0; MAX_LEN];
            let result = self
                .power(
                    Some(peer),
                    z.get_mut(..self.group.len()).unwrap_or_default(),
                )
                .map(|()| kdf(z.get(..self.group.len()).unwrap_or_default()));
            z.zeroize();
            result
        })
    }

    /// `base^x mod p` into `out`, for a public `base` in `[2, p - 2]`, or the
    /// generator if `None`.
    fn power(&self, base: Option<&[u8]>, out: &mut [u8]) -> Result<(), Unspecified> {
        let x = self.x.get(..self.len).ok_or(Unspecified)?;
        match self.group.len() {
            256 => power::<32>(self.group, base, x, out),
            384 => power::<48>(self.group, base, x, out),
            512 => power::<64>(self.group, base, x, out),
            768 => power::<96>(self.group, base, x, out),
            _ => power::<128>(self.group, base, x, out),
        }
    }
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateKey")
            .field("group", self.group)
            .finish_non_exhaustive()
    }
}

/// `g^x mod p`.
#[derive(Clone)]
pub struct PublicKey {
    group: &'static Group,
    bytes: ArrayBuf<MAX_LEN>,
}

impl PublicKey {
    /// The group this key is for.
    #[must_use]
    pub const fn group(&self) -> &'static Group {
        self.group
    }
}

impl AsRef<[u8]> for PublicKey {
    fn as_ref(&self) -> &[u8] {
        self.bytes.as_ref()
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicKey")
            .field("group", self.group)
            .field("bytes", &crate::platform::hex::Hex(self.as_ref()))
            .finish()
    }
}

/// The group's `p` as `L` limbs.
fn prime<const L: usize>(group: &Group) -> Result<ffc::Group<L>, Unspecified> {
    let bits = group.len().wrapping_mul(8);
    ffc::Group::new(group.p, bits, bits).ok_or(Unspecified)
}

/// Whether `1 <= x < (p - 1) / 2`.
fn in_range<const L: usize>(group: &Group, x: &[u8]) -> Choice {
    let Ok(p) = prime::<L>(group) else {
        return Choice::from_bit(0);
    };
    let mut q = p.p_minus_1();
    let mut carry = 0;
    for limb in q.iter_mut().rev() {
        let next = *limb << 63;
        *limb = *limb >> 1 | carry;
        carry = next;
    }
    let x = Zeroizing(words_from_be::<L>(x));
    let nonzero = Choice::is_zero(x.0.iter().fold(0, |acc, &w| acc | w)).bit() ^ 1;
    Choice::from_bit(nonzero & less_than(&x.0, &q).bit())
}

/// `base^x mod p` into `out`, `p`'s length, for a public `base` in
/// `[2, p - 2]`, or the generator 2 if `None`, and a secret `x` of public
/// length.
fn power<const L: usize>(
    group: &Group,
    base: Option<&[u8]>,
    x: &[u8],
    out: &mut [u8],
) -> Result<(), Unspecified> {
    let p = prime::<L>(group)?;
    let bits = x.len().wrapping_mul(8);
    let x = Zeroizing(words_from_be::<L>(x));
    let mut result = Zeroizing(match base {
        None => p.pow_of_two(&x.0, bits),
        Some(base) => {
            let base = p
                .element(base)
                .filter(|b| !p.is_trivial(b))
                .ok_or(Unspecified)?;
            p.pow(&base, &x.0, bits)
        }
    });
    p.write_be(&result.0, out);
    result.0.zeroize();
    Ok(())
}

#[cfg(test)]
mod tests;
