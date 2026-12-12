//! Ed25519 key pairs held as expanded secret keys, with Tor's key blinding.

use super::{ED25519, KeyPair, PublicKey, Signature};
use crate::curve25519::ed25519::{ExpandedSecret, blind};
use crate::encoding::Ed25519ExpandedSecretBin;
use crate::error::{KeyRejected, Unspecified};
use crate::platform::array::ArrayBuf;
use crate::platform::stack::{self, scrubbed};
use crate::platform::zeroize::Zeroize;
use core::fmt;

/// An Ed25519 key pair held as its expanded secret key (scalar and nonce
/// prefix) rather than a seed, as Tor keeps onion service keys.
///
/// Blinded keys have no seed, so this is the only form they take.
/// [`Self::blind`] and [`Self::blind_public_key`] implement Tor's key
/// blinding (rend-spec-v3, "Key blinding"): for a blinding parameter `h`,
/// computed by the caller from the public key and time period, the private
/// scalar becomes `h·a` and the public key `[h]A`. Not in `ring` or
/// `aws-lc-rs`. The secret half is wiped from memory on drop (best effort).
///
/// Signatures are Ed25519 ones, so [`ED25519`] verifies them. Signing hedges
/// the nonce, as [`super::Ed25519KeyPair::sign`] does.
///
/// # Example
///
/// ```
/// use glomar::signature::{self, Ed25519ExpandedKeyPair, KeyPair};
///
/// let identity = Ed25519ExpandedKeyPair::generate()?;
/// let param = [0x5a; 32]; // SHA3-256(BLIND_STRING | A | s | B | N)
/// let blinded = identity.blind(&param);
///
/// let sig = blinded.sign(b"descriptor signing key certificate");
/// let public_key = Ed25519ExpandedKeyPair::blind_public_key(identity.public_key().as_ref(), &param)?;
/// assert_eq!(public_key.as_ref(), blinded.public_key().as_ref());
/// signature::UnparsedPublicKey::new(&signature::ED25519, public_key.as_ref())
///     .verify(b"descriptor signing key certificate", sig.as_ref())?;
/// # Ok::<(), Box<dyn core::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct Ed25519ExpandedKeyPair {
    secret: ExpandedSecret,
    public_bytes: [u8; 32],
    public_key: PublicKey,
}

impl Ed25519ExpandedKeyPair {
    /// Generates a key pair from a random 32-byte seed, expanded as RFC 8032
    /// §5.1.5 does.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the random number generator fails.
    pub fn generate() -> Result<Self, Unspecified> {
        scrubbed::<{ stack::SMALL_KEY }, _>(|| {
            let dit = crate::platform::dit::enable();
            let mut seed = [0; 32];
            let secret =
                crate::rand::fill(&mut seed).map(|()| ExpandedSecret::from_seed(&seed, &dit));
            seed.zeroize();
            secret.map(Self::new)
        })
    }

    /// A key pair from its 64-byte expanded secret key: the little-endian
    /// scalar, then the nonce prefix. The scalar need not be clamped or
    /// reduced, as Tor's are clamped and its blinded ones reduced.
    ///
    /// # Errors
    ///
    /// [`KeyRejected`] if `expanded_secret` is not 64 bytes, or its scalar is
    /// 0 mod L.
    pub fn from_expanded_secret(expanded_secret: &[u8]) -> Result<Self, KeyRejected> {
        scrubbed::<{ stack::SMALL_KEY }, _>(|| {
            let dit = crate::platform::dit::enable();
            let bytes = <&[u8; 64]>::try_from(expanded_secret)
                .map_err(|_| KeyRejected::invalid_encoding())?;
            ExpandedSecret::from_bytes(bytes, &dit)
                .map(Self::new)
                .ok_or_else(KeyRejected::invalid_component)
        })
    }

    /// The 64-byte expanded secret key for [`Self::from_expanded_secret`],
    /// with the scalar reduced mod L.
    ///
    /// # Errors
    ///
    /// Never, in this implementation.
    pub fn expanded_secret_bytes(&self) -> Result<Ed25519ExpandedSecretBin<'static>, Unspecified> {
        scrubbed::<{ stack::SMALL_KEY }, _>(|| {
            let mut bytes = self.secret.to_bytes();
            let out = Ed25519ExpandedSecretBin::from_writer(|w| w.bytes(&bytes));
            bytes.zeroize();
            out
        })
    }

    /// The key pair blinded by `param`, Tor's `h` before clamping: scalar
    /// `h·a mod L`, nonce prefix `SHA-512("Derive temporary signing key hash
    /// input" || prefix)[..32]`.
    #[must_use]
    pub fn blind(&self, param: &[u8; 32]) -> Self {
        scrubbed::<{ stack::SMALL_KEY }, _>(|| {
            let dit = crate::platform::dit::enable();
            Self::new(self.secret.blind(param, &dit))
        })
    }

    /// The public key blinded by `param`, `[h]A`: the public key of
    /// [`Self::blind`] with the same `param`. Variable time, as `public_key`
    /// and `param` are public in Tor.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `public_key` is not a canonical Ed25519 key, or has
    /// small order.
    pub fn blind_public_key(public_key: &[u8], param: &[u8; 32]) -> Result<PublicKey, Unspecified> {
        let dit = crate::platform::dit::enable();
        let public_key = <&[u8; 32]>::try_from(public_key).map_err(|_| Unspecified)?;
        blind::blind_public_key(public_key, param, &dit)
            .map(|bytes| PublicKey::new(&ED25519, ArrayBuf::from_array(bytes)))
            .ok_or(Unspecified)
    }

    /// Signs `msg`, hedging the nonce with 32 fresh random bytes. If the
    /// system random number generator fails, the nonce is RFC 8032's
    /// deterministic one.
    #[must_use]
    pub fn sign(&self, msg: &[u8]) -> Signature {
        scrubbed::<{ stack::PRIVATE_OP }, _>(|| {
            let dit = crate::platform::dit::enable();
            let public_key = &self.public_bytes;
            let mut z = [0; 32];
            let bytes = if crate::rand::fill(&mut z).is_ok() {
                self.secret.sign_hedged(public_key, msg, &z, &dit)
            } else {
                self.secret.sign(public_key, msg, &dit)
            };
            z.zeroize();
            Signature(ArrayBuf::from_array(bytes))
        })
    }

    fn new(secret: ExpandedSecret) -> Self {
        let public_bytes = secret.public_key(&crate::platform::dit::enable());
        Self {
            secret,
            public_bytes,
            public_key: PublicKey::new(&ED25519, ArrayBuf::from_array(public_bytes)),
        }
    }
}

impl KeyPair for Ed25519ExpandedKeyPair {
    type PublicKey = PublicKey;

    fn public_key(&self) -> &PublicKey {
        &self.public_key
    }
}

impl fmt::Debug for Ed25519ExpandedKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519ExpandedKeyPair")
            .field("public_key", &self.public_key)
            .finish_non_exhaustive()
    }
}
