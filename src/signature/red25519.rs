//! Red25519 key pairs: I2P's `RedDSA_SHA512_Ed25519`, signature type 11.

use super::{ED25519, KeyPair, PublicKey, Signature};
use crate::curve25519::red25519::{self, Secret};
use crate::encoding::Curve25519SeedBin;
use crate::error::{KeyRejected, Unspecified};
use crate::platform::array::ArrayBuf;
use crate::platform::stack::{self, scrubbed};
use crate::platform::zeroize::Zeroize;
use core::fmt;

/// A Red25519 key pair: I2P's `RedDSA_SHA512_Ed25519`, signature type 11.
///
/// For encrypted `LeaseSet2`s and the destinations behind them. Not in
/// `ring` or `aws-lc-rs`. Its secret half is wiped from memory on drop (best
/// effort).
///
/// The private key is a 32-byte little-endian scalar mod L, not a seed.
/// Signatures are Ed25519 ones with a random nonce, so [`ED25519`] verifies
/// them, and public keys are Ed25519 keys. [`Self::blind`] and
/// [`Self::blind_public_key`] re-randomise a key pair by a secret `alpha` so
/// that both sides reach the same blinded key.
///
/// I2P's encrypted `LeaseSet2` specification defines this scheme, and its
/// routers implement it. The separate "Red25519" page instead hashes with a
/// `"I2P_Red25519H(x)"` prefix and the message length; its signatures do not
/// verify here, or under I2P.
///
/// # Example
///
/// ```
/// use glomar::signature::{self, KeyPair, Red25519KeyPair};
///
/// let key_pair = Red25519KeyPair::generate()?;
/// let alpha = [0x5a; 64]; // GENERATE_ALPHA(destination, date, secret)
/// let blinded = key_pair.blind(&alpha)?;
///
/// let sig = blinded.sign(b"encrypted LeaseSet2");
/// let public_key = Red25519KeyPair::blind_public_key(key_pair.public_key().as_ref(), &alpha)?;
/// assert_eq!(public_key.as_ref(), blinded.public_key().as_ref());
/// signature::UnparsedPublicKey::new(&signature::ED25519, public_key.as_ref())
///     .verify(b"encrypted LeaseSet2", sig.as_ref())?;
/// # Ok::<(), Box<dyn core::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct Red25519KeyPair {
    secret: Secret,
    public_bytes: [u8; 32],
    public_key: PublicKey,
}

impl Red25519KeyPair {
    /// Generates a key pair from 64 bytes of the system random number
    /// generator, reduced mod L (`GENERATE_PRIVATE`).
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the random number generator fails.
    pub fn generate() -> Result<Self, Unspecified> {
        scrubbed::<{ stack::SMALL_KEY }, _>(|| {
            let dit = crate::platform::dit::enable();
            let mut wide = [0; 64];
            let secret = crate::rand::fill(&mut wide)
                .ok()
                .and_then(|()| Secret::from_wide(&wide, &dit));
            wide.zeroize();
            secret.map(Self::new).ok_or(Unspecified)
        })
    }

    /// A key pair from its 32-byte little-endian private scalar, reduced mod
    /// L.
    ///
    /// # Errors
    ///
    /// [`KeyRejected`] if `private_key` is not 32 bytes, or is 0 mod L.
    pub fn from_private_key(private_key: &[u8]) -> Result<Self, KeyRejected> {
        scrubbed::<{ stack::SMALL_KEY }, _>(|| {
            let dit = crate::platform::dit::enable();
            let bytes =
                <&[u8; 32]>::try_from(private_key).map_err(|_| KeyRejected::invalid_encoding())?;
            Secret::from_bytes(bytes, &dit)
                .map(Self::new)
                .ok_or_else(KeyRejected::invalid_component)
        })
    }

    /// The key pair of an Ed25519 seed (`CONVERT_ED25519_PRIVATE`), for
    /// blinding an Ed25519 destination (signature type 7). The public key is
    /// the Ed25519 one.
    ///
    /// # Errors
    ///
    /// [`KeyRejected`] if `seed` is not 32 bytes.
    pub fn from_ed25519_seed(seed: &[u8]) -> Result<Self, KeyRejected> {
        scrubbed::<{ stack::SMALL_KEY }, _>(|| {
            let dit = crate::platform::dit::enable();
            let seed = <&[u8; 32]>::try_from(seed).map_err(|_| KeyRejected::invalid_encoding())?;
            Ok(Self::new(Secret::from_ed25519_seed(seed, &dit)))
        })
    }

    /// The 32-byte little-endian private scalar, reduced mod L, for
    /// [`Self::from_private_key`].
    ///
    /// # Errors
    ///
    /// Never, in this implementation.
    pub fn private_key_bytes(&self) -> Result<Curve25519SeedBin<'static>, Unspecified> {
        scrubbed::<{ stack::SMALL_KEY }, _>(|| {
            let mut bytes = self.secret.to_bytes();
            let out = Curve25519SeedBin::from_writer(|w| w.bytes(&bytes));
            bytes.zeroize();
            out
        })
    }

    /// The key pair blinded by `alpha` (`BLIND_PRIVKEY`): private key
    /// `a + alpha mod L`. `alpha` is the 64-byte seed of I2P's
    /// `GENERATE_ALPHA`, reduced mod L here.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the blinded key is 0 mod L.
    pub fn blind(&self, alpha: &[u8; 64]) -> Result<Self, Unspecified> {
        scrubbed::<{ stack::SMALL_KEY }, _>(|| {
            let dit = crate::platform::dit::enable();
            self.secret
                .blind(alpha, &dit)
                .map(Self::new)
                .ok_or(Unspecified)
        })
    }

    /// The public key blinded by `alpha` (`BLIND_PUBKEY`), `A + [alpha]B`:
    /// the public key of [`Self::blind`] with the same `alpha`.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `public_key` is not a canonical Ed25519 key, has
    /// small order, or blinds to the identity.
    pub fn blind_public_key(public_key: &[u8], alpha: &[u8; 64]) -> Result<PublicKey, Unspecified> {
        scrubbed::<{ stack::SMALL_KEY }, _>(|| {
            let dit = crate::platform::dit::enable();
            let public_key = <&[u8; 32]>::try_from(public_key).map_err(|_| Unspecified)?;
            red25519::blind_public_key(public_key, alpha, &dit)
                .map(|bytes| PublicKey::new(&ED25519, ArrayBuf::from_array(bytes)))
                .ok_or(Unspecified)
        })
    }

    /// Signs `msg` with a nonce from 80 fresh random bytes and the private
    /// key. If the system random number generator fails, the nonce comes
    /// from the private key alone, as in RFC 8032, which is still safe.
    #[must_use]
    pub fn sign(&self, msg: &[u8]) -> Signature {
        scrubbed::<{ stack::PRIVATE_OP }, _>(|| {
            let dit = crate::platform::dit::enable();
            let mut z = [0; 80];
            if crate::rand::fill(&mut z).is_err() {
                z.zeroize();
            }
            let bytes = self.secret.sign(&self.public_bytes, msg, &z, &dit);
            z.zeroize();
            Signature(ArrayBuf::from_array(bytes))
        })
    }

    fn new(secret: Secret) -> Self {
        let public_bytes = secret.public_key(&crate::platform::dit::enable());
        Self {
            secret,
            public_bytes,
            public_key: PublicKey::new(&ED25519, ArrayBuf::from_array(public_bytes)),
        }
    }
}

impl KeyPair for Red25519KeyPair {
    type PublicKey = PublicKey;

    fn public_key(&self) -> &PublicKey {
        &self.public_key
    }
}

impl fmt::Debug for Red25519KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Red25519KeyPair")
            .field("public_key", &self.public_key)
            .finish_non_exhaustive()
    }
}
