//! UOV signatures: uov-Ip, uov-Is, uov-III and uov-V of the specification
//! v3.0, a candidate in NIST's third round of additional signatures, ahead
//! of any standard (see `crate::uov`). Not in `ring` or `aws-lc-rs`.
//!
//! This is the specification's `pkc+skc` variant: the public key is
//! `seed_pk || P3`, and the private key the 32-byte `seed_sk`. A public key
//! takes 46 to 447 KB and nothing here allocates, so the caller holds it:
//! key generation writes it to the caller's buffer, and a key pair keeps
//! only its seed.

use super::{VerificationAlgorithm, sealed};
use crate::encoding::{AsRawBytes, PqdsaSeedRaw};
use crate::error::{KeyRejected, Unspecified};
use crate::platform::cpu::UovTier;
use crate::platform::stack::{self, scrubbed};
use crate::platform::zeroize::{Zeroize, Zeroizing};
use crate::uov::{ParameterSet, SALT_LEN, SEED_LEN};
use core::fmt;

/// A UOV verification algorithm. The public key is the raw `pkc` key:
/// UOV has no X.509 encoding.
#[derive(Debug, PartialEq, Eq)]
pub struct UovVerificationAlgorithm {
    set: ParameterSet,
}

/// A UOV signing algorithm.
#[derive(Debug, PartialEq, Eq)]
pub struct UovSigningAlgorithm(&'static UovVerificationAlgorithm);

impl UovSigningAlgorithm {
    /// The length of a signature, in bytes.
    #[must_use]
    pub const fn signature_len(&self) -> usize {
        self.0.set.sig_len()
    }

    /// The length of a public key, in bytes.
    #[must_use]
    pub const fn public_key_len(&self) -> usize {
        self.0.set.pk_len()
    }

    /// The length of the seed [`UovKeyPair::from_seed`] takes: 32.
    #[must_use]
    pub const fn seed_len(&self) -> usize {
        SEED_LEN
    }
}

macro_rules! algorithms {
    ($($(#[$doc:meta])* $verify:ident, $sign:ident, $set:ident;)+) => {$(
        $(#[$doc])*
        pub const $verify: UovVerificationAlgorithm = UovVerificationAlgorithm {
            set: ParameterSet::$set,
        };
        $(#[$doc])*
        pub const $sign: UovSigningAlgorithm = UovSigningAlgorithm(&$verify);
    )+};
}

algorithms! {
    /// uov-Ip (UOV v3.0, NIST round 3): NIST security category 1, over
    /// GF(256). 135-byte signatures, 46,591-byte public keys.
    UOV_IP, UOV_IP_SIGNING, Ip;
    /// uov-Is (UOV v3.0, NIST round 3): NIST security category 1, over
    /// GF(16). 96-byte signatures, 66,576-byte public keys.
    UOV_IS, UOV_IS_SIGNING, Is;
    /// uov-III (UOV v3.0, NIST round 3): NIST security category 3.
    /// 209-byte signatures, 189,232-byte public keys.
    UOV_III, UOV_III_SIGNING, Three;
    /// uov-V (UOV v3.0, NIST round 3): NIST security category 5. 275-byte
    /// signatures, 446,992-byte public keys.
    UOV_V, UOV_V_SIGNING, Five;
}

impl VerificationAlgorithm for UovVerificationAlgorithm {}

impl sealed::Sealed for UovVerificationAlgorithm {
    /// The raw key: every encoding of the right length is a key.
    fn parse<'a>(&self, public_key: &'a [u8]) -> Result<&'a [u8], KeyRejected> {
        KeyRejected::check_len(public_key.len(), self.set.pk_len())?;
        Ok(public_key)
    }

    /// None: UOV has no object identifier, and no key fits a
    /// [`ParsedPublicKey`](super::ParsedPublicKey) anyway.
    fn spki_algorithm(&self) -> [&'static [u8]; 2] {
        [&[], &[]]
    }

    fn verify(&self, public_key: &[u8], msg: &[u8], signature: &[u8]) -> bool {
        self.set.verify(public_key, msg, signature, UovTier::get())
    }
}

/// A UOV key pair: its seed, wiped from memory on drop (best effort). Its
/// public key is too large to keep; [`Self::public_key`] recomputes it.
///
/// # Example
///
/// ```
/// use glomar::signature::{UnparsedPublicKey, UovKeyPair, UOV_IS, UOV_IS_SIGNING};
///
/// let mut public_key = vec![0; UOV_IS_SIGNING.public_key_len()];
/// let key_pair = UovKeyPair::generate(&UOV_IS_SIGNING, &mut public_key)?;
/// let mut signature = [0; 96];
/// key_pair.sign(b"hello, world", &mut signature)?;
///
/// UnparsedPublicKey::new(&UOV_IS, &public_key).verify(b"hello, world", &signature)?;
/// # Ok::<(), glomar::error::Unspecified>(())
/// ```
pub struct UovKeyPair {
    algorithm: &'static UovSigningAlgorithm,
    seed: Zeroizing<[u8; SEED_LEN]>,
}

impl UovKeyPair {
    /// Generates a key pair from the system random number generator and
    /// writes its public key to `public_key`, which must hold
    /// [`public_key_len`] bytes.
    ///
    /// [`public_key_len`]: UovSigningAlgorithm::public_key_len
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `public_key` is too short or the random number
    /// generator fails.
    pub fn generate(
        algorithm: &'static UovSigningAlgorithm,
        public_key: &mut [u8],
    ) -> Result<Self, Unspecified> {
        scrubbed::<{ stack::UOV }, _>(|| {
            let mut seed = [0; SEED_LEN];
            let key_pair = crate::rand::fill(&mut seed).map(|()| Self::new(algorithm, &seed));
            seed.zeroize();
            let key_pair = key_pair?;
            key_pair.write_public_key(public_key)?;
            Ok(key_pair)
        })
    }

    /// Builds a key pair from its 32-byte seed, `seed_sk`.
    ///
    /// # Errors
    ///
    /// [`KeyRejected`] if `seed` is not 32 bytes long.
    pub fn from_seed(
        algorithm: &'static UovSigningAlgorithm,
        seed: &[u8],
    ) -> Result<Self, KeyRejected> {
        scrubbed::<{ stack::SMALL_KEY }, _>(|| {
            let seed = seed
                .try_into()
                .map_err(|_| KeyRejected::invalid_encoding())?;
            Ok(Self::new(algorithm, seed))
        })
    }

    const fn new(algorithm: &'static UovSigningAlgorithm, seed: &[u8; SEED_LEN]) -> Self {
        Self {
            algorithm,
            seed: Zeroizing(*seed),
        }
    }

    /// Writes the public key to the first [`public_key_len`] bytes of
    /// `out`: as long as generating the key pair takes.
    ///
    /// [`public_key_len`]: UovSigningAlgorithm::public_key_len
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `out` is too short.
    pub fn public_key(&self, out: &mut [u8]) -> Result<(), Unspecified> {
        scrubbed::<{ stack::UOV }, _>(|| self.write_public_key(out))
    }

    fn write_public_key(&self, out: &mut [u8]) -> Result<(), Unspecified> {
        let _dit = crate::platform::dit::enable();
        let len = self.algorithm.public_key_len();
        let out = out.get_mut(..len).ok_or(Unspecified)?;
        self.algorithm.0.set.keygen(&self.seed, out, UovTier::get());
        Ok(())
    }

    /// Signs `msg` into `signature`, which must hold at least
    /// [`signature_len`] bytes, and returns that length. The salt is 16
    /// fresh random bytes; if the system random number generator fails, it
    /// is zero, which leaves signing deterministic rather than unsafe (the
    /// vinegar values hash the secret seed too).
    ///
    /// [`signature_len`]: UovSigningAlgorithm::signature_len
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `signature` is too short, or (with negligible
    /// probability) every vinegar vector gives a singular system.
    pub fn sign(&self, msg: &[u8], signature: &mut [u8]) -> Result<usize, Unspecified> {
        let mut salt = [0; SALT_LEN];
        if crate::rand::fill(&mut salt).is_err() {
            salt.fill(0);
        }
        self.sign_with(msg, &salt, signature)
    }

    /// [`Self::sign`] with a given salt.
    pub(crate) fn sign_with(
        &self,
        msg: &[u8],
        salt: &[u8; SALT_LEN],
        signature: &mut [u8],
    ) -> Result<usize, Unspecified> {
        let len = self.algorithm.signature_len();
        let out = signature.get_mut(..len).ok_or(Unspecified)?;
        let signed = scrubbed::<{ stack::UOV }, _>(|| {
            let _dit = crate::platform::dit::enable();
            let set = self.algorithm.0.set;
            set.sign(&self.seed, msg, salt, out, UovTier::get())
        });
        if signed { Ok(len) } else { Err(Unspecified) }
    }

    /// The signing algorithm of this key pair.
    #[must_use]
    pub const fn algorithm(&self) -> &'static UovSigningAlgorithm {
        self.algorithm
    }

    /// The private key, for serialization.
    #[must_use]
    pub const fn private_key(&self) -> UovPrivateKey<'_> {
        UovPrivateKey(self)
    }
}

impl fmt::Debug for UovKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UovKeyPair")
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

/// The private key of a [`UovKeyPair`], for serialization.
pub struct UovPrivateKey<'a>(&'a UovKeyPair);

impl crate::encoding::sealed::Sealed for UovPrivateKey<'_> {}

impl AsRawBytes<PqdsaSeedRaw<'static>> for UovPrivateKey<'_> {
    /// The seed, `seed_sk`, for [`UovKeyPair::from_seed`].
    fn as_raw_bytes(&self) -> Result<PqdsaSeedRaw<'static>, Unspecified> {
        scrubbed::<{ stack::SMALL_KEY }, _>(|| {
            PqdsaSeedRaw::from_writer(|w| w.bytes(&*self.0.seed))
        })
    }
}

impl fmt::Debug for UovPrivateKey<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("UovPrivateKey")
            .field(&self.0.algorithm)
            .finish()
    }
}
