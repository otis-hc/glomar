//! FN-DSA (Falcon) signatures: FN-DSA-512 and FN-DSA-1024 as Thomas
//! Pornin's `fn-dsa` 0.4 implements them, a "best guess" (2026-07-22) at
//! NIST's draft, ahead of FIPS 206 (see `crate::fndsa`). Not in `ring` or
//! `aws-lc-rs`.
//!
//! Keys and signatures are `fn-dsa`'s encodings; FIPS 206 may change keys,
//! signatures and verification alike. There is no object identifier yet,
//! so keys are raw.

use super::{KeyPair, VerificationAlgorithm, sealed};
use crate::encoding::{AsRawBytes, PqdsaPrivateKeyRaw};
use crate::error::{KeyRejected, Unspecified};
use crate::fndsa::{MAX_PK_LEN, MAX_SK_LEN, ParameterSet, RND_LEN, SEED_LEN};
use crate::platform::hex::Hex;
use crate::platform::stack::{self, scrubbed};
use crate::platform::zeroize::{Zeroize, Zeroizing};
use core::fmt;

/// An FN-DSA verification algorithm. The public key is the raw key.
#[derive(Debug, PartialEq, Eq)]
pub struct FnDsaVerificationAlgorithm {
    set: ParameterSet,
}

/// An FN-DSA signing algorithm.
#[derive(Debug, PartialEq, Eq)]
pub struct FnDsaSigningAlgorithm(&'static FnDsaVerificationAlgorithm);

impl FnDsaSigningAlgorithm {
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

    /// The length of a private key, in bytes.
    #[must_use]
    pub const fn private_key_len(&self) -> usize {
        self.0.set.sk_len()
    }

    /// The length of the seed [`FnDsaKeyPair::from_seed`] takes: 32.
    #[must_use]
    pub const fn seed_len(&self) -> usize {
        SEED_LEN
    }
}

macro_rules! algorithms {
    ($($(#[$doc:meta])* $verify:ident, $sign:ident, $set:ident;)+) => {$(
        $(#[$doc])*
        pub const $verify: FnDsaVerificationAlgorithm = FnDsaVerificationAlgorithm {
            set: ParameterSet::$set,
        };
        $(#[$doc])*
        pub const $sign: FnDsaSigningAlgorithm = FnDsaSigningAlgorithm(&$verify);
    )+};
}

algorithms! {
    /// FN-DSA-512 (`fn-dsa` 0.4, ahead of FIPS 206): NIST security
    /// category 1. 666-byte signatures, 897-byte public keys.
    FN_DSA_512, FN_DSA_512_SIGNING, FnDsa512;
    /// FN-DSA-1024 (`fn-dsa` 0.4, ahead of FIPS 206): NIST security
    /// category 5. 1,280-byte signatures, 1,793-byte public keys.
    FN_DSA_1024, FN_DSA_1024_SIGNING, FnDsa1024;
}

impl VerificationAlgorithm for FnDsaVerificationAlgorithm {}

impl sealed::Sealed for FnDsaVerificationAlgorithm {
    /// The raw key; its encoding is checked when verifying.
    fn parse<'a>(&self, public_key: &'a [u8]) -> Result<&'a [u8], KeyRejected> {
        KeyRejected::check_len(public_key.len(), self.set.pk_len())?;
        Ok(public_key)
    }

    /// None: FN-DSA has no object identifier yet.
    fn spki_algorithm(&self) -> [&'static [u8]; 2] {
        [&[], &[]]
    }

    fn verify(&self, public_key: &[u8], msg: &[u8], signature: &[u8]) -> bool {
        self.set.verify(public_key, &[], msg, signature)
    }
}

impl FnDsaVerificationAlgorithm {
    /// Verifies `signature` over `msg` under the context string `ctx`, as
    /// signed by [`FnDsaKeyPair::sign_with_context`]. An empty `ctx` is
    /// what [`UnparsedPublicKey::verify`](super::UnparsedPublicKey::verify)
    /// checks.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] for an invalid signature, a malformed key, or a
    /// `ctx` longer than 255 bytes.
    pub fn verify_with_context(
        &self,
        public_key: &[u8],
        msg: &[u8],
        ctx: &[u8],
        signature: &[u8],
    ) -> Result<(), Unspecified> {
        if self.set.verify(public_key, ctx, msg, signature) {
            Ok(())
        } else {
            Err(Unspecified)
        }
    }
}

/// An FN-DSA public key, raw.
#[derive(Clone)]
pub struct FnDsaPublicKey {
    algorithm: &'static FnDsaVerificationAlgorithm,
    bytes: [u8; MAX_PK_LEN],
}

impl AsRef<[u8]> for FnDsaPublicKey {
    fn as_ref(&self) -> &[u8] {
        self.bytes
            .get(..self.algorithm.set.pk_len())
            .unwrap_or_default()
    }
}

impl fmt::Debug for FnDsaPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("FnDsaPublicKey")
            .field(&Hex(self.as_ref()))
            .finish()
    }
}

/// An FN-DSA key pair. Its private key is wiped from memory on drop (best
/// effort). Key generation takes milliseconds, so a key pair keeps the
/// encoded private key rather than its seed.
///
/// # Example
///
/// ```
/// use glomar::signature::{FnDsaKeyPair, KeyPair, UnparsedPublicKey, FN_DSA_512, FN_DSA_512_SIGNING};
///
/// let key_pair = FnDsaKeyPair::generate(&FN_DSA_512_SIGNING)?;
/// let mut signature = [0; 666];
/// key_pair.sign(b"hello, world", &mut signature)?;
///
/// let public_key = key_pair.public_key().as_ref();
/// UnparsedPublicKey::new(&FN_DSA_512, public_key).verify(b"hello, world", &signature)?;
/// # Ok::<(), glomar::error::Unspecified>(())
/// ```
#[derive(Clone)]
pub struct FnDsaKeyPair {
    algorithm: &'static FnDsaSigningAlgorithm,
    private_key: Zeroizing<[u8; MAX_SK_LEN]>,
    public_key: FnDsaPublicKey,
}

impl FnDsaKeyPair {
    /// Generates a key pair from the system random number generator.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the random number generator fails.
    pub fn generate(algorithm: &'static FnDsaSigningAlgorithm) -> Result<Self, Unspecified> {
        scrubbed::<{ stack::FN_DSA }, _>(|| {
            let mut seed = [0; SEED_LEN];
            let key_pair = crate::rand::fill(&mut seed).map(|()| Self::expand(algorithm, &seed));
            seed.zeroize();
            key_pair
        })
    }

    /// Builds a key pair deterministically from a 32-byte seed, as
    /// `fn-dsa`'s key generation does from its random generator's first
    /// 32 bytes.
    ///
    /// # Errors
    ///
    /// [`KeyRejected`] if `seed` is not 32 bytes long.
    pub fn from_seed(
        algorithm: &'static FnDsaSigningAlgorithm,
        seed: &[u8],
    ) -> Result<Self, KeyRejected> {
        scrubbed::<{ stack::FN_DSA }, _>(|| {
            let seed = seed
                .try_into()
                .map_err(|_| KeyRejected::invalid_encoding())?;
            Ok(Self::expand(algorithm, seed))
        })
    }

    /// Runs in the caller's `scrubbed`: moving the pair out leaves copies.
    fn expand(algorithm: &'static FnDsaSigningAlgorithm, seed: &[u8; SEED_LEN]) -> Self {
        let _dit = crate::platform::dit::enable();
        let mut key_pair = Self::empty(algorithm);
        let set = algorithm.0.set;
        let sk = key_pair.private_key.get_mut(..set.sk_len());
        set.keygen(seed, sk.unwrap_or_default(), &mut key_pair.public_key.bytes);
        key_pair
    }

    /// Builds a key pair from its encoded private key, as
    /// [`FnDsaPrivateKey::as_raw_bytes`] gives it, recomputing `G` and the
    /// public key.
    ///
    /// # Errors
    ///
    /// [`KeyRejected`] for the wrong length, a malformed encoding, or a key
    /// whose parts disagree (`f` not invertible, `G` out of range, or a
    /// stored public key hash that is not the recomputed key's).
    pub fn from_private_key(
        algorithm: &'static FnDsaSigningAlgorithm,
        private_key: &[u8],
    ) -> Result<Self, KeyRejected> {
        KeyRejected::check_len(private_key.len(), algorithm.private_key_len())?;
        scrubbed::<{ stack::FN_DSA }, _>(|| {
            let _dit = crate::platform::dit::enable();
            let mut key_pair = Self::empty(algorithm);
            crate::platform::array::copy(key_pair.private_key.as_mut_slice(), private_key);
            let public_key = &mut key_pair.public_key.bytes;
            if algorithm.0.set.public_key(private_key, public_key) {
                Ok(key_pair)
            } else {
                Err(KeyRejected::inconsistent_components())
            }
        })
    }

    const fn empty(algorithm: &'static FnDsaSigningAlgorithm) -> Self {
        Self {
            algorithm,
            private_key: Zeroizing([0; MAX_SK_LEN]),
            public_key: FnDsaPublicKey {
                algorithm: algorithm.0,
                bytes: [0; MAX_PK_LEN],
            },
        }
    }

    /// Signs `msg` into `signature`, which must hold at least
    /// [`signature_len`] bytes, and returns that length. Signing is hedged:
    /// 40 fresh random bytes join the key and message in the signing seed;
    /// if the system random number generator fails they are zero, which
    /// leaves signing deterministic rather than unsafe.
    ///
    /// [`signature_len`]: FnDsaSigningAlgorithm::signature_len
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `signature` is too short, or (with probability
    /// below `2^-256`) every signing attempt fails.
    pub fn sign(&self, msg: &[u8], signature: &mut [u8]) -> Result<usize, Unspecified> {
        self.sign_with_context(msg, &[], signature)
    }

    /// [`Self::sign`] under the context string `ctx`, of at most 255 bytes,
    /// which domain-separates signatures: a signature verifies only under
    /// the same `ctx`, with
    /// [`FnDsaVerificationAlgorithm::verify_with_context`].
    ///
    /// # Errors
    ///
    /// As [`Self::sign`], and [`Unspecified`] if `ctx` is longer than 255
    /// bytes.
    pub fn sign_with_context(
        &self,
        msg: &[u8],
        ctx: &[u8],
        signature: &mut [u8],
    ) -> Result<usize, Unspecified> {
        let mut rnd = [0; RND_LEN];
        if crate::rand::fill(&mut rnd).is_err() {
            rnd.fill(0);
        }
        let signed = self.sign_with(msg, ctx, &rnd, signature);
        rnd.zeroize();
        signed
    }

    /// [`Self::sign_with_context`] with given randomness.
    pub(crate) fn sign_with(
        &self,
        msg: &[u8],
        ctx: &[u8],
        rnd: &[u8; RND_LEN],
        signature: &mut [u8],
    ) -> Result<usize, Unspecified> {
        let len = self.algorithm.signature_len();
        let out = signature.get_mut(..len).ok_or(Unspecified)?;
        let signed = scrubbed::<{ stack::FN_DSA }, _>(|| {
            let _dit = crate::platform::dit::enable();
            let set = self.algorithm.0.set;
            let sk = self.private_key.get(..set.sk_len()).unwrap_or_default();
            set.sign(sk, ctx, msg, rnd, out)
        });
        if signed { Ok(len) } else { Err(Unspecified) }
    }

    /// The signing algorithm of this key pair.
    #[must_use]
    pub const fn algorithm(&self) -> &'static FnDsaSigningAlgorithm {
        self.algorithm
    }

    /// The private key, for serialization.
    #[must_use]
    pub const fn private_key(&self) -> FnDsaPrivateKey<'_> {
        FnDsaPrivateKey(self)
    }
}

impl KeyPair for FnDsaKeyPair {
    type PublicKey = FnDsaPublicKey;

    fn public_key(&self) -> &Self::PublicKey {
        &self.public_key
    }
}

impl fmt::Debug for FnDsaKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FnDsaKeyPair")
            .field("algorithm", &self.algorithm)
            .field("public_key", &self.public_key)
            .finish_non_exhaustive()
    }
}

/// The private key of an [`FnDsaKeyPair`], for serialization.
pub struct FnDsaPrivateKey<'a>(&'a FnDsaKeyPair);

impl crate::encoding::sealed::Sealed for FnDsaPrivateKey<'_> {}

impl AsRawBytes<PqdsaPrivateKeyRaw<'static>> for FnDsaPrivateKey<'_> {
    /// `fn-dsa`'s encoding, `0x50 + logn || f || g || F || SHAKE256(pk)`,
    /// for [`FnDsaKeyPair::from_private_key`].
    fn as_raw_bytes(&self) -> Result<PqdsaPrivateKeyRaw<'static>, Unspecified> {
        let len = self.0.algorithm.private_key_len();
        let key = self.0.private_key.get(..len).ok_or(Unspecified)?;
        scrubbed::<{ stack::KEY }, _>(|| PqdsaPrivateKeyRaw::from_writer(|w| w.bytes(key)))
    }
}

impl fmt::Debug for FnDsaPrivateKey<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("FnDsaPrivateKey")
            .field(&self.0.algorithm)
            .finish()
    }
}
