//! Key-encapsulation mechanisms, API-compatible with `aws_lc_rs::kem`:
//! ML-KEM-512, ML-KEM-768 and ML-KEM-1024 (FIPS 203).
//!
//! Keys, ciphertexts and shared secrets live in fixed-size buffers, so no
//! allocator is needed. Every key is checked as FIPS 203 §7 requires: an
//! encapsulation key's coefficients must be reduced mod `q`, and a
//! decapsulation key must carry `H(ek)` of its own `ek`. Decapsulation
//! rejects implicitly: a forged ciphertext gives a pseudorandom secret, not
//! an error.
//!
//! # Example
//!
//! ```
//! use tachyon_crypto::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
//!
//! // Alice generates a decapsulation key, and sends its encapsulation key.
//! let decapsulation_key = DecapsulationKey::generate(&ML_KEM_768)?;
//! let ek_bytes = decapsulation_key.encapsulation_key()?.key_bytes()?;
//!
//! // Bob encapsulates a secret to it, and sends the ciphertext back.
//! let encapsulation_key = EncapsulationKey::new(&ML_KEM_768, ek_bytes.as_ref())?;
//! let (ciphertext, bob_secret) = encapsulation_key.encapsulate()?;
//!
//! let alice_secret = decapsulation_key.decapsulate(Ciphertext::from(ciphertext.as_ref()))?;
//! assert_eq!(alice_secret.as_ref(), bob_secret.as_ref());
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```

pub use crate::encoding::{DecapsulationKeyBytes, EncapsulationKeyBytes};

use crate::error::{KeyRejected, Unspecified};
use crate::mlkem::{
    MAX_CT_LEN, MAX_DK_LEN, MAX_EK_LEN, ParameterSet, PublicKey, SHARED_SECRET_LEN,
};
use crate::platform::hex::Hex;
use crate::platform::zeroize::Zeroize;
use core::fmt;

/// ML-KEM-512 (FIPS 203): NIST security category 1.
pub const ML_KEM_512: Algorithm<AlgorithmId> = Algorithm {
    id: AlgorithmId::MlKem512,
    set: ParameterSet::MlKem512,
};

/// ML-KEM-768 (FIPS 203): NIST security category 3.
pub const ML_KEM_768: Algorithm<AlgorithmId> = Algorithm {
    id: AlgorithmId::MlKem768,
    set: ParameterSet::MlKem768,
};

/// ML-KEM-1024 (FIPS 203): NIST security category 5.
pub const ML_KEM_1024: Algorithm<AlgorithmId> = Algorithm {
    id: AlgorithmId::MlKem1024,
    set: ParameterSet::MlKem1024,
};

/// An identifier for a KEM algorithm. Sealed.
pub trait AlgorithmIdentifier:
    Copy + Clone + fmt::Debug + PartialEq + sealed::Sealed + 'static
{
}

/// Identifier for a KEM algorithm.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AlgorithmId {
    /// ML-KEM-512 (FIPS 203).
    MlKem512,
    /// ML-KEM-768 (FIPS 203).
    MlKem768,
    /// ML-KEM-1024 (FIPS 203).
    MlKem1024,
}

impl AlgorithmIdentifier for AlgorithmId {}

impl sealed::Sealed for AlgorithmId {}

/// A KEM algorithm.
#[derive(PartialEq, Eq)]
pub struct Algorithm<Id = AlgorithmId>
where
    Id: AlgorithmIdentifier,
{
    id: Id,
    set: ParameterSet,
}

impl<Id: AlgorithmIdentifier> Algorithm<Id> {
    /// The identifier of this algorithm.
    #[must_use]
    pub const fn id(&self) -> Id {
        self.id
    }
}

impl<Id: AlgorithmIdentifier> fmt::Debug for Algorithm<Id> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.id, f)
    }
}

/// A decapsulation (private) key. Wiped from memory on drop (best effort).
pub struct DecapsulationKey<Id = AlgorithmId>
where
    Id: AlgorithmIdentifier,
{
    algorithm: &'static Algorithm<Id>,
    dk: [u8; MAX_DK_LEN],
    /// The `ek` inside `dk`, expanded.
    public: PublicKey,
}

impl<Id: AlgorithmIdentifier> DecapsulationKey<Id> {
    /// Restores a key serialized with [`Self::key_bytes`]: FIPS 203's
    /// `dk`, which also holds the encapsulation key.
    ///
    /// # Errors
    ///
    /// [`KeyRejected`] if `bytes` has the wrong length, or fails FIPS 203
    /// §7.3's hash check (`aws-lc-rs` checks the length only).
    pub fn new(alg: &'static Algorithm<Id>, bytes: &[u8]) -> Result<Self, KeyRejected> {
        KeyRejected::check_len(bytes.len(), alg.set.dk_len())?;
        if !alg.set.check_dk(bytes) {
            return Err(KeyRejected::inconsistent_components());
        }
        let mut dk = [0; MAX_DK_LEN];
        dk.iter_mut().zip(bytes).for_each(|(d, &b)| *d = b);
        let ek = alg.set.ek_and_hash(bytes).map_or(&[][..], |(ek, _)| ek);
        let public = alg.set.public_key(ek);
        Ok(Self {
            algorithm: alg,
            dk,
            public,
        })
    }

    /// Generates a key from the system random number generator.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the random number generator fails.
    pub fn generate(alg: &'static Algorithm<Id>) -> Result<Self, Unspecified> {
        let mut seeds = [0; 64];
        let key = crate::rand::fill(&mut seeds).map(|()| {
            let (d, z) = seeds.split_at(32);
            let (d, z) = (d.first_chunk(), z.first_chunk());
            Self::from_seeds(alg, d.unwrap_or(&[0; 32]), z.unwrap_or(&[0; 32]))
        });
        seeds.zeroize();
        key
    }

    /// `ML-KEM.KeyGen_internal(d, z)` (FIPS 203 Algorithm 16).
    pub(crate) fn from_seeds(alg: &'static Algorithm<Id>, d: &[u8; 32], z: &[u8; 32]) -> Self {
        let _dit = crate::platform::dit::enable();
        let mut dk = [0; MAX_DK_LEN];
        let public = alg
            .set
            .keygen(d, z, dk.get_mut(..alg.set.dk_len()).unwrap_or_default());
        Self {
            algorithm: alg,
            dk,
            public,
        }
    }

    /// The algorithm of this key.
    #[must_use]
    pub const fn algorithm(&self) -> &'static Algorithm<Id> {
        self.algorithm
    }

    /// The key as FIPS 203's `dk`, for [`Self::new`].
    ///
    /// # Errors
    ///
    /// Never, in this implementation.
    pub fn key_bytes(&self) -> Result<DecapsulationKeyBytes<'static>, Unspecified> {
        DecapsulationKeyBytes::from_writer(|w| w.bytes(self.dk()))
    }

    /// The matching encapsulation key. Unlike in `aws-lc-rs`, this works for
    /// keys restored with [`Self::new`] too, as `dk` contains it.
    ///
    /// # Errors
    ///
    /// Never, in this implementation.
    pub fn encapsulation_key(&self) -> Result<EncapsulationKey<Id>, Unspecified> {
        let (ek, _) = self
            .algorithm
            .set
            .ek_and_hash(self.dk())
            .ok_or(Unspecified)?;
        let mut bytes = [0; MAX_EK_LEN];
        bytes.iter_mut().zip(ek).for_each(|(o, &b)| *o = b);
        Ok(EncapsulationKey {
            algorithm: self.algorithm,
            ek: bytes,
            public: self.public.clone(),
        })
    }

    /// Decapsulates `ciphertext`. A ciphertext of the right length always
    /// gives a secret: a forged one, a pseudorandom one (implicit
    /// rejection), so the protocol's next step fails instead.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `ciphertext` has the wrong length.
    #[allow(
        clippy::needless_pass_by_value,
        reason = "aws-lc-rs takes the ciphertext by value"
    )]
    pub fn decapsulate(&self, ciphertext: Ciphertext<'_>) -> Result<SharedSecret, Unspecified> {
        let c = ciphertext.as_ref();
        if c.len() != self.algorithm.set.ct_len() {
            return Err(Unspecified);
        }
        let _dit = crate::platform::dit::enable();
        Ok(SharedSecret(self.algorithm.set.decaps(
            self.dk(),
            &self.public,
            c,
        )))
    }

    fn dk(&self) -> &[u8] {
        self.dk
            .get(..self.algorithm.set.dk_len())
            .unwrap_or_default()
    }
}

impl<Id: AlgorithmIdentifier> Drop for DecapsulationKey<Id> {
    fn drop(&mut self) {
        self.dk.zeroize();
    }
}

impl<Id: AlgorithmIdentifier> fmt::Debug for DecapsulationKey<Id> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecapsulationKey")
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

/// An encapsulation (public) key.
pub struct EncapsulationKey<Id = AlgorithmId>
where
    Id: AlgorithmIdentifier,
{
    algorithm: &'static Algorithm<Id>,
    ek: [u8; MAX_EK_LEN],
    /// `ek` expanded.
    public: PublicKey,
}

impl<Id: AlgorithmIdentifier> EncapsulationKey<Id> {
    /// The algorithm of this key.
    #[must_use]
    pub const fn algorithm(&self) -> &'static Algorithm<Id> {
        self.algorithm
    }

    /// Encapsulates a fresh random secret to this key.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the random number generator fails.
    pub fn encapsulate(&self) -> Result<(Ciphertext<'static>, SharedSecret), Unspecified> {
        let mut m = [0; 32];
        crate::rand::fill(&mut m)?;
        let encapsulated = self.encapsulate_with(&m);
        m.zeroize();
        Ok(encapsulated)
    }

    /// `ML-KEM.Encaps_internal(ek, m)` (FIPS 203 Algorithm 17).
    pub(crate) fn encapsulate_with(&self, m: &[u8; 32]) -> (Ciphertext<'static>, SharedSecret) {
        let _dit = crate::platform::dit::enable();
        let mut bytes = [0; MAX_CT_LEN];
        let len = self.algorithm.set.ct_len();
        let secret =
            self.algorithm
                .set
                .encaps(&self.public, m, bytes.get_mut(..len).unwrap_or_default());
        (
            Ciphertext {
                borrowed: None,
                owned: bytes,
                len,
            },
            SharedSecret(secret),
        )
    }

    /// The key as FIPS 203's `ek`, for [`Self::new`].
    ///
    /// # Errors
    ///
    /// Never, in this implementation.
    pub fn key_bytes(&self) -> Result<EncapsulationKeyBytes<'static>, Unspecified> {
        EncapsulationKeyBytes::from_writer(|w| w.bytes(self.ek()))
    }

    /// Parses FIPS 203's `ek`.
    ///
    /// # Errors
    ///
    /// [`KeyRejected`] if `bytes` has the wrong length, or fails FIPS 203
    /// §7.2's modulus check.
    pub fn new(alg: &'static Algorithm<Id>, bytes: &[u8]) -> Result<Self, KeyRejected> {
        KeyRejected::check_len(bytes.len(), alg.set.ek_len())?;
        if !alg.set.check_ek(bytes) {
            return Err(KeyRejected::invalid_encoding());
        }
        let mut ek = [0; MAX_EK_LEN];
        ek.iter_mut().zip(bytes).for_each(|(o, &b)| *o = b);
        Ok(Self {
            algorithm: alg,
            ek,
            public: alg.set.public_key(bytes),
        })
    }

    fn ek(&self) -> &[u8] {
        self.ek
            .get(..self.algorithm.set.ek_len())
            .unwrap_or_default()
    }
}

impl<Id: AlgorithmIdentifier> fmt::Debug for EncapsulationKey<Id> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncapsulationKey")
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

/// A ciphertext: made by [`EncapsulationKey::encapsulate`], or borrowed
/// from received bytes for [`DecapsulationKey::decapsulate`].
pub struct Ciphertext<'a> {
    borrowed: Option<&'a [u8]>,
    owned: [u8; MAX_CT_LEN],
    len: usize,
}

impl AsRef<[u8]> for Ciphertext<'_> {
    fn as_ref(&self) -> &[u8] {
        self.borrowed
            .unwrap_or_else(|| self.owned.get(..self.len).unwrap_or_default())
    }
}

impl<'a> From<&'a [u8]> for Ciphertext<'a> {
    fn from(value: &'a [u8]) -> Self {
        Self {
            borrowed: Some(value),
            owned: [0; MAX_CT_LEN],
            len: 0,
        }
    }
}

impl fmt::Debug for Ciphertext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Ciphertext")
            .field(&Hex(self.as_ref()))
            .finish()
    }
}

/// The secret both sides of a KEM end up with. Wiped from memory on drop
/// (best effort).
pub struct SharedSecret([u8; SHARED_SECRET_LEN]);

impl AsRef<[u8]> for SharedSecret {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for SharedSecret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedSecret").finish_non_exhaustive()
    }
}

mod sealed {
    pub trait Sealed {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_serialization() {
        for alg in [&ML_KEM_512, &ML_KEM_768, &ML_KEM_1024] {
            let dk = DecapsulationKey::generate(alg).unwrap();
            let restored = DecapsulationKey::new(alg, dk.key_bytes().unwrap().as_ref()).unwrap();
            let ek_bytes = restored.encapsulation_key().unwrap().key_bytes().unwrap();
            let ek = EncapsulationKey::new(alg, ek_bytes.as_ref()).unwrap();
            let (ct, secret) = ek.encapsulate().unwrap();
            let decapsulated = dk.decapsulate(Ciphertext::from(ct.as_ref())).unwrap();
            assert_eq!(secret.as_ref(), decapsulated.as_ref());

            let mut forged = std::vec::Vec::from(ct.as_ref());
            let i = rand::random_range(0..forged.len());
            forged[i] ^= 1 << rand::random_range(0..8);
            let rejected = dk.decapsulate(Ciphertext::from(&forged[..])).unwrap();
            assert_ne!(secret.as_ref(), rejected.as_ref());
            assert!(dk.decapsulate(Ciphertext::from(&forged[1..])).is_err());
        }
    }

    #[test]
    fn rejects_bad_keys() {
        let dk = DecapsulationKey::generate(&ML_KEM_512).unwrap();
        let mut bytes = std::vec::Vec::from(dk.key_bytes().unwrap().as_ref());
        assert_eq!(
            DecapsulationKey::new(&ML_KEM_768, &bytes).unwrap_err(),
            KeyRejected::too_small()
        );
        // A bit of the embedded `ek` flips, so `H(ek)` no longer matches.
        bytes[800] ^= 1;
        assert!(DecapsulationKey::new(&ML_KEM_512, &bytes).is_err());

        // A 12-bit coefficient of `q` fails the modulus check.
        let mut ek = std::vec::Vec::from(
            dk.encapsulation_key()
                .unwrap()
                .key_bytes()
                .unwrap()
                .as_ref(),
        );
        ek[0] = 0x01;
        ek[1] = (ek[1] & 0xf0) | 0x0d;
        assert!(EncapsulationKey::new(&ML_KEM_512, &ek).is_err());
    }
}
