//! Key-encapsulation mechanisms. The API follows `aws_lc_rs::kem`.
//!
//! ML-KEM-512, ML-KEM-768 and ML-KEM-1024 (FIPS 203), and three hybrids of
//! ML-KEM with an elliptic curve: X-Wing (ML-KEM-768 and X25519,
//! draft-connolly-cfrg-xwing-kem-11), MLKEM768-P256 and MLKEM1024-P384
//! (draft-irtf-cfrg-concrete-hybrid-kems-03, whose MLKEM768-X25519 is
//! X-Wing). And the NTRU Prime round-3 KEMs, Streamlined NTRU Prime
//! (`sntrup653` to `sntrup1277`) and NTRU `LPRime` (`ntrulpr653` to
//! `ntrulpr1277`), which never fail to decrypt; `sntrup761` is the one
//! OpenSSH uses. And HQC-1, HQC-3 and HQC-5 (HQC specification v5.1, ahead
//! of FIPS 207), the code-based KEM NIST selected besides ML-KEM. And
//! `FrodoKEM` and `eFrodoKEM` (the `FrodoKEM` ISO proposal, 2023), on plain LWE,
//! whose 16- to 32-byte shared secret matches its security level.
//!
//! Keys, ciphertexts and shared secrets live in fixed-size buffers, so no
//! allocator is needed. Every key is checked as FIPS 203 §7 requires: an
//! encapsulation key's coefficients must be reduced mod `q`, and a
//! decapsulation key must carry `H(ek)` of its own `ek`; a NIST curve's
//! point must be on the curve. ML-KEM decapsulation rejects implicitly: a
//! forged ciphertext gives a pseudorandom secret, not an error.
//!
//! A decapsulation key can also be stored as the [`Algorithm::seed_len`]-byte
//! seed it expands from ([`DecapsulationKey::seed_bytes`],
//! [`DecapsulationKey::from_seed`]); [`DecapsulationKey::generate`] is
//! `from_seed` of a fresh random seed. Encapsulation randomness is never an
//! input: reusing it reveals the shared secret.
//!
//! # Example
//!
//! ```
//! use glomar::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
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

mod frodo;
mod hqc;
mod ml_kem;
mod ml_kem_ecdh;
mod ntru_prime;
mod scheme;
#[cfg(test)]
mod tests;
mod x_wing;

pub use crate::encoding::{
    DecapsulationKeyBytes, DecapsulationKeySeedBytes, EncapsulationKeyBytes,
};

use crate::der::Writer;
use crate::error::{KeyRejected, Unspecified};
use crate::frodo::ParameterSet as FrodoSet;
use crate::hqc::ParameterSet as HqcSet;
use crate::mlkem::{self, ParameterSet as MlKemSet};
use crate::ntruprime::{self, ParameterSet};
use crate::platform::hex::Hex;
use crate::platform::stack::{self, scrubbed};
use crate::platform::zeroize::{Zeroize, Zeroizing};
use core::fmt;
use frodo::Frodo;
use hqc::Hqc;
use ml_kem::MlKem;
use ml_kem_ecdh::MlKemEcdh;
use ntru_prime::NtruPrime;
use scheme::{AnyDecapsulationKey, AnyEncapsulationKey, Decapsulate, Encapsulate, Kem, Scheme};
use x_wing::XWing;

/// [`scrubbed`] as deep as `scheme`'s encapsulation and decapsulation go:
/// NTRU Prime's reach further than ML-KEM's and its hybrids', `FrodoKEM`'s
/// and HQC's further still.
fn op_scrubbed<R>(scheme: Scheme, f: impl FnOnce() -> R) -> R {
    match scheme {
        Scheme::MlKem(_) | Scheme::XWing(_) | Scheme::MlKemEcdh(_) => {
            scrubbed::<{ stack::ML_KEM_OP }, _>(f)
        }
        Scheme::NtruPrime(_) => scrubbed::<{ stack::PQ_OP }, _>(f),
        Scheme::Frodo(_) => scrubbed::<{ stack::FRODO }, _>(f),
        Scheme::Hqc(_) => scrubbed::<{ stack::HQC }, _>(f),
    }
}

/// [`scrubbed`] as deep as `scheme`'s key generation and loading go.
fn key_scrubbed<R>(scheme: Scheme, f: impl FnOnce() -> R) -> R {
    match scheme {
        Scheme::MlKem(_) | Scheme::XWing(_) | Scheme::MlKemEcdh(_) | Scheme::NtruPrime(_) => {
            scrubbed::<{ stack::KEM_KEY }, _>(f)
        }
        Scheme::Frodo(_) => scrubbed::<{ stack::FRODO }, _>(f),
        Scheme::Hqc(_) => scrubbed::<{ stack::HQC }, _>(f),
    }
}

/// The algorithms, one per line: each `pub const`, its [`AlgorithmId`]
/// variant, and its place in [`ALL`], from which the API's buffers are
/// sized.
macro_rules! algorithms {
    ($($(#[$doc:meta])* $name:ident: $id:ident($id_doc:literal) = $scheme:expr;)+) => {
        $(
            $(#[$doc])*
            pub const $name: Algorithm<AlgorithmId> = Algorithm {
                id: AlgorithmId::$id,
                scheme: $scheme,
            };
        )+

        /// Identifier for a KEM algorithm.
        #[non_exhaustive]
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum AlgorithmId {
            $(
                #[doc = $id_doc]
                $id,
            )+
        }

        /// Every algorithm, in declaration order.
        const ALL: [&Algorithm; [$(stringify!($name)),+].len()] = [$(&$name),+];
    };
}

algorithms! {
    /// ML-KEM-512 (FIPS 203): NIST security category 1.
    ML_KEM_512: MlKem512("ML-KEM-512 (FIPS 203).") = Scheme::MlKem(MlKem(MlKemSet::MlKem512));
    /// ML-KEM-768 (FIPS 203): NIST security category 3.
    ML_KEM_768: MlKem768("ML-KEM-768 (FIPS 203).") = Scheme::MlKem(MlKem(MlKemSet::MlKem768));
    /// ML-KEM-1024 (FIPS 203): NIST security category 5.
    ML_KEM_1024: MlKem1024("ML-KEM-1024 (FIPS 203).") =
        Scheme::MlKem(MlKem(MlKemSet::MlKem1024));
    /// X-Wing (draft-connolly-cfrg-xwing-kem-11): ML-KEM-768 and X25519,
    /// combined with SHA3-256, secure while either one holds.
    ///
    /// Its decapsulation key is its 32-byte seed, its encapsulation key 1216
    /// bytes, its ciphertext 1120. Not in `aws-lc-rs`.
    X_WING: XWing("X-Wing (draft-connolly-cfrg-xwing-kem-11).") = Scheme::XWing(XWing);
    /// MLKEM768-P256 (draft-irtf-cfrg-concrete-hybrid-kems-03): ML-KEM-768 and
    /// P-256, combined with SHA3-256 as X-Wing combines ML-KEM-768 and X25519.
    ///
    /// Its decapsulation key is its 32-byte seed, its encapsulation key 1249
    /// bytes, its ciphertext 1153. A ciphertext whose P-256 point is invalid
    /// fails to decapsulate (explicit rejection: the point is public). Not in
    /// `aws-lc-rs`.
    ML_KEM_768_P256: MlKem768P256("MLKEM768-P256 (draft-irtf-cfrg-concrete-hybrid-kems-03).") =
        Scheme::MlKemEcdh(MlKemEcdh::MlKem768P256);
    /// MLKEM1024-P384 (draft-irtf-cfrg-concrete-hybrid-kems-03): ML-KEM-1024
    /// and P-384, as [`ML_KEM_768_P256`].
    ///
    /// Its decapsulation key is its 32-byte seed, its encapsulation key and
    /// ciphertext 1665 bytes. Not in `aws-lc-rs`.
    ML_KEM_1024_P384: MlKem1024P384("MLKEM1024-P384 (draft-irtf-cfrg-concrete-hybrid-kems-03).") =
        Scheme::MlKemEcdh(MlKemEcdh::MlKem1024P384);
    /// `sntrup653`, Streamlined NTRU Prime (NTRU Prime round 3).
    ///
    /// Its encapsulation key is 994 bytes, its decapsulation key 1518, its
    /// ciphertext 897. Like every NTRU Prime set here: the decapsulation
    /// key is the submission's secret key, and the 32-byte seed of
    /// [`DecapsulationKey::from_seed`] is glomar's own (SHAKE256 in place
    /// of `randombytes`). Not in `aws-lc-rs`.
    SNTRUP_653: Sntrup653("sntrup653 (NTRU Prime round 3).") =
        Scheme::NtruPrime(NtruPrime(ParameterSet::Sntrup653));
    /// `sntrup761`, Streamlined NTRU Prime, as in OpenSSH's
    /// `sntrup761x25519-sha512`: keys of 1158 and 1763 bytes, ciphertext
    /// 1039. See [`SNTRUP_653`].
    SNTRUP_761: Sntrup761("sntrup761 (NTRU Prime round 3).") =
        Scheme::NtruPrime(NtruPrime(ParameterSet::Sntrup761));
    /// `sntrup857`: keys of 1322 and 1999 bytes, ciphertext 1184. See
    /// [`SNTRUP_653`].
    SNTRUP_857: Sntrup857("sntrup857 (NTRU Prime round 3).") =
        Scheme::NtruPrime(NtruPrime(ParameterSet::Sntrup857));
    /// `sntrup953`: keys of 1505 and 2254 bytes, ciphertext 1349. See
    /// [`SNTRUP_653`].
    SNTRUP_953: Sntrup953("sntrup953 (NTRU Prime round 3).") =
        Scheme::NtruPrime(NtruPrime(ParameterSet::Sntrup953));
    /// `sntrup1013`: keys of 1623 and 2417 bytes, ciphertext 1455. See
    /// [`SNTRUP_653`].
    SNTRUP_1013: Sntrup1013("sntrup1013 (NTRU Prime round 3).") =
        Scheme::NtruPrime(NtruPrime(ParameterSet::Sntrup1013));
    /// `sntrup1277`: keys of 2067 and 3059 bytes, ciphertext 1847. See
    /// [`SNTRUP_653`].
    SNTRUP_1277: Sntrup1277("sntrup1277 (NTRU Prime round 3).") =
        Scheme::NtruPrime(NtruPrime(ParameterSet::Sntrup1277));
    /// `ntrulpr653`, NTRU `LPRime` (NTRU Prime round 3): keys of 897 and
    /// 1125 bytes, ciphertext 1025. See [`SNTRUP_653`].
    NTRULPR_653: Ntrulpr653("ntrulpr653 (NTRU Prime round 3).") =
        Scheme::NtruPrime(NtruPrime(ParameterSet::Ntrulpr653));
    /// `ntrulpr761`: keys of 1039 and 1294 bytes, ciphertext 1167. See
    /// [`SNTRUP_653`].
    NTRULPR_761: Ntrulpr761("ntrulpr761 (NTRU Prime round 3).") =
        Scheme::NtruPrime(NtruPrime(ParameterSet::Ntrulpr761));
    /// `ntrulpr857`: keys of 1184 and 1463 bytes, ciphertext 1312. See
    /// [`SNTRUP_653`].
    NTRULPR_857: Ntrulpr857("ntrulpr857 (NTRU Prime round 3).") =
        Scheme::NtruPrime(NtruPrime(ParameterSet::Ntrulpr857));
    /// `ntrulpr953`: keys of 1349 and 1652 bytes, ciphertext 1477. See
    /// [`SNTRUP_653`].
    NTRULPR_953: Ntrulpr953("ntrulpr953 (NTRU Prime round 3).") =
        Scheme::NtruPrime(NtruPrime(ParameterSet::Ntrulpr953));
    /// `ntrulpr1013`: keys of 1455 and 1773 bytes, ciphertext 1583. See
    /// [`SNTRUP_653`].
    NTRULPR_1013: Ntrulpr1013("ntrulpr1013 (NTRU Prime round 3).") =
        Scheme::NtruPrime(NtruPrime(ParameterSet::Ntrulpr1013));
    /// `ntrulpr1277`: keys of 1847 and 2231 bytes, ciphertext 1975. See
    /// [`SNTRUP_653`].
    NTRULPR_1277: Ntrulpr1277("ntrulpr1277 (NTRU Prime round 3).") =
        Scheme::NtruPrime(NtruPrime(ParameterSet::Ntrulpr1277));
    /// HQC-1 (HQC specification v5.1, ahead of FIPS 207): NIST security
    /// category 1.
    ///
    /// Its encapsulation key is 2241 bytes, its ciphertext 4433. Like every
    /// HQC set here: the decapsulation key is the specification's 32-byte
    /// seed, which [`DecapsulationKey::new`] expands again; decapsulation
    /// rejects implicitly; and decryption fails with probability below
    /// `2^-128` (the specification's bound). Not in `aws-lc-rs`.
    HQC_1: Hqc1("HQC-1 (HQC v5.1).") = Scheme::Hqc(Hqc(HqcSet::Hqc1));
    /// HQC-3: NIST security category 3. Its encapsulation key is 4514
    /// bytes, its ciphertext 8978. See [`HQC_1`].
    HQC_3: Hqc3("HQC-3 (HQC v5.1).") = Scheme::Hqc(Hqc(HqcSet::Hqc3));
    /// HQC-5: NIST security category 5. Its encapsulation key is 7237
    /// bytes, its ciphertext 14421. See [`HQC_1`].
    HQC_5: Hqc5("HQC-5 (HQC v5.1).") = Scheme::Hqc(Hqc(HqcSet::Hqc5));
    /// FrodoKEM-640-AES (the `FrodoKEM` ISO proposal, 2023): NIST security
    /// category 1, `A` expanded with AES-128.
    ///
    /// Its encapsulation key is 9616 bytes, its ciphertext 9752, its
    /// shared secret 16. Like every `FrodoKEM` set here: the decapsulation
    /// key is a 32-byte seed of glomar's own, which SHAKE256 expands into
    /// the randomness the reference draws, so the reference's secret keys
    /// cannot be loaded; decapsulation rejects implicitly. Not in
    /// `aws-lc-rs`.
    FRODOKEM_640_AES: FrodoKem640Aes("FrodoKEM-640-AES.") =
        Scheme::Frodo(Frodo(FrodoSet::Frodo640Aes));
    /// FrodoKEM-640-SHAKE: as [`FRODOKEM_640_AES`], with `A` expanded with
    /// SHAKE128.
    FRODOKEM_640_SHAKE: FrodoKem640Shake("FrodoKEM-640-SHAKE.") =
        Scheme::Frodo(Frodo(FrodoSet::Frodo640Shake));
    /// FrodoKEM-976-AES: NIST security category 3. Its encapsulation key is
    /// 15632 bytes, its ciphertext 15792, its shared secret 24. See
    /// [`FRODOKEM_640_AES`].
    FRODOKEM_976_AES: FrodoKem976Aes("FrodoKEM-976-AES.") =
        Scheme::Frodo(Frodo(FrodoSet::Frodo976Aes));
    /// FrodoKEM-976-SHAKE: as [`FRODOKEM_976_AES`], with SHAKE128.
    FRODOKEM_976_SHAKE: FrodoKem976Shake("FrodoKEM-976-SHAKE.") =
        Scheme::Frodo(Frodo(FrodoSet::Frodo976Shake));
    /// FrodoKEM-1344-AES: NIST security category 5. Its encapsulation key
    /// is 21520 bytes, its ciphertext 21696, its shared secret 32. See
    /// [`FRODOKEM_640_AES`].
    FRODOKEM_1344_AES: FrodoKem1344Aes("FrodoKEM-1344-AES.") =
        Scheme::Frodo(Frodo(FrodoSet::Frodo1344Aes));
    /// FrodoKEM-1344-SHAKE: as [`FRODOKEM_1344_AES`], with SHAKE128.
    FRODOKEM_1344_SHAKE: FrodoKem1344Shake("FrodoKEM-1344-SHAKE.") =
        Scheme::Frodo(Frodo(FrodoSet::Frodo1344Shake));
    /// eFrodoKEM-640-AES: [`FRODOKEM_640_AES`] without the salt and with a
    /// shorter `seed_SE`, for keys that encapsulate a few times only. Its
    /// ciphertext is 9720 bytes.
    EFRODOKEM_640_AES: EFrodoKem640Aes("eFrodoKEM-640-AES.") =
        Scheme::Frodo(Frodo(FrodoSet::EFrodo640Aes));
    /// eFrodoKEM-640-SHAKE: see [`EFRODOKEM_640_AES`].
    EFRODOKEM_640_SHAKE: EFrodoKem640Shake("eFrodoKEM-640-SHAKE.") =
        Scheme::Frodo(Frodo(FrodoSet::EFrodo640Shake));
    /// eFrodoKEM-976-AES: see [`EFRODOKEM_640_AES`]. Its ciphertext is
    /// 15744 bytes.
    EFRODOKEM_976_AES: EFrodoKem976Aes("eFrodoKEM-976-AES.") =
        Scheme::Frodo(Frodo(FrodoSet::EFrodo976Aes));
    /// eFrodoKEM-976-SHAKE: see [`EFRODOKEM_976_AES`].
    EFRODOKEM_976_SHAKE: EFrodoKem976Shake("eFrodoKEM-976-SHAKE.") =
        Scheme::Frodo(Frodo(FrodoSet::EFrodo976Shake));
    /// eFrodoKEM-1344-AES: see [`EFRODOKEM_640_AES`]. Its ciphertext is
    /// 21632 bytes.
    EFRODOKEM_1344_AES: EFrodoKem1344Aes("eFrodoKEM-1344-AES.") =
        Scheme::Frodo(Frodo(FrodoSet::EFrodo1344Aes));
    /// eFrodoKEM-1344-SHAKE: see [`EFRODOKEM_1344_AES`].
    EFRODOKEM_1344_SHAKE: EFrodoKem1344Shake("eFrodoKEM-1344-SHAKE.") =
        Scheme::Frodo(Frodo(FrodoSet::EFrodo1344Shake));
}

/// The largest of [`ALL`]'s `Lengths::$len`.
macro_rules! max_len {
    ($len:ident) => {{
        let (mut max, mut rest): (usize, &[&Algorithm]) = (0, &ALL);
        while let [alg, more @ ..] = rest {
            if alg.scheme.lengths().$len > max {
                max = alg.scheme.lengths().$len;
            }
            rest = more;
        }
        max
    }};
}

pub(crate) const MAX_EK_LEN: usize = max_len!(ek);
pub(crate) const MAX_DK_LEN: usize = if mlkem::MAX_DK_LEN > ntruprime::MAX_SK_LEN {
    mlkem::MAX_DK_LEN
} else {
    ntruprime::MAX_SK_LEN
};
pub(crate) const MAX_SEED_LEN: usize = max_len!(seed);
pub(crate) const MAX_CT_LEN: usize = max_len!(ct);
const MAX_ENCAPSULATION_SEED_LEN: usize = max_len!(encapsulation_seed);

/// An identifier for a KEM algorithm. Sealed.
pub trait AlgorithmIdentifier:
    Copy + Clone + fmt::Debug + PartialEq + sealed::Sealed + 'static
{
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
    scheme: Scheme,
}

impl<Id: AlgorithmIdentifier> Algorithm<Id> {
    /// The identifier of this algorithm.
    #[must_use]
    pub const fn id(&self) -> Id {
        self.id
    }

    /// The length of the seed [`DecapsulationKey::from_seed`] takes:
    /// 64 bytes for ML-KEM's `d || z`, 32 for a hybrid's.
    #[must_use]
    pub const fn seed_len(&self) -> usize {
        self.scheme.lengths().seed
    }

    pub(crate) const fn ek_len(&self) -> usize {
        self.scheme.lengths().ek
    }

    pub(crate) const fn ct_len(&self) -> usize {
        self.scheme.lengths().ct
    }
}

impl<Id: AlgorithmIdentifier> fmt::Debug for Algorithm<Id> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.id, f)
    }
}

/// A decapsulation (private) key. Wiped from memory on drop (best effort).
///
/// Moving it copies it, and nothing wipes the old copy. Load a long-lived key
/// with [`crate::with_scrubbed_stack`], and do not move it afterwards.
pub struct DecapsulationKey<Id = AlgorithmId>
where
    Id: AlgorithmIdentifier,
{
    algorithm: &'static Algorithm<Id>,
    key: AnyDecapsulationKey,
}

impl<Id: AlgorithmIdentifier> DecapsulationKey<Id> {
    /// Restores a key serialized with [`Self::key_bytes`]: ML-KEM's `dk` or
    /// NTRU Prime's secret key, each of which also holds the encapsulation
    /// key, or any other algorithm's seed.
    ///
    /// # Errors
    ///
    /// [`KeyRejected`] if `bytes` has the wrong length, ML-KEM's fails FIPS
    /// 203 §7.3's hash check or §7.2's modulus check on its `ek`
    /// (`aws-lc-rs` checks the length only), or NTRU Prime's public key is
    /// not canonical or does not match its cached hash.
    pub fn new(alg: &'static Algorithm<Id>, bytes: &[u8]) -> Result<Self, KeyRejected> {
        key_scrubbed(alg.scheme, || {
            Self::build(alg, |key| {
                let dit = crate::platform::dit::enable();
                alg.scheme.decapsulation_key(bytes, &mut key.key, &dit)
            })
        })
    }

    /// Generates a key from the system random number generator: as
    /// [`Self::from_seed`], with a fresh seed.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the random number generator fails.
    pub fn generate(alg: &'static Algorithm<Id>) -> Result<Self, Unspecified> {
        key_scrubbed(alg.scheme, || {
            Self::build(alg, |key| {
                let mut buffer = [0; MAX_SEED_LEN];
                let seed = buffer.get_mut(..alg.seed_len()).ok_or(Unspecified)?;
                let filled = crate::rand::fill(seed).and_then(|()| Ok(key.fill(seed)?));
                buffer.zeroize();
                filled
            })
        })
    }

    /// Builds a key deterministically from a [`seed_len`]-byte seed:
    /// ML-KEM's `d || z`, for `ML-KEM.KeyGen_internal(d, z)` (FIPS 203
    /// Algorithm 16), or a hybrid's, which it expands with SHAKE256. The
    /// seed is the private key in its shortest form; [`Self::seed_bytes`]
    /// returns it.
    ///
    /// [`seed_len`]: Algorithm::seed_len
    ///
    /// # Errors
    ///
    /// [`KeyRejected`] if `seed` has the wrong length, or (with probability
    /// below `2^-128`) a NIST-curve hybrid rejects every scalar candidate.
    ///
    /// # Example
    ///
    /// ```
    /// use glomar::kem::{DecapsulationKey, X_WING};
    ///
    /// let key = DecapsulationKey::generate(&X_WING)?;
    /// let seed = key.seed_bytes()?;
    /// assert_eq!(seed.len(), X_WING.seed_len());
    ///
    /// let restored = DecapsulationKey::from_seed(&X_WING, &seed)?;
    /// assert_eq!(
    ///     restored.encapsulation_key()?.key_bytes()?.as_ref(),
    ///     key.encapsulation_key()?.key_bytes()?.as_ref(),
    /// );
    /// # Ok::<(), Box<dyn core::error::Error>>(())
    /// ```
    pub fn from_seed(alg: &'static Algorithm<Id>, seed: &[u8]) -> Result<Self, KeyRejected> {
        KeyRejected::check_len(seed.len(), alg.seed_len())?;
        key_scrubbed(alg.scheme, || Self::expand(alg, seed))
    }

    /// Key generation from a seed of the right length.
    pub(crate) fn expand(alg: &'static Algorithm<Id>, seed: &[u8]) -> Result<Self, KeyRejected> {
        Self::build(alg, |key| key.fill(seed))
    }

    /// A zeroed key of `alg` filled in by `fill`, built in the result it is
    /// returned in: each move of a key copies kilobytes, left on the stack.
    /// A failed key is dropped, so wiped.
    fn build<E>(
        alg: &'static Algorithm<Id>,
        fill: impl FnOnce(&mut Self) -> Result<(), E>,
    ) -> Result<Self, E> {
        let mut built = Ok(Self {
            algorithm: alg,
            key: alg.scheme.empty_key(),
        });
        if let Ok(key) = &mut built
            && let Err(err) = fill(key)
        {
            built = Err(err);
        }
        built
    }

    /// Key generation from `seed` into a key from [`Self::build`].
    fn fill(&mut self, seed: &[u8]) -> Result<(), KeyRejected> {
        let dit = crate::platform::dit::enable();
        self.algorithm.scheme.keygen(seed, &mut self.key, &dit)
    }

    /// The algorithm of this key.
    #[must_use]
    pub const fn algorithm(&self) -> &'static Algorithm<Id> {
        self.algorithm
    }

    /// The key as [`Self::new`] takes it: ML-KEM's `dk` (FIPS 203),
    /// NTRU Prime's secret key, or any other algorithm's seed.
    ///
    /// # Errors
    ///
    /// Never, in this implementation.
    pub fn key_bytes(&self) -> Result<DecapsulationKeyBytes<'static>, Unspecified> {
        // Up to 3.2 KB moved by value: two copies can share the frame.
        scrubbed::<{ stack::KEY }, _>(|| DecapsulationKeyBytes::from_writer(|w| self.key.encode(w)))
    }

    /// The seed, for [`Self::from_seed`]. Not in `aws-lc-rs`.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] for an ML-KEM or NTRU Prime key restored with
    /// [`Self::new`]: its serialized form does not contain the seed.
    pub fn seed_bytes(&self) -> Result<DecapsulationKeySeedBytes<'static>, Unspecified> {
        let seed = self.key.seed().ok_or(Unspecified)?;
        scrubbed::<{ stack::SMALL_KEY }, _>(|| {
            DecapsulationKeySeedBytes::from_writer(|w| w.bytes(seed))
        })
    }

    /// The encapsulation key's bytes into `out`, of the scheme's length,
    /// with no [`EncapsulationKey`], which is as large as the largest
    /// scheme's.
    pub(crate) fn write_encapsulation_key(&self, out: &mut [u8]) -> Result<(), Unspecified> {
        let len = out.len();
        let mut w = Writer::new(out);
        self.key.encode_public(&mut w);
        if w.finish() == Some(len) && len == self.algorithm.scheme.lengths().ek {
            Ok(())
        } else {
            Err(Unspecified)
        }
    }

    /// The matching encapsulation key. Unlike in `aws-lc-rs`, this works for
    /// keys restored with [`Self::new`] too, as `dk` contains it. `FrodoKEM`
    /// keeps only its seed, and reruns key generation here.
    ///
    /// # Errors
    ///
    /// Never, in this implementation.
    pub fn encapsulation_key(&self) -> Result<EncapsulationKey<Id>, Unspecified> {
        let derive = || EncapsulationKey {
            algorithm: self.algorithm,
            key: self.key.encapsulation_key(),
        };
        Ok(match self.algorithm.scheme {
            Scheme::Frodo(_) => scrubbed::<{ stack::FRODO }, _>(derive),
            _ => derive(),
        })
    }

    /// Decapsulates `ciphertext`. ML-KEM rejects implicitly: a forged
    /// ciphertext gives a pseudorandom secret, so the protocol's next step
    /// fails instead.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `ciphertext` has the wrong length, or its P-256 or
    /// P-384 point is invalid (explicit rejection, as that point is public).
    #[allow(
        clippy::needless_pass_by_value,
        reason = "aws-lc-rs takes the ciphertext by value"
    )]
    pub fn decapsulate(&self, ciphertext: Ciphertext<'_>) -> Result<SharedSecret, Unspecified> {
        let ct = ciphertext.as_ref();
        if ct.len() != self.algorithm.scheme.lengths().ct {
            return Err(Unspecified);
        }
        op_scrubbed(self.algorithm.scheme, || {
            let dit = crate::platform::dit::enable();
            self.key
                .decapsulate(ct, &dit)
                .map(|ss| SharedSecret::new(ss, self.algorithm.scheme))
        })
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
    key: AnyEncapsulationKey,
}

impl<Id: AlgorithmIdentifier> EncapsulationKey<Id> {
    /// Parses ML-KEM's `ek` (FIPS 203), or a hybrid's ML-KEM key followed by
    /// its X25519 key or uncompressed P-256 or P-384 point.
    ///
    /// # Errors
    ///
    /// [`KeyRejected`] if `bytes` has the wrong length, its ML-KEM key fails
    /// FIPS 203 §7.2's modulus check, or its point is not on its curve.
    pub fn new(alg: &'static Algorithm<Id>, bytes: &[u8]) -> Result<Self, KeyRejected> {
        Ok(Self {
            algorithm: alg,
            key: alg.scheme.encapsulation_key(bytes)?,
        })
    }

    /// The algorithm of this key.
    #[must_use]
    pub const fn algorithm(&self) -> &'static Algorithm<Id> {
        self.algorithm
    }

    /// The key as [`Self::new`] takes it.
    ///
    /// # Errors
    ///
    /// Never, in this implementation.
    pub fn key_bytes(&self) -> Result<EncapsulationKeyBytes<'static>, Unspecified> {
        EncapsulationKeyBytes::from_writer(|w| self.key.encode(w))
    }

    /// Encapsulates a fresh random secret to this key.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the random number generator fails, or (with
    /// probability below `2^-128`) a NIST-curve hybrid rejects every
    /// scalar candidate.
    #[expect(
        clippy::large_stack_arrays,
        reason = "no_std without alloc: FrodoKEM-1344's ciphertext is held inline"
    )]
    pub fn encapsulate(&self) -> Result<(Ciphertext<'static>, SharedSecret), Unspecified> {
        // The ciphertext is public, so it is written outside the wiped
        // stack, which HQC-5's would deepen for every scheme; the result is
        // built inside, so that no copy of the secret is left behind.
        let len = self.algorithm.scheme.lengths().ct;
        let mut bytes = [0; MAX_CT_LEN];
        op_scrubbed(self.algorithm.scheme, || {
            let secret = self.encapsulate_random(bytes.get_mut(..len).ok_or(Unspecified)?)?;
            Ok((Ciphertext(Storage::Owned { bytes, len }), secret))
        })
    }

    fn encapsulate_random(&self, ct: &mut [u8]) -> Result<SharedSecret, Unspecified> {
        let mut buffer = [0; MAX_ENCAPSULATION_SEED_LEN];
        let len = self.algorithm.scheme.lengths().encapsulation_seed;
        let seed = buffer.get_mut(..len).ok_or(Unspecified)?;
        let secret = crate::rand::fill(seed).and_then(|()| self.encapsulate_into(seed, ct));
        buffer.zeroize();
        secret
    }

    /// Encapsulation with the scheme's randomness: ML-KEM's `m`, for
    /// `ML-KEM.Encaps_internal(ek, m)` (FIPS 203 Algorithm 17), or a
    /// hybrid's `EncapsDerand` randomness. Never public: reusing it reveals
    /// the shared secret.
    #[cfg(any(test, fuzzing))]
    #[expect(
        clippy::large_stack_arrays,
        reason = "no_std without alloc: FrodoKEM-1344's ciphertext is held inline"
    )]
    pub(crate) fn encapsulate_with(
        &self,
        seed: &[u8],
    ) -> Result<(Ciphertext<'static>, SharedSecret), Unspecified> {
        let lengths = self.algorithm.scheme.lengths();
        if seed.len() != lengths.encapsulation_seed {
            return Err(Unspecified);
        }
        let len = lengths.ct;
        let mut bytes = [0; MAX_CT_LEN];
        let secret = self.encapsulate_into(seed, bytes.get_mut(..len).ok_or(Unspecified)?)?;
        Ok((Ciphertext(Storage::Owned { bytes, len }), secret))
    }

    /// `Self::encapsulate_with`, into `ct` of the scheme's length.
    fn encapsulate_into(&self, seed: &[u8], ct: &mut [u8]) -> Result<SharedSecret, Unspecified> {
        let dit = crate::platform::dit::enable();
        let secret = self.key.encapsulate(seed, ct, &dit)?;
        Ok(SharedSecret::new(secret, self.algorithm.scheme))
    }
}

impl<Id: AlgorithmIdentifier> fmt::Debug for EncapsulationKey<Id> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncapsulationKey")
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

/// Encapsulates a fresh random secret to `ek`, of `alg`, into `ct` of its
/// length: [`EncapsulationKey::new`] then [`EncapsulationKey::encapsulate`],
/// with no [`EncapsulationKey`], which is as large as the largest scheme's.
pub(crate) fn encapsulate_to(
    alg: &'static Algorithm,
    ek: &[u8],
    ct: &mut [u8],
) -> Result<SharedSecret, Unspecified> {
    let lengths = alg.scheme.lengths();
    if ct.len() != lengths.ct {
        return Err(Unspecified);
    }
    op_scrubbed(alg.scheme, || {
        let mut buffer = [0; MAX_ENCAPSULATION_SEED_LEN];
        let seed = buffer
            .get_mut(..lengths.encapsulation_seed)
            .ok_or(Unspecified)?;
        let secret = crate::rand::fill(seed).and_then(|()| {
            let dit = crate::platform::dit::enable();
            alg.scheme.encapsulate_to(ek, seed, ct, &dit)
        });
        buffer.zeroize();
        secret.map(|secret| SharedSecret::new(secret, alg.scheme))
    })
}

/// A ciphertext: made by [`EncapsulationKey::encapsulate`], or borrowed
/// from received bytes for [`DecapsulationKey::decapsulate`].
pub struct Ciphertext<'a>(Storage<'a>);

#[allow(
    clippy::large_enum_variant,
    reason = "no_std without alloc: an encapsulated ciphertext is held inline"
)]
enum Storage<'a> {
    Borrowed(&'a [u8]),
    Owned { bytes: [u8; MAX_CT_LEN], len: usize },
}

impl AsRef<[u8]> for Ciphertext<'_> {
    fn as_ref(&self) -> &[u8] {
        match &self.0 {
            Storage::Borrowed(bytes) => bytes,
            Storage::Owned { bytes, len } => bytes.get(..*len).unwrap_or_default(),
        }
    }
}

impl<'a> From<&'a [u8]> for Ciphertext<'a> {
    fn from(value: &'a [u8]) -> Self {
        Self(Storage::Borrowed(value))
    }
}

impl fmt::Debug for Ciphertext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Ciphertext")
            .field(&Hex(self.as_ref()))
            .finish()
    }
}

/// The secret both sides of a KEM end up with: 32 bytes, but 16 or 24 for
/// FrodoKEM-640 and -976. Wiped from memory on drop (best effort).
pub struct SharedSecret {
    bytes: Zeroizing<[u8; 32]>,
    len: usize,
}

impl SharedSecret {
    const fn new(bytes: [u8; 32], scheme: Scheme) -> Self {
        Self {
            bytes: Zeroizing(bytes),
            len: scheme.secret_len(),
        }
    }
}

impl AsRef<[u8]> for SharedSecret {
    fn as_ref(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or_default()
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
