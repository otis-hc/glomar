//! Post-quantum signatures, as `aws-lc-rs` 1.x exposes them: ML-DSA
//! (FIPS 204), and SLH-DSA (FIPS 205), which `aws-lc-rs` lacks, through the
//! same types. Both are the pure variants, with an empty context string
//! unless signed and verified `_with_context`.

use super::{KeyPair, VerificationAlgorithm, sealed};
use crate::encoding::{
    AsDer, AsRawBytes, Pkcs8V1Der, PqdsaPrivateKeyRaw, PqdsaSeedRaw, PublicKeyX509Der,
};
use crate::error::{KeyRejected, Unspecified};
use crate::platform::array::copy;
use crate::platform::hex::Hex;
use crate::platform::stack::{self, scrubbed};
use crate::platform::zeroize::{Zeroize, Zeroizing};
use crate::{der, mldsa, pkcs8, slhdsa};
use core::fmt;

/// A post-quantum signature verification algorithm. As in `aws-lc-rs`,
/// [`UnparsedPublicKey`](super::UnparsedPublicKey) and
/// [`ParsedPublicKey`](super::ParsedPublicKey) take the raw key or its
/// X.509 `SubjectPublicKeyInfo` (RFC 9881, RFC 9909).
#[derive(Debug, PartialEq, Eq)]
pub struct PqdsaVerificationAlgorithm {
    id: Id,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Id {
    MlDsa(mldsa::ParameterSet),
    SlhDsa(slhdsa::ParameterSet),
}

impl Id {
    /// Whether the set fits its module's fixed buffers.
    const fn fits(self) -> bool {
        match self {
            Self::MlDsa(set) => set.fits(),
            Self::SlhDsa(set) => set.fits(),
        }
    }
}

/// A post-quantum signing algorithm.
#[derive(Debug, PartialEq, Eq)]
pub struct PqdsaSigningAlgorithm(&'static PqdsaVerificationAlgorithm);

impl PqdsaSigningAlgorithm {
    /// The length of a signature, in bytes.
    #[must_use]
    pub const fn signature_len(&self) -> usize {
        match self.0.id {
            Id::MlDsa(set) => set.sig_len(),
            Id::SlhDsa(set) => set.sig_len(),
        }
    }

    /// The length of a raw public key, in bytes.
    #[must_use]
    pub const fn public_key_len(&self) -> usize {
        self.0.public_key_len()
    }

    /// The length of the seed [`PqdsaKeyPair::from_seed`] takes: ML-DSA's
    /// `ξ`, or SLH-DSA's `SK.seed || SK.prf || PK.seed`.
    #[must_use]
    pub const fn seed_len(&self) -> usize {
        match self.0.id {
            Id::MlDsa(_) => mldsa::SEED_LEN,
            Id::SlhDsa(set) => set.seed_len(),
        }
    }

    const fn private_key_len(&self) -> usize {
        match self.0.id {
            Id::MlDsa(set) => set.sk_len(),
            Id::SlhDsa(set) => set.sk_len(),
        }
    }
}

macro_rules! algorithms {
    ($($(#[$doc:meta])* $verify:ident, $sign:ident, $id:expr;)+) => {$(
        $(#[$doc])*
        pub const $verify: PqdsaVerificationAlgorithm = PqdsaVerificationAlgorithm { id: $id };
        $(#[$doc])*
        pub const $sign: PqdsaSigningAlgorithm = PqdsaSigningAlgorithm(&$verify);

        // Keys and seeds are copied into buffers of these sizes.
        const _: () = assert!(
            $verify.id.fits()
                && $sign.public_key_len() <= MAX_PK_LEN
                && $sign.private_key_len() <= mldsa::MAX_SK_LEN
                && $sign.seed_len() <= MAX_SEED_LEN
        );
    )+};
}

algorithms! {
    /// ML-DSA-44 (FIPS 204): NIST security category 2.
    ML_DSA_44, ML_DSA_44_SIGNING, Id::MlDsa(mldsa::ParameterSet::MlDsa44);
    /// ML-DSA-65 (FIPS 204): NIST security category 3.
    ML_DSA_65, ML_DSA_65_SIGNING, Id::MlDsa(mldsa::ParameterSet::MlDsa65);
    /// ML-DSA-87 (FIPS 204): NIST security category 5.
    ML_DSA_87, ML_DSA_87_SIGNING, Id::MlDsa(mldsa::ParameterSet::MlDsa87);
    /// SLH-DSA-SHA2-128s (FIPS 205): category 1, small signatures. Not in
    /// `aws-lc-rs`.
    SLH_DSA_SHA2_128S, SLH_DSA_SHA2_128S_SIGNING, Id::SlhDsa(slhdsa::ParameterSet::Sha2_128s);
    /// SLH-DSA-SHA2-128f (FIPS 205): category 1, fast signing. Not in
    /// `aws-lc-rs`.
    SLH_DSA_SHA2_128F, SLH_DSA_SHA2_128F_SIGNING, Id::SlhDsa(slhdsa::ParameterSet::Sha2_128f);
    /// SLH-DSA-SHA2-192s (FIPS 205): category 3, small signatures. Not in
    /// `aws-lc-rs`.
    SLH_DSA_SHA2_192S, SLH_DSA_SHA2_192S_SIGNING, Id::SlhDsa(slhdsa::ParameterSet::Sha2_192s);
    /// SLH-DSA-SHA2-192f (FIPS 205): category 3, fast signing. Not in
    /// `aws-lc-rs`.
    SLH_DSA_SHA2_192F, SLH_DSA_SHA2_192F_SIGNING, Id::SlhDsa(slhdsa::ParameterSet::Sha2_192f);
    /// SLH-DSA-SHA2-256s (FIPS 205): category 5, small signatures. Not in
    /// `aws-lc-rs`.
    SLH_DSA_SHA2_256S, SLH_DSA_SHA2_256S_SIGNING, Id::SlhDsa(slhdsa::ParameterSet::Sha2_256s);
    /// SLH-DSA-SHA2-256f (FIPS 205): category 5, fast signing. Not in
    /// `aws-lc-rs`.
    SLH_DSA_SHA2_256F, SLH_DSA_SHA2_256F_SIGNING, Id::SlhDsa(slhdsa::ParameterSet::Sha2_256f);
    /// SLH-DSA-SHAKE-128s (FIPS 205): category 1, small signatures. Not in
    /// `aws-lc-rs`.
    SLH_DSA_SHAKE_128S, SLH_DSA_SHAKE_128S_SIGNING, Id::SlhDsa(slhdsa::ParameterSet::Shake128s);
    /// SLH-DSA-SHAKE-128f (FIPS 205): category 1, fast signing. Not in
    /// `aws-lc-rs`.
    SLH_DSA_SHAKE_128F, SLH_DSA_SHAKE_128F_SIGNING, Id::SlhDsa(slhdsa::ParameterSet::Shake128f);
    /// SLH-DSA-SHAKE-192s (FIPS 205): category 3, small signatures. Not in
    /// `aws-lc-rs`.
    SLH_DSA_SHAKE_192S, SLH_DSA_SHAKE_192S_SIGNING, Id::SlhDsa(slhdsa::ParameterSet::Shake192s);
    /// SLH-DSA-SHAKE-192f (FIPS 205): category 3, fast signing. Not in
    /// `aws-lc-rs`.
    SLH_DSA_SHAKE_192F, SLH_DSA_SHAKE_192F_SIGNING, Id::SlhDsa(slhdsa::ParameterSet::Shake192f);
    /// SLH-DSA-SHAKE-256s (FIPS 205): category 5, small signatures. Not in
    /// `aws-lc-rs`.
    SLH_DSA_SHAKE_256S, SLH_DSA_SHAKE_256S_SIGNING, Id::SlhDsa(slhdsa::ParameterSet::Shake256s);
    /// SLH-DSA-SHAKE-256f (FIPS 205): category 5, fast signing. Not in
    /// `aws-lc-rs`.
    SLH_DSA_SHAKE_256F, SLH_DSA_SHAKE_256F_SIGNING, Id::SlhDsa(slhdsa::ParameterSet::Shake256f);
}

impl PqdsaVerificationAlgorithm {
    const fn public_key_len(&self) -> usize {
        match self.id {
            Id::MlDsa(set) => set.pk_len(),
            Id::SlhDsa(set) => set.pk_len(),
        }
    }

    /// The `OBJECT IDENTIFIER`, encoded: `2.16.840.1.101.3.4.3.x` with
    /// `x` from RFC 9881 §2 (17 to 19) and RFC 9909 §3 (20 to 31).
    const fn oid(&self) -> &'static [u8] {
        use mldsa::ParameterSet as Ml;
        use slhdsa::ParameterSet as Slh;
        macro_rules! oid {
            ($last:literal) => {
                &[
                    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, $last,
                ]
            };
        }
        match self.id {
            Id::MlDsa(Ml::MlDsa44) => oid!(17),
            Id::MlDsa(Ml::MlDsa65) => oid!(18),
            Id::MlDsa(Ml::MlDsa87) => oid!(19),
            Id::SlhDsa(Slh::Sha2_128s) => oid!(20),
            Id::SlhDsa(Slh::Sha2_128f) => oid!(21),
            Id::SlhDsa(Slh::Sha2_192s) => oid!(22),
            Id::SlhDsa(Slh::Sha2_192f) => oid!(23),
            Id::SlhDsa(Slh::Sha2_256s) => oid!(24),
            Id::SlhDsa(Slh::Sha2_256f) => oid!(25),
            Id::SlhDsa(Slh::Shake128s) => oid!(26),
            Id::SlhDsa(Slh::Shake128f) => oid!(27),
            Id::SlhDsa(Slh::Shake192s) => oid!(28),
            Id::SlhDsa(Slh::Shake192f) => oid!(29),
            Id::SlhDsa(Slh::Shake256s) => oid!(30),
            Id::SlhDsa(Slh::Shake256f) => oid!(31),
        }
    }
}

impl VerificationAlgorithm for PqdsaVerificationAlgorithm {}

impl sealed::Sealed for PqdsaVerificationAlgorithm {
    /// The raw key, or its SPKI. Only the length is checked: every
    /// encoding of that length is a key.
    fn parse<'a>(&self, public_key: &'a [u8]) -> Result<&'a [u8], KeyRejected> {
        let len = self.public_key_len();
        let key = if public_key.len() == len {
            public_key
        } else {
            der::spki_key(public_key, self.spki_algorithm())?
        };
        if key.len() == len {
            Ok(key)
        } else {
            Err(KeyRejected::invalid_encoding())
        }
    }

    /// The OID, without parameters (RFC 9881 §2, RFC 9909 §3).
    fn spki_algorithm(&self) -> [&'static [u8]; 2] {
        [self.oid(), &[]]
    }

    /// `public_key` may also be an SPKI here, as in `aws-lc-rs`'s
    /// `UnparsedPublicKey`.
    fn verify(&self, public_key: &[u8], msg: &[u8], signature: &[u8]) -> bool {
        self.verify_ctx(public_key, msg, &[], signature)
    }
}

impl PqdsaVerificationAlgorithm {
    /// Verifies `signature` over `msg` under the context string `ctx`
    /// (FIPS 204 Algorithm 3, FIPS 205 Algorithm 24), as signed by
    /// [`PqdsaKeyPair::sign_with_context`]. An empty `ctx` is what
    /// [`UnparsedPublicKey::verify`](super::UnparsedPublicKey::verify)
    /// checks. `public_key` is the raw key or its SPKI. Not in `aws-lc-rs`.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] for an invalid signature, a malformed key, or a
    /// `ctx` longer than 255 bytes.
    ///
    /// # Example
    ///
    /// ```
    /// use glomar::signature::{KeyPair, PqdsaKeyPair, ML_DSA_65, ML_DSA_65_SIGNING};
    ///
    /// let key_pair = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING)?;
    /// let mut signature = vec![0; ML_DSA_65_SIGNING.signature_len()];
    /// key_pair.sign_with_context(b"message", b"my-protocol-v1", &mut signature)?;
    ///
    /// let public_key = key_pair.public_key().as_ref();
    /// ML_DSA_65.verify_with_context(public_key, b"message", b"my-protocol-v1", &signature)?;
    /// assert!(ML_DSA_65.verify_with_context(public_key, b"message", b"", &signature).is_err());
    /// # Ok::<(), glomar::error::Unspecified>(())
    /// ```
    pub fn verify_with_context(
        &self,
        public_key: &[u8],
        msg: &[u8],
        ctx: &[u8],
        signature: &[u8],
    ) -> Result<(), Unspecified> {
        if self.verify_ctx(public_key, msg, ctx, signature) {
            Ok(())
        } else {
            Err(Unspecified)
        }
    }

    fn verify_ctx(&self, public_key: &[u8], msg: &[u8], ctx: &[u8], signature: &[u8]) -> bool {
        let Ok(public_key) = sealed::Sealed::parse(self, public_key) else {
            return false;
        };
        match self.id {
            Id::MlDsa(set) => {
                let tr = mldsa::public_key_hash(public_key);
                mldsa::message_representative(&tr, ctx, msg)
                    .is_some_and(|mu| set.verify(public_key, &mu, signature))
            }
            Id::SlhDsa(set) => context_prefix(ctx)
                .is_some_and(|prefix| set.verify(public_key, &[&prefix, ctx, msg], signature)),
        }
    }
}

/// `toByte(0, 1) || toByte(|ctx|, 1)`: FIPS 205 Algorithm 22's prefix of a
/// pure signature's message. `None` if `ctx` is longer than 255 bytes.
fn context_prefix(ctx: &[u8]) -> Option<[u8; 2]> {
    u8::try_from(ctx.len()).ok().map(|len| [0, len])
}

const MAX_PK_LEN: usize = mldsa::MAX_PK_LEN;
const MAX_SEED_LEN: usize = slhdsa::MAX_SEED_LEN;

/// A post-quantum public key: the raw encoding, and its
/// `SubjectPublicKeyInfo` through [`AsDer`].
#[derive(Clone)]
pub struct PqdsaPublicKey {
    algorithm: &'static PqdsaVerificationAlgorithm,
    bytes: [u8; MAX_PK_LEN],
}

impl AsRef<[u8]> for PqdsaPublicKey {
    fn as_ref(&self) -> &[u8] {
        self.bytes
            .get(..self.algorithm.public_key_len())
            .unwrap_or_default()
    }
}

impl crate::encoding::sealed::Sealed for PqdsaPublicKey {}

impl AsDer<PublicKeyX509Der<'static>> for PqdsaPublicKey {
    fn as_der(&self) -> Result<PublicKeyX509Der<'static>, Unspecified> {
        PublicKeyX509Der::from_writer(|w| w.spki([self.algorithm.oid(), &[]], self.as_ref()))
    }
}

impl fmt::Debug for PqdsaPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("PqdsaPublicKey")
            .field(&Hex(self.as_ref()))
            .finish()
    }
}

/// A post-quantum key pair. Its secret half is wiped from memory on drop
/// (best effort).
///
/// # Example
///
/// ```
/// use glomar::encoding::AsDer;
/// use glomar::signature::{KeyPair, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_44, ML_DSA_44_SIGNING};
///
/// let key_pair = PqdsaKeyPair::generate(&ML_DSA_44_SIGNING)?;
/// let mut signature = [0; 2420];
/// let len = key_pair.sign(b"hello, world", &mut signature)?;
/// assert_eq!(len, ML_DSA_44_SIGNING.signature_len());
///
/// let spki = key_pair.public_key().as_der()?;
/// UnparsedPublicKey::new(&ML_DSA_44, spki.as_ref()).verify(b"hello, world", &signature)?;
/// # Ok::<(), Box<dyn core::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct PqdsaKeyPair {
    algorithm: &'static PqdsaSigningAlgorithm,
    /// ML-DSA's `skEncode` output, or SLH-DSA's `SK`.
    secret: Zeroizing<[u8; mldsa::MAX_SK_LEN]>,
    seed: Zeroizing<Option<[u8; MAX_SEED_LEN]>>,
    public_key: PqdsaPublicKey,
}

impl PqdsaKeyPair {
    /// Generates a key pair from the system random number generator.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the random number generator fails.
    pub fn generate(algorithm: &'static PqdsaSigningAlgorithm) -> Result<Self, Unspecified> {
        scrubbed::<{ stack::DSA_KEY }, _>(|| {
            let mut seed = [0; MAX_SEED_LEN];
            let seed = seed.get_mut(..algorithm.seed_len()).unwrap_or_default();
            let key_pair = crate::rand::fill(seed).map(|()| Self::expand(algorithm, seed));
            seed.zeroize();
            key_pair
        })
    }

    /// Parses a PKCS#8 v1 or v2 document. An ML-DSA key may hold the seed,
    /// the expanded key, or both, which must agree (RFC 9881 §6); an
    /// SLH-DSA key is FIPS 205's `SK` (RFC 9909 §6). A v2 document's public
    /// key must match.
    ///
    /// # Errors
    ///
    /// [`KeyRejected`] for malformed input, another algorithm, or
    /// inconsistent components.
    pub fn from_pkcs8(
        algorithm: &'static PqdsaSigningAlgorithm,
        pkcs8: &[u8],
    ) -> Result<Self, KeyRejected> {
        scrubbed::<{ stack::DSA_KEY }, _>(|| {
            let (private_key, public_key) = pkcs8::unwrap_pq(pkcs8, algorithm.0.oid())?;
            let key_pair = match algorithm.0.id {
                Id::MlDsa(_) => Self::from_ml_dsa_private_key(algorithm, private_key)?,
                Id::SlhDsa(_) => Self::from_raw_private_key(algorithm, private_key)?,
            };
            match public_key {
                Some(key) if key != key_pair.public_key.as_ref() => {
                    Err(KeyRejected::inconsistent_components())
                }
                _ => Ok(key_pair),
            }
        })
    }

    /// Builds a key pair from its expanded private key, as
    /// [`PqdsaPrivateKey::as_raw_bytes`] gives it. An ML-DSA key's public
    /// key is recomputed, and the key rejected unless its `t0` and `tr`
    /// match; an SLH-DSA key is rejected unless its `PK.root` is the one its
    /// seeds give, which takes as long as generating it.
    ///
    /// # Errors
    ///
    /// [`KeyRejected`] for the wrong length or an inconsistent key.
    pub fn from_raw_private_key(
        algorithm: &'static PqdsaSigningAlgorithm,
        raw_private_key: &[u8],
    ) -> Result<Self, KeyRejected> {
        scrubbed::<{ stack::DSA_KEY }, _>(|| {
            KeyRejected::check_len(raw_private_key.len(), algorithm.private_key_len())?;
            let mut key_pair = Self::empty(algorithm);
            key_pair
                .secret
                .iter_mut()
                .zip(raw_private_key)
                .for_each(|(s, &b)| *s = b);
            let consistent = match algorithm.0.id {
                Id::MlDsa(set) => {
                    let dit = crate::platform::dit::enable();
                    set.public_key(raw_private_key, key_pair.public_key.bytes_mut(), &dit)
                }
                Id::SlhDsa(set) => {
                    let pk = raw_private_key.get(set.pk_len()..).unwrap_or_default();
                    key_pair
                        .public_key
                        .bytes_mut()
                        .iter_mut()
                        .zip(pk)
                        .for_each(|(o, &b)| *o = b);
                    let seed = raw_private_key.get(..algorithm.seed_len());
                    let mut derived = Zeroizing([0; mldsa::MAX_SK_LEN]);
                    let derived = derived.get_mut(..algorithm.private_key_len());
                    let derived = derived.unwrap_or_default();
                    let dit = crate::platform::dit::enable();
                    set.keygen(seed.unwrap_or_default(), derived, &dit);
                    crate::platform::ct::bytes_equal(derived, raw_private_key).declassify()
                }
            };
            if consistent {
                Ok(key_pair)
            } else {
                Err(KeyRejected::inconsistent_components())
            }
        })
    }

    /// Builds a key pair deterministically from a [`seed_len`]-byte seed.
    ///
    /// [`seed_len`]: PqdsaSigningAlgorithm::seed_len
    ///
    /// # Errors
    ///
    /// [`KeyRejected`] if `seed` has the wrong length.
    pub fn from_seed(
        algorithm: &'static PqdsaSigningAlgorithm,
        seed: &[u8],
    ) -> Result<Self, KeyRejected> {
        scrubbed::<{ stack::DSA_KEY }, _>(|| {
            KeyRejected::check_len(seed.len(), algorithm.seed_len())?;
            Ok(Self::expand(algorithm, seed))
        })
    }

    /// The private key as a PKCS#8 v1 document: an ML-DSA key's seed
    /// (RFC 9881's `seed` form), or an SLH-DSA key's `SK`.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] for an ML-DSA key made from its expanded form, which
    /// has no seed, as in `aws-lc-rs`.
    pub fn to_pkcs8v1(&self) -> Result<pkcs8::Document, Unspecified> {
        scrubbed::<{ stack::SMALL_KEY }, _>(|| {
            let oid = self.algorithm.0.oid();
            match self.algorithm.0.id {
                Id::MlDsa(_) => {
                    let seed = self.seed.as_ref().ok_or(Unspecified)?;
                    let mut tagged = [0; 2 + mldsa::SEED_LEN];
                    let (tag, value) = tagged.split_at_mut(2);
                    tag.copy_from_slice(&[0x80, 0x20]);
                    value.iter_mut().zip(seed).for_each(|(v, &s)| *v = s);
                    let doc = pkcs8::v1_document([oid, &[]], &tagged);
                    tagged.zeroize();
                    doc
                }
                Id::SlhDsa(_) => pkcs8::v1_document([oid, &[]], self.secret()),
            }
        })
    }

    /// Signs `msg` into `signature`, which must hold at least
    /// [`signature_len`] bytes, and returns that length.
    ///
    /// ML-DSA signs hedged, with 32 fresh random bytes (FIPS 204 §3.4), and
    /// SLH-DSA randomized, with `n` (FIPS 205 §9.2), against fault and
    /// side-channel attacks on deterministic signing. If the system random
    /// number generator fails, the deterministic variant is used.
    ///
    /// [`signature_len`]: PqdsaSigningAlgorithm::signature_len
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `signature` is too short, or (with probability
    /// below `2^-256`) ML-DSA rejects every allowed attempt.
    pub fn sign(&self, msg: &[u8], signature: &mut [u8]) -> Result<usize, Unspecified> {
        self.sign_with_context(msg, &[], signature)
    }

    /// [`Self::sign`] under the context string `ctx`, of at most 255 bytes,
    /// which domain-separates signatures (FIPS 204 Algorithm 2, FIPS 205
    /// Algorithm 22): a signature verifies only under the same `ctx`, with
    /// [`PqdsaVerificationAlgorithm::verify_with_context`]. An empty `ctx` is
    /// [`Self::sign`]. Not in `aws-lc-rs`.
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
        if context_prefix(ctx).is_none() {
            return Err(Unspecified);
        }
        match self.algorithm.0.id {
            Id::MlDsa(_) => {
                scrubbed::<{ stack::DSA_SIGN }, _>(|| self.sign_hedged(msg, ctx, signature))
            }
            Id::SlhDsa(_) => {
                scrubbed::<{ stack::PQ_OP }, _>(|| self.sign_hedged(msg, ctx, signature))
            }
        }
    }

    fn sign_hedged(
        &self,
        msg: &[u8],
        ctx: &[u8],
        signature: &mut [u8],
    ) -> Result<usize, Unspecified> {
        let len = self.algorithm.signature_len();
        let out = signature.get_mut(..len).ok_or(Unspecified)?;
        let mut rnd = [0; 32];
        let rnd = match self.algorithm.0.id {
            Id::MlDsa(_) => &mut rnd[..],
            Id::SlhDsa(set) => rnd.get_mut(..set.n()).ok_or(Unspecified)?,
        };
        if crate::rand::fill(rnd).is_err() {
            // The deterministic variants: ML-DSA's `rnd` is zero, SLH-DSA's
            // `opt_rand` is `PK.seed`.
            rnd.fill(0);
            if let Id::SlhDsa(_) = self.algorithm.0.id {
                let pk_seed = self.public_key.as_ref().iter();
                rnd.iter_mut().zip(pk_seed).for_each(|(r, &s)| *r = s);
            }
        }
        let signed = self.sign_with(msg, ctx, rnd, out);
        rnd.zeroize();
        if signed { Ok(len) } else { Err(Unspecified) }
    }

    /// Signs `msg` under `ctx` into `out`, of [`signature_len`] bytes, with
    /// ML-DSA's 32-byte `rnd` or SLH-DSA's `n`-byte `addrnd`. `false`, with
    /// `out` zeroed, if ML-DSA rejects every allowed attempt or `ctx` is
    /// longer than 255 bytes.
    ///
    /// [`signature_len`]: PqdsaSigningAlgorithm::signature_len
    pub(crate) fn sign_with(&self, msg: &[u8], ctx: &[u8], rnd: &[u8], out: &mut [u8]) -> bool {
        let dit = crate::platform::dit::enable();
        let signed = match (self.algorithm.0.id, context_prefix(ctx)) {
            (_, None) => false,
            (Id::MlDsa(set), Some(_)) => rnd.first_chunk().is_some_and(|rnd| {
                let tr = mldsa::secret_key_hash(self.secret());
                mldsa::message_representative(tr, ctx, msg)
                    .is_some_and(|mu| set.sign(self.secret(), &mu, rnd, out, &dit))
            }),
            (Id::SlhDsa(set), Some(prefix)) => {
                set.sign(self.secret(), &[&prefix, ctx, msg], rnd, out, &dit);
                true
            }
        };
        if !signed {
            out.fill(0);
        }
        signed
    }

    /// The signing algorithm of this key pair.
    #[must_use]
    pub const fn algorithm(&self) -> &'static PqdsaSigningAlgorithm {
        self.algorithm
    }

    /// The private key, for serialization.
    #[must_use]
    pub const fn private_key(&self) -> PqdsaPrivateKey<'_> {
        PqdsaPrivateKey(self)
    }

    const fn empty(algorithm: &'static PqdsaSigningAlgorithm) -> Self {
        Self {
            algorithm,
            secret: Zeroizing([0; mldsa::MAX_SK_LEN]),
            seed: Zeroizing(None),
            public_key: PqdsaPublicKey {
                algorithm: algorithm.0,
                bytes: [0; MAX_PK_LEN],
            },
        }
    }

    /// Key generation from a seed of the right length.
    fn expand(algorithm: &'static PqdsaSigningAlgorithm, seed: &[u8]) -> Self {
        let dit = crate::platform::dit::enable();
        let mut key_pair = Self::empty(algorithm);
        let mut stored = [0; MAX_SEED_LEN];
        copy(&mut stored, seed);
        let len = algorithm.private_key_len();
        let secret = key_pair.secret.get_mut(..len).unwrap_or_default();
        match algorithm.0.id {
            Id::MlDsa(set) => {
                let xi = seed.first_chunk().unwrap_or(&[0; mldsa::SEED_LEN]);
                set.keygen(xi, key_pair.public_key.bytes_mut(), secret, &dit);
            }
            Id::SlhDsa(set) => {
                set.keygen(seed, secret, &dit);
                let pk = secret.get(set.pk_len()..).unwrap_or_default();
                key_pair
                    .public_key
                    .bytes_mut()
                    .iter_mut()
                    .zip(pk)
                    .for_each(|(o, &b)| *o = b);
            }
        }
        *key_pair.seed = Some(stored);
        stored.zeroize();
        key_pair
    }

    /// RFC 9881 §6's `ML-DSA-*-PrivateKey`: `seed [0]`, `expandedKey`, or
    /// `both`.
    fn from_ml_dsa_private_key(
        algorithm: &'static PqdsaSigningAlgorithm,
        private_key: &[u8],
    ) -> Result<Self, KeyRejected> {
        let bad = KeyRejected::invalid_encoding;
        let mut reader = der::Reader::new(private_key);
        let key_pair = if reader.peek(0x80) {
            Self::from_seed(algorithm, reader.read(0x80).ok_or_else(bad)?)?
        } else if reader.peek(der::OCTET_STRING) {
            Self::from_raw_private_key(algorithm, reader.read(der::OCTET_STRING).ok_or_else(bad)?)?
        } else {
            let mut both = der::Reader::new(reader.read(der::SEQUENCE).ok_or_else(bad)?);
            let seed = both.read(der::OCTET_STRING).ok_or_else(bad)?;
            let expanded = both.read(der::OCTET_STRING).ok_or_else(bad)?;
            if !both.is_empty() {
                return Err(bad());
            }
            let key_pair = Self::from_seed(algorithm, seed)?;
            if !crate::platform::ct::bytes_equal(key_pair.secret(), expanded).declassify() {
                return Err(KeyRejected::inconsistent_components());
            }
            key_pair
        };
        if reader.is_empty() {
            Ok(key_pair)
        } else {
            Err(bad())
        }
    }

    fn secret(&self) -> &[u8] {
        self.secret
            .get(..self.algorithm.private_key_len())
            .unwrap_or_default()
    }
}

impl PqdsaPublicKey {
    fn bytes_mut(&mut self) -> &mut [u8] {
        let len = self.algorithm.public_key_len();
        self.bytes.get_mut(..len).unwrap_or_default()
    }
}

impl KeyPair for PqdsaKeyPair {
    type PublicKey = PqdsaPublicKey;

    fn public_key(&self) -> &PqdsaPublicKey {
        &self.public_key
    }
}

impl fmt::Debug for PqdsaKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PqdsaKeyPair")
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

/// The private key of a [`PqdsaKeyPair`], for serialization.
pub struct PqdsaPrivateKey<'a>(&'a PqdsaKeyPair);

impl crate::encoding::sealed::Sealed for PqdsaPrivateKey<'_> {}

impl AsDer<Pkcs8V1Der<'static>> for PqdsaPrivateKey<'_> {
    /// As [`PqdsaKeyPair::to_pkcs8v1`].
    fn as_der(&self) -> Result<Pkcs8V1Der<'static>, Unspecified> {
        scrubbed::<{ stack::KEY }, _>(|| {
            let doc = self.0.to_pkcs8v1()?;
            Pkcs8V1Der::from_writer(|w| w.bytes(doc.as_ref()))
        })
    }
}

impl AsRawBytes<PqdsaPrivateKeyRaw<'static>> for PqdsaPrivateKey<'_> {
    /// The expanded private key, for [`PqdsaKeyPair::from_raw_private_key`].
    fn as_raw_bytes(&self) -> Result<PqdsaPrivateKeyRaw<'static>, Unspecified> {
        scrubbed::<{ stack::KEY }, _>(|| {
            PqdsaPrivateKeyRaw::from_writer(|w| w.bytes(self.0.secret()))
        })
    }
}

impl AsRawBytes<PqdsaSeedRaw<'static>> for PqdsaPrivateKey<'_> {
    /// The seed, for [`PqdsaKeyPair::from_seed`].
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the key pair was not built from its seed.
    fn as_raw_bytes(&self) -> Result<PqdsaSeedRaw<'static>, Unspecified> {
        scrubbed::<{ stack::SMALL_KEY }, _>(|| {
            let seed = self.0.seed.as_ref().ok_or(Unspecified)?;
            let seed = seed.get(..self.0.algorithm.seed_len()).unwrap_or_default();
            PqdsaSeedRaw::from_writer(|w| w.bytes(seed))
        })
    }
}

impl fmt::Debug for PqdsaPrivateKey<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("PqdsaPrivateKey")
            .field(&self.0.algorithm)
            .finish()
    }
}
