//! GOST R 34.10-2012 signatures (RFC 7091; ISO/IEC 14888-3:2018's
//! `ECRDSA`), over Streebog.

use super::sealed::Sealed;
use super::{KeyPair, PublicKey, Signature, VerificationAlgorithm};
use crate::digest::{self, Digest};
use crate::error::{KeyRejected, Unspecified};
use crate::field::MAX_LEN;
use crate::pkcs8;
use crate::platform::array::{ArrayBuf, copy};
use crate::platform::ct;
use crate::platform::dit::Guard;
use crate::platform::stack::{self, scrubbed};
use crate::platform::zeroize::{Zeroize, Zeroizing};
use crate::rand::SystemRandom;
use crate::weierstrass::MAX_POINT_LEN;
use crate::weierstrass::gost::CurveId;
use core::fmt;

/// GOST R 34.10-2012 on one curve, over the Streebog of its key's length.
///
/// Public keys are `X || Y`, each little-endian (RFC 9215 §4.3), and must be
/// of the group's prime order. Signatures are `s || r`, each big-endian, as
/// X.509 and CMS have them (RFC 9215 §3). TLS 1.3's (RFC 9367 §5.3), `r ||
/// s`, each little-endian, are the same bytes in reverse.
pub struct GostParameters {
    curve: CurveId,
    name: &'static str,
}

macro_rules! algorithms {
    ($($(#[$doc:meta])* $name:ident: $curve:ident;)+) => {
        $(
            $(#[$doc])*
            ///
            /// Not in `ring` or `aws-lc-rs`.
            pub static $name: GostParameters = GostParameters {
                curve: CurveId::$curve,
                name: stringify!($name),
            };
        )+
    };
}

algorithms! {
    /// GOST R 34.10-2012 with Streebog-256, TLS 1.3's `gostr34102012_256a`.
    ///
    /// Its curve is `id-tc26-gost-3410-2012-256-paramSetA` (RFC 7836 §A.2).
    GOST_GC256A: Gc256A;
    /// GOST R 34.10-2012 with Streebog-256, TLS 1.3's `gostr34102012_256b`.
    ///
    /// Its curve is `id-tc26-gost-3410-2012-256-paramSetB`, better known as
    /// `id-GostR3410-2001-CryptoPro-A-ParamSet` (RFC 4357 §11.4). Most
    /// certificates use this one.
    GOST_GC256B: Gc256B;
    /// GOST R 34.10-2012 with Streebog-256, TLS 1.3's `gostr34102012_256c`.
    ///
    /// Its curve is `id-tc26-gost-3410-2012-256-paramSetC`,
    /// `id-GostR3410-2001-CryptoPro-B-ParamSet`.
    GOST_GC256C: Gc256C;
    /// GOST R 34.10-2012 with Streebog-256, TLS 1.3's `gostr34102012_256d`.
    ///
    /// Its curve is `id-tc26-gost-3410-2012-256-paramSetD`,
    /// `id-GostR3410-2001-CryptoPro-C-ParamSet`.
    GOST_GC256D: Gc256D;
    /// GOST R 34.10-2012 with Streebog-512, TLS 1.3's `gostr34102012_512a`.
    ///
    /// Its curve is `id-tc26-gost-3410-12-512-paramSetA` (RFC 7836 §A.1).
    GOST_GC512A: Gc512A;
    /// GOST R 34.10-2012 with Streebog-512, TLS 1.3's `gostr34102012_512b`.
    ///
    /// Its curve is `id-tc26-gost-3410-12-512-paramSetB` (RFC 7836 §A.1).
    GOST_GC512B: Gc512B;
    /// GOST R 34.10-2012 with Streebog-512, TLS 1.3's `gostr34102012_512c`.
    ///
    /// Its curve is `id-tc26-gost-3410-2012-512-paramSetC` (RFC 7836 §A.2).
    GOST_GC512C: Gc512C;
}

impl fmt::Debug for GostParameters {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name)
    }
}

impl VerificationAlgorithm for GostParameters {}

impl Sealed for GostParameters {
    fn parse<'a>(&self, public_key: &'a [u8]) -> Result<&'a [u8], KeyRejected> {
        let key = if public_key.len() == self.curve.public_key_len() {
            public_key
        } else {
            self.curve.spki_key(public_key)?
        };
        if self.curve.is_public_key(key) {
            Ok(key)
        } else {
            Err(KeyRejected::invalid_component())
        }
    }

    fn spki_algorithm(&self) -> [&'static [u8]; 2] {
        self.curve.spki_algorithm()
    }

    fn spki_key_prefix(&self) -> &'static [u8] {
        self.curve.spki_key_prefix()
    }

    fn verify(&self, public_key: &[u8], msg: &[u8], signature: &[u8]) -> bool {
        self.verify_digest(
            public_key,
            &digest::digest(self.curve.digest(), msg),
            signature,
        )
    }

    fn verify_digest(&self, public_key: &[u8], digest: &Digest, signature: &[u8]) -> bool {
        self.curve.verify(public_key, digest, signature)
    }
}

/// A GOST R 34.10-2012 key pair.
///
/// Its private key is wiped from memory on drop (best effort). Not in `ring`
/// or `aws-lc-rs`. The same key serves
/// [`crate::agreement::PrivateKey`], though a key should do only one of the
/// two.
///
/// # Example
///
/// ```
/// use glomar::signature::{self, GostKeyPair, KeyPair, UnparsedPublicKey};
///
/// let key_pair = GostKeyPair::generate(&signature::GOST_GC256B)?;
/// let sig = key_pair.sign(b"hello")?;
/// UnparsedPublicKey::new(&signature::GOST_GC256B, key_pair.public_key().as_ref())
///     .verify(b"hello", sig.as_ref())?;
/// # Ok::<(), glomar::error::Unspecified>(())
/// ```
#[derive(Clone)]
pub struct GostKeyPair {
    algorithm: &'static GostParameters,
    /// Little-endian.
    private_key: Zeroizing<[u8; MAX_LEN]>,
    public_key: PublicKey,
}

impl GostKeyPair {
    /// Generates a key pair with the system random number generator.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the random number generator fails.
    pub fn generate(algorithm: &'static GostParameters) -> Result<Self, Unspecified> {
        scrubbed::<{ stack::KEY }, _>(|| {
            let dit = crate::platform::dit::enable();
            let mut private_key = Zeroizing([0; MAX_LEN]);
            algorithm
                .curve
                .generate(&SystemRandom::new(), &mut *private_key, &dit)?;
            let d = private_key
                .get(..algorithm.curve.len())
                .ok_or(Unspecified)?;
            Ok(Self::new(algorithm, d, &dit)?)
        })
    }

    /// A key pair from its private key, little-endian as GOST encodes it
    /// (RFC 9548 §5.1).
    ///
    /// # Errors
    ///
    /// [`KeyRejected`] if `private_key` has the wrong length or is not in
    /// `[1, q - 1]`.
    pub fn from_private_key(
        algorithm: &'static GostParameters,
        private_key: &[u8],
    ) -> Result<Self, KeyRejected> {
        scrubbed::<{ stack::KEY }, _>(|| {
            let dit = crate::platform::dit::enable();
            if private_key.len() != algorithm.curve.len() {
                return Err(KeyRejected::invalid_encoding());
            }
            Self::new(algorithm, private_key, &dit)
        })
    }

    /// Parses a PKCS#8 document (RFC 9548 §5): v1, or v2 with a public key,
    /// which must match.
    ///
    /// The private key may be masked. The curve may be named by either of
    /// its OIDs, TC 26's or `CryptoPro`'s.
    ///
    /// # Errors
    ///
    /// [`KeyRejected`] for malformed input, another curve, an invalid private
    /// key, or a mismatched public key.
    pub fn from_pkcs8(
        algorithm: &'static GostParameters,
        pkcs8: &[u8],
    ) -> Result<Self, KeyRejected> {
        scrubbed::<{ stack::KEY }, _>(|| {
            let dit = crate::platform::dit::enable();
            let (d, public_key) = algorithm.curve.pkcs8_key(pkcs8, &dit)?;
            let new = Self::new(algorithm, d.as_ref(), &dit)?;
            if public_key.is_some_and(|key| !ct::public_equal(key, new.public_key.as_ref())) {
                return Err(KeyRejected::inconsistent_components());
            }
            Ok(new)
        })
    }

    /// The key pair as a PKCS#8 v1 document (RFC 9548 §5.3), its key
    /// unmasked.
    ///
    /// # Errors
    ///
    /// Never, in this implementation.
    pub fn to_pkcs8(&self) -> Result<pkcs8::Document, Unspecified> {
        scrubbed::<{ stack::SMALL_KEY }, _>(|| {
            pkcs8::v1_document(self.algorithm.curve.spki_algorithm(), self.private_key())
        })
    }

    /// Signs `msg`.
    ///
    /// The nonce is hedged with fresh randomness, as ECDSA's is: if the
    /// system random number generator fails, it comes from the private key
    /// and `msg` alone, which is still safe.
    ///
    /// # Errors
    ///
    /// Never, in this implementation.
    pub fn sign(&self, msg: &[u8]) -> Result<Signature, Unspecified> {
        self.sign_digest(&digest::digest(self.algorithm.curve.digest(), msg))
    }

    /// Signs a precomputed digest, of [`digest::STREEBOG_256`] for the
    /// 256-bit curves and [`digest::STREEBOG_512`] for the 512-bit ones.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `digest` is of another algorithm.
    pub fn sign_digest(&self, digest: &Digest) -> Result<Signature, Unspecified> {
        let curve = self.algorithm.curve;
        if digest.algorithm() != curve.digest() {
            return Err(Unspecified);
        }
        scrubbed::<{ stack::PRIVATE_OP }, _>(|| {
            let dit = crate::platform::dit::enable();
            let mut z = [0; MAX_LEN];
            let hedge = z.get_mut(..curve.len()).ok_or(Unspecified)?;
            let hedge = crate::rand::fill(hedge).ok().map(|()| &*hedge);
            let signature = ArrayBuf::from_fn(|out| {
                curve.sign(self.private_key(), digest, hedge, out, &dit)?;
                Some(curve.public_key_len())
            });
            z.zeroize();
            signature.map(Signature).ok_or(Unspecified)
        })
    }

    fn private_key(&self) -> &[u8] {
        self.private_key
            .get(..self.algorithm.curve.len())
            .unwrap_or_default()
    }

    /// `d`, of the curve's length, if it is in range, with its public key.
    fn new(algorithm: &'static GostParameters, d: &[u8], dit: &Guard) -> Result<Self, KeyRejected> {
        let curve = algorithm.curve;
        if !curve.is_private_key(d, dit) {
            return Err(KeyRejected::invalid_component());
        }
        let mut private_key = Zeroizing([0; MAX_LEN]);
        copy(&mut *private_key, d);
        let mut public_key = [0; MAX_POINT_LEN];
        curve
            .public_key(d, &mut public_key, dit)
            .map_err(|_| KeyRejected::invalid_component())?;
        let public_key = public_key
            .get(..curve.public_key_len())
            .and_then(ArrayBuf::from_slice)
            .ok_or_else(KeyRejected::invalid_component)?;
        Ok(Self {
            algorithm,
            private_key,
            public_key: PublicKey::new(algorithm, public_key),
        })
    }
}

impl KeyPair for GostKeyPair {
    type PublicKey = PublicKey;

    fn public_key(&self) -> &PublicKey {
        &self.public_key
    }
}

impl fmt::Debug for GostKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GostKeyPair")
            .field("algorithm", self.algorithm)
            .field("public_key", &self.public_key)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
