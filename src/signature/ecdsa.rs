//! ECDSA (FIPS 186-5) key pairs and verification, in `ring`'s API and
//! `aws-lc-rs`'s algorithm names.

use super::{KeyPair, PublicKey, Signature, VerificationAlgorithm, sealed};
use crate::der::{self, Reader, Writer};
use crate::digest;
use crate::encoding::{AsBigEndian, AsDer, EcPrivateKeyBin, EcPrivateKeyRfc5915Der};
use crate::error::{KeyRejected, Unspecified};
use crate::field::{Field, MAX_LEN};
use crate::pkcs8;
use crate::platform::array::{ArrayBuf, copy};
use crate::platform::dit::Guard;
use crate::platform::stack::{self, scrubbed};
use crate::platform::zeroize::{Zeroize, Zeroizing};
use crate::rand::{SecureRandom, SystemRandom};
use crate::weierstrass::brainpool::{BrainpoolP256R1, BrainpoolP384R1, BrainpoolP512R1};
use crate::weierstrass::ecdsa::sign;
use crate::weierstrass::p256::P256;
use crate::weierstrass::p384::P384;
use crate::weierstrass::p521::P521;
use crate::weierstrass::secp256k1::Secp256k1;
use crate::weierstrass::{self, Affine, Curve, MAX_POINT_LEN, point_len};
use core::fmt;

#[derive(Clone, Copy, Debug)]
pub(super) enum CurveId {
    P256,
    P384,
    P521,
    P256K1,
    BrainpoolP256R1,
    BrainpoolP384R1,
    BrainpoolP512R1,
}

impl CurveId {
    pub(super) const fn oid(self) -> &'static [u8] {
        match self {
            Self::P256 => P256::OID,
            Self::P384 => P384::OID,
            Self::P521 => P521::OID,
            Self::P256K1 => Secp256k1::OID,
            Self::BrainpoolP256R1 => BrainpoolP256R1::OID,
            Self::BrainpoolP384R1 => BrainpoolP384R1::OID,
            Self::BrainpoolP512R1 => BrainpoolP512R1::OID,
        }
    }

    /// The length of private keys and of each of `r` and `s`.
    pub(super) const fn len(self) -> usize {
        match self {
            Self::P256 | Self::P256K1 | Self::BrainpoolP256R1 => 32,
            Self::P384 | Self::BrainpoolP384R1 => 48,
            Self::BrainpoolP512R1 => 64,
            Self::P521 => 66,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Format {
    /// `r || s`, each big-endian and as long as the curve's scalars
    /// (IEEE P1363).
    Fixed,
    /// `SEQUENCE { r INTEGER, s INTEGER }` in DER (RFC 3279 §2.2.3).
    Asn1,
}

/// An ECDSA verification algorithm: a curve, a hash and a signature format.
pub struct EcdsaVerificationAlgorithm {
    pub(super) curve: CurveId,
    digest: &'static digest::Algorithm,
    format: Format,
    name: &'static str,
}

impl fmt::Debug for EcdsaVerificationAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name)
    }
}

/// An ECDSA signing algorithm, and the matching verification algorithm,
/// which it dereferences to.
#[derive(Debug)]
pub struct EcdsaSigningAlgorithm(pub(super) &'static EcdsaVerificationAlgorithm);

impl core::ops::Deref for EcdsaSigningAlgorithm {
    type Target = EcdsaVerificationAlgorithm;

    fn deref(&self) -> &EcdsaVerificationAlgorithm {
        self.0
    }
}

macro_rules! algorithms {
    ($(
        $(#[$doc:meta])*
        $name:ident $(/ $signing:ident)?: $curve:ident, $digest:ident, $format:ident;
    )+) => {$(
        $(#[$doc])*
        pub static $name: EcdsaVerificationAlgorithm = EcdsaVerificationAlgorithm {
            curve: CurveId::$curve,
            digest: &digest::$digest,
            format: Format::$format,
            name: stringify!($name),
        };
        $(
            #[doc = concat!("Signing with [`", stringify!($name), "`].")]
            pub static $signing: EcdsaSigningAlgorithm = EcdsaSigningAlgorithm(&$name);
        )?
    )+};
}

algorithms! {
    /// ECDSA on P-256 with SHA-256, fixed-length signatures.
    ECDSA_P256_SHA256_FIXED / ECDSA_P256_SHA256_FIXED_SIGNING: P256, SHA256, Fixed;
    /// ECDSA on P-256 with SHA-256, ASN.1 DER signatures.
    ECDSA_P256_SHA256_ASN1 / ECDSA_P256_SHA256_ASN1_SIGNING: P256, SHA256, Asn1;
    /// ECDSA on P-256 with SHA-384, ASN.1 DER signatures. Verification only,
    /// as in `ring`.
    ECDSA_P256_SHA384_ASN1: P256, SHA384, Asn1;
    /// ECDSA on P-384 with SHA-256, ASN.1 DER signatures. Verification only,
    /// as in `ring`.
    ECDSA_P384_SHA256_ASN1: P384, SHA256, Asn1;
    /// ECDSA on P-384 with SHA-384, fixed-length signatures.
    ECDSA_P384_SHA384_FIXED / ECDSA_P384_SHA384_FIXED_SIGNING: P384, SHA384, Fixed;
    /// ECDSA on P-384 with SHA-384, ASN.1 DER signatures.
    ECDSA_P384_SHA384_ASN1 / ECDSA_P384_SHA384_ASN1_SIGNING: P384, SHA384, Asn1;
    /// ECDSA on P-521 with SHA-512, fixed-length signatures. Not in `ring`.
    ECDSA_P521_SHA512_FIXED / ECDSA_P521_SHA512_FIXED_SIGNING: P521, SHA512, Fixed;
    /// ECDSA on P-521 with SHA-512, ASN.1 DER signatures. Not in `ring`.
    ECDSA_P521_SHA512_ASN1 / ECDSA_P521_SHA512_ASN1_SIGNING: P521, SHA512, Asn1;
    /// ECDSA on secp256k1 with SHA-256, fixed-length signatures. Not in
    /// `ring`. High and low `s` are both accepted, as FIPS 186-5 and SEC 1
    /// define ECDSA (Bitcoin's low-`s` rule is a protocol's, not ECDSA's).
    ECDSA_P256K1_SHA256_FIXED / ECDSA_P256K1_SHA256_FIXED_SIGNING: P256K1, SHA256, Fixed;
    /// ECDSA on secp256k1 with SHA-256, ASN.1 DER signatures. Not in `ring`.
    ECDSA_P256K1_SHA256_ASN1 / ECDSA_P256K1_SHA256_ASN1_SIGNING: P256K1, SHA256, Asn1;

    // `aws-lc-rs`'s other pairings; none is in `ring`.
    /// ECDSA on P-256 with SHA-1, ASN.1 DER signatures. Verification of
    /// legacy signatures only.
    ECDSA_P256_SHA1_ASN1: P256, SHA1_FOR_LEGACY_USE_ONLY, Asn1;
    /// ECDSA on P-256 with SHA-512, ASN.1 DER signatures. Verification only.
    ECDSA_P256_SHA512_ASN1: P256, SHA512, Asn1;
    /// ECDSA on P-384 with SHA-512, ASN.1 DER signatures. Verification only.
    ECDSA_P384_SHA512_ASN1: P384, SHA512, Asn1;
    /// ECDSA on P-521 with SHA-1, ASN.1 DER signatures. Verification of
    /// legacy signatures only.
    ECDSA_P521_SHA1_ASN1: P521, SHA1_FOR_LEGACY_USE_ONLY, Asn1;
    /// ECDSA on P-521 with SHA-1, fixed-length signatures. Verification of
    /// legacy signatures only.
    ECDSA_P521_SHA1_FIXED: P521, SHA1_FOR_LEGACY_USE_ONLY, Fixed;
    /// ECDSA on P-521 with SHA-224, fixed-length signatures.
    ECDSA_P521_SHA224_FIXED / ECDSA_P521_SHA224_FIXED_SIGNING: P521, SHA224, Fixed;
    /// ECDSA on P-521 with SHA-224, ASN.1 DER signatures.
    ECDSA_P521_SHA224_ASN1 / ECDSA_P521_SHA224_ASN1_SIGNING: P521, SHA224, Asn1;
    /// ECDSA on P-521 with SHA-256, fixed-length signatures.
    ECDSA_P521_SHA256_FIXED / ECDSA_P521_SHA256_FIXED_SIGNING: P521, SHA256, Fixed;
    /// ECDSA on P-521 with SHA-256, ASN.1 DER signatures.
    ECDSA_P521_SHA256_ASN1 / ECDSA_P521_SHA256_ASN1_SIGNING: P521, SHA256, Asn1;
    /// ECDSA on P-521 with SHA-384, fixed-length signatures.
    ECDSA_P521_SHA384_FIXED / ECDSA_P521_SHA384_FIXED_SIGNING: P521, SHA384, Fixed;
    /// ECDSA on P-521 with SHA-384, ASN.1 DER signatures.
    ECDSA_P521_SHA384_ASN1 / ECDSA_P521_SHA384_ASN1_SIGNING: P521, SHA384, Asn1;
    /// ECDSA on P-384 with SHA3-384, fixed-length signatures.
    ECDSA_P384_SHA3_384_FIXED / ECDSA_P384_SHA3_384_FIXED_SIGNING: P384, SHA3_384, Fixed;
    /// ECDSA on P-384 with SHA3-384, ASN.1 DER signatures.
    ECDSA_P384_SHA3_384_ASN1 / ECDSA_P384_SHA3_384_ASN1_SIGNING: P384, SHA3_384, Asn1;
    /// ECDSA on P-521 with SHA3-512, fixed-length signatures.
    ECDSA_P521_SHA3_512_FIXED / ECDSA_P521_SHA3_512_FIXED_SIGNING: P521, SHA3_512, Fixed;
    /// ECDSA on P-521 with SHA3-512, ASN.1 DER signatures.
    ECDSA_P521_SHA3_512_ASN1 / ECDSA_P521_SHA3_512_ASN1_SIGNING: P521, SHA3_512, Asn1;
    /// ECDSA on secp256k1 with SHA3-256, fixed-length signatures.
    ECDSA_P256K1_SHA3_256_FIXED / ECDSA_P256K1_SHA3_256_FIXED_SIGNING: P256K1, SHA3_256, Fixed;
    /// ECDSA on secp256k1 with SHA3-256, ASN.1 DER signatures.
    ECDSA_P256K1_SHA3_256_ASN1 / ECDSA_P256K1_SHA3_256_ASN1_SIGNING: P256K1, SHA3_256, Asn1;

    // The rest of the pairings OpenPGP allows (RFC 9580 §5.2.3.2: a digest at
    // least the curve's field size). In neither `ring` nor `aws-lc-rs`.
    /// ECDSA on P-256 with SHA-384, fixed-length signatures.
    ECDSA_P256_SHA384_FIXED / ECDSA_P256_SHA384_FIXED_SIGNING: P256, SHA384, Fixed;
    /// ECDSA on P-256 with SHA-512, fixed-length signatures.
    ECDSA_P256_SHA512_FIXED / ECDSA_P256_SHA512_FIXED_SIGNING: P256, SHA512, Fixed;
    /// ECDSA on P-256 with SHA3-256, fixed-length signatures.
    ECDSA_P256_SHA3_256_FIXED / ECDSA_P256_SHA3_256_FIXED_SIGNING: P256, SHA3_256, Fixed;
    /// ECDSA on P-256 with SHA3-512, fixed-length signatures.
    ECDSA_P256_SHA3_512_FIXED / ECDSA_P256_SHA3_512_FIXED_SIGNING: P256, SHA3_512, Fixed;
    /// ECDSA on P-384 with SHA-512, fixed-length signatures.
    ECDSA_P384_SHA512_FIXED / ECDSA_P384_SHA512_FIXED_SIGNING: P384, SHA512, Fixed;
    /// ECDSA on P-384 with SHA3-512, fixed-length signatures.
    ECDSA_P384_SHA3_512_FIXED / ECDSA_P384_SHA3_512_FIXED_SIGNING: P384, SHA3_512, Fixed;
    /// ECDSA on secp256k1 with SHA-384, fixed-length signatures.
    ECDSA_P256K1_SHA384_FIXED / ECDSA_P256K1_SHA384_FIXED_SIGNING: P256K1, SHA384, Fixed;
    /// ECDSA on secp256k1 with SHA-512, fixed-length signatures.
    ECDSA_P256K1_SHA512_FIXED / ECDSA_P256K1_SHA512_FIXED_SIGNING: P256K1, SHA512, Fixed;
    /// ECDSA on secp256k1 with SHA3-512, fixed-length signatures.
    ECDSA_P256K1_SHA3_512_FIXED / ECDSA_P256K1_SHA3_512_FIXED_SIGNING: P256K1, SHA3_512, Fixed;
    // OpenPGP's ML-DSA + ECDSA composites take any digest of 256 bits or more
    // (draft-ietf-openpgp-nist-bp-comp-05 §6.3.1). Verification only.
    /// ECDSA on P-384 with SHA-256, fixed-length signatures. Verification
    /// only.
    ECDSA_P384_SHA256_FIXED: P384, SHA256, Fixed;
    /// ECDSA on P-384 with SHA3-256, fixed-length signatures. Verification
    /// only.
    ECDSA_P384_SHA3_256_FIXED: P384, SHA3_256, Fixed;
    /// ECDSA on P-521 with SHA3-256, fixed-length signatures. Verification
    /// only.
    ECDSA_P521_SHA3_256_FIXED: P521, SHA3_256, Fixed;

    // Brainpool (RFC 5639): each curve with its SHA-2 (RFC 5639 §3), then
    // the rest of the pairings OpenPGP allows. In neither `ring` nor
    // `aws-lc-rs`.
    /// ECDSA on brainpoolP256r1 with SHA-256, fixed-length signatures.
    ECDSA_BRAINPOOLP256R1_SHA256_FIXED / ECDSA_BRAINPOOLP256R1_SHA256_FIXED_SIGNING:
        BrainpoolP256R1, SHA256, Fixed;
    /// ECDSA on brainpoolP256r1 with SHA-256, ASN.1 DER signatures.
    ECDSA_BRAINPOOLP256R1_SHA256_ASN1 / ECDSA_BRAINPOOLP256R1_SHA256_ASN1_SIGNING:
        BrainpoolP256R1, SHA256, Asn1;
    /// ECDSA on brainpoolP384r1 with SHA-384, fixed-length signatures.
    ECDSA_BRAINPOOLP384R1_SHA384_FIXED / ECDSA_BRAINPOOLP384R1_SHA384_FIXED_SIGNING:
        BrainpoolP384R1, SHA384, Fixed;
    /// ECDSA on brainpoolP384r1 with SHA-384, ASN.1 DER signatures.
    ECDSA_BRAINPOOLP384R1_SHA384_ASN1 / ECDSA_BRAINPOOLP384R1_SHA384_ASN1_SIGNING:
        BrainpoolP384R1, SHA384, Asn1;
    /// ECDSA on brainpoolP512r1 with SHA-512, fixed-length signatures.
    ECDSA_BRAINPOOLP512R1_SHA512_FIXED / ECDSA_BRAINPOOLP512R1_SHA512_FIXED_SIGNING:
        BrainpoolP512R1, SHA512, Fixed;
    /// ECDSA on brainpoolP512r1 with SHA-512, ASN.1 DER signatures.
    ECDSA_BRAINPOOLP512R1_SHA512_ASN1 / ECDSA_BRAINPOOLP512R1_SHA512_ASN1_SIGNING:
        BrainpoolP512R1, SHA512, Asn1;
    /// ECDSA on brainpoolP256r1 with SHA-384, fixed-length signatures.
    ECDSA_BRAINPOOLP256R1_SHA384_FIXED / ECDSA_BRAINPOOLP256R1_SHA384_FIXED_SIGNING:
        BrainpoolP256R1, SHA384, Fixed;
    /// ECDSA on brainpoolP256r1 with SHA-512, fixed-length signatures.
    ECDSA_BRAINPOOLP256R1_SHA512_FIXED / ECDSA_BRAINPOOLP256R1_SHA512_FIXED_SIGNING:
        BrainpoolP256R1, SHA512, Fixed;
    /// ECDSA on brainpoolP256r1 with SHA3-256, fixed-length signatures.
    ECDSA_BRAINPOOLP256R1_SHA3_256_FIXED / ECDSA_BRAINPOOLP256R1_SHA3_256_FIXED_SIGNING:
        BrainpoolP256R1, SHA3_256, Fixed;
    /// ECDSA on brainpoolP256r1 with SHA3-512, fixed-length signatures.
    ECDSA_BRAINPOOLP256R1_SHA3_512_FIXED / ECDSA_BRAINPOOLP256R1_SHA3_512_FIXED_SIGNING:
        BrainpoolP256R1, SHA3_512, Fixed;
    /// ECDSA on brainpoolP384r1 with SHA-512, fixed-length signatures.
    ECDSA_BRAINPOOLP384R1_SHA512_FIXED / ECDSA_BRAINPOOLP384R1_SHA512_FIXED_SIGNING:
        BrainpoolP384R1, SHA512, Fixed;
    /// ECDSA on brainpoolP384r1 with SHA3-512, fixed-length signatures.
    ECDSA_BRAINPOOLP384R1_SHA3_512_FIXED / ECDSA_BRAINPOOLP384R1_SHA3_512_FIXED_SIGNING:
        BrainpoolP384R1, SHA3_512, Fixed;
    /// ECDSA on brainpoolP512r1 with SHA3-512, fixed-length signatures.
    ECDSA_BRAINPOOLP512R1_SHA3_512_FIXED / ECDSA_BRAINPOOLP512R1_SHA3_512_FIXED_SIGNING:
        BrainpoolP512R1, SHA3_512, Fixed;
    // The composites' shorter digests, as for P-384 and P-521 above.
    // Verification only.
    /// ECDSA on brainpoolP384r1 with SHA-256, fixed-length signatures.
    /// Verification only.
    ECDSA_BRAINPOOLP384R1_SHA256_FIXED: BrainpoolP384R1, SHA256, Fixed;
    /// ECDSA on brainpoolP384r1 with SHA3-256, fixed-length signatures.
    /// Verification only.
    ECDSA_BRAINPOOLP384R1_SHA3_256_FIXED: BrainpoolP384R1, SHA3_256, Fixed;
    /// ECDSA on brainpoolP512r1 with SHA-256, fixed-length signatures.
    /// Verification only.
    ECDSA_BRAINPOOLP512R1_SHA256_FIXED: BrainpoolP512R1, SHA256, Fixed;
    /// ECDSA on brainpoolP512r1 with SHA-384, fixed-length signatures.
    /// Verification only.
    ECDSA_BRAINPOOLP512R1_SHA384_FIXED: BrainpoolP512R1, SHA384, Fixed;
    /// ECDSA on brainpoolP512r1 with SHA3-256, fixed-length signatures.
    /// Verification only.
    ECDSA_BRAINPOOLP512R1_SHA3_256_FIXED: BrainpoolP512R1, SHA3_256, Fixed;
}

impl PartialEq for EcdsaVerificationAlgorithm {
    fn eq(&self, other: &Self) -> bool {
        core::ptr::eq(self, other)
    }
}

impl Eq for EcdsaVerificationAlgorithm {}

impl PartialEq for EcdsaSigningAlgorithm {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl Eq for EcdsaSigningAlgorithm {}

impl VerificationAlgorithm for EcdsaVerificationAlgorithm {}

impl sealed::Sealed for EcdsaVerificationAlgorithm {
    /// An uncompressed SEC 1 point, bare or in an RFC 5480 SPKI.
    fn parse<'a>(&self, public_key: &'a [u8]) -> Result<&'a [u8], KeyRejected> {
        let key = if public_key.first() == Some(&0x04) {
            public_key
        } else {
            der::spki_key(public_key, self.spki_algorithm())?
        };
        let valid = match self.curve {
            CurveId::P256 => Affine::<P256>::decode(key).is_some(),
            CurveId::P384 => Affine::<P384>::decode(key).is_some(),
            CurveId::P521 => Affine::<P521>::decode(key).is_some(),
            CurveId::P256K1 => Affine::<Secp256k1>::decode(key).is_some(),
            CurveId::BrainpoolP256R1 => Affine::<BrainpoolP256R1>::decode(key).is_some(),
            CurveId::BrainpoolP384R1 => Affine::<BrainpoolP384R1>::decode(key).is_some(),
            CurveId::BrainpoolP512R1 => Affine::<BrainpoolP512R1>::decode(key).is_some(),
        };
        if valid {
            Ok(key)
        } else {
            Err(KeyRejected::invalid_encoding())
        }
    }

    /// RFC 5480 §2.1.1: `id-ecPublicKey` and the named curve.
    fn spki_algorithm(&self) -> [&'static [u8]; 2] {
        [&pkcs8::EC_PUBLIC_KEY, self.curve.oid()]
    }

    fn verify(&self, public_key: &[u8], msg: &[u8], signature: &[u8]) -> bool {
        self.verify_digest(public_key, &digest::digest(self.digest, msg), signature)
    }

    fn verify_digest(&self, public_key: &[u8], digest: &digest::Digest, signature: &[u8]) -> bool {
        if digest.algorithm() != self.digest {
            return false;
        }
        match self.curve {
            CurveId::P256 => self.verify_on::<P256>(public_key, digest, signature),
            CurveId::P384 => self.verify_on::<P384>(public_key, digest, signature),
            CurveId::P521 => self.verify_on::<P521>(public_key, digest, signature),
            CurveId::P256K1 => self.verify_on::<Secp256k1>(public_key, digest, signature),
            CurveId::BrainpoolP256R1 => {
                self.verify_on::<BrainpoolP256R1>(public_key, digest, signature)
            }
            CurveId::BrainpoolP384R1 => {
                self.verify_on::<BrainpoolP384R1>(public_key, digest, signature)
            }
            CurveId::BrainpoolP512R1 => {
                self.verify_on::<BrainpoolP512R1>(public_key, digest, signature)
            }
        }
    }
}

impl EcdsaVerificationAlgorithm {
    fn verify_on<C: Curve>(
        &self,
        public_key: &[u8],
        digest: &digest::Digest,
        signature: &[u8],
    ) -> bool {
        let len = C::Scalar::LEN;
        let Some(q) = Affine::<C>::decode(public_key) else {
            return false;
        };
        let (mut r, mut s) = ([0; MAX_LEN], [0; MAX_LEN]);
        let (r, s) = (r.get_mut(..len), s.get_mut(..len));
        let (Some(r), Some(s)) = (r, s) else {
            return false;
        };
        let parsed = match self.format {
            Format::Fixed => signature.split_at_checked(len).and_then(|(a, b)| {
                (b.len() == len).then(|| {
                    r.copy_from_slice(a);
                    s.copy_from_slice(b);
                })
            }),
            Format::Asn1 => parse_asn1(signature, r, s),
        };
        parsed.is_some() && weierstrass::ecdsa::verify::<C>(&q, digest, r, s)
    }
}

/// A DER `SEQUENCE` of two non-negative `INTEGER`s, each at most `r.len()`
/// bytes, into `r` and `s` (left-padded).
pub(super) fn parse_asn1(signature: &[u8], r: &mut [u8], s: &mut [u8]) -> Option<()> {
    let mut outer = Reader::new(signature);
    let mut pair = Reader::new(outer.read(der::SEQUENCE)?);
    for out in [r, s] {
        let value = pair.read_unsigned()?;
        let start = out.len().checked_sub(value.len())?;
        out.get_mut(start..)?.copy_from_slice(value);
    }
    (outer.is_empty() && pair.is_empty()).then_some(())
}

/// An ECDSA key pair. Its private key is wiped from memory on drop (best
/// effort).
#[derive(Clone)]
pub struct EcdsaKeyPair {
    algorithm: &'static EcdsaSigningAlgorithm,
    private_key: Zeroizing<[u8; MAX_LEN]>,
    public_key: PublicKey,
}

impl EcdsaKeyPair {
    /// Generates a key pair (FIPS 186-5 §A.2.2) and returns it as a PKCS#8
    /// v1 document with the public key, in `ring`'s format.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `rng` fails.
    pub fn generate_pkcs8(
        alg: &'static EcdsaSigningAlgorithm,
        rng: &dyn SecureRandom,
    ) -> Result<pkcs8::Document, Unspecified> {
        scrubbed::<{ stack::KEY }, _>(|| {
            let dit = crate::platform::dit::enable();
            let curve = alg.curve;
            let mut private_key = Zeroizing([0; MAX_LEN]);
            let mut public_key = [0; MAX_POINT_LEN];
            let (d, q) = (&mut *private_key, &mut public_key);
            let generated = match curve {
                CurveId::P256 => generate::<P256>(rng, d, q, &dit),
                CurveId::P384 => generate::<P384>(rng, d, q, &dit),
                CurveId::P521 => generate::<P521>(rng, d, q, &dit),
                CurveId::P256K1 => generate::<Secp256k1>(rng, d, q, &dit),
                CurveId::BrainpoolP256R1 => generate::<BrainpoolP256R1>(rng, d, q, &dit),
                CurveId::BrainpoolP384R1 => generate::<BrainpoolP384R1>(rng, d, q, &dit),
                CurveId::BrainpoolP512R1 => generate::<BrainpoolP512R1>(rng, d, q, &dit),
            };
            generated.and_then(|public_len| {
                pkcs8::ec_document(
                    curve.oid(),
                    private_key.get(..curve.len()).ok_or(Unspecified)?,
                    public_key.get(..public_len).ok_or(Unspecified)?,
                )
            })
        })
    }

    /// Parses a PKCS#8 v1 document with an RFC 5915 `ECPrivateKey` for
    /// `alg`'s curve, checking its public key against its private key. The
    /// public key must be present, as in `ring`. `rng` is unused; it is
    /// `ring`'s signature.
    ///
    /// # Errors
    ///
    /// [`KeyRejected`] for malformed input, another curve, or a mismatched
    /// public key.
    pub fn from_pkcs8(
        alg: &'static EcdsaSigningAlgorithm,
        pkcs8: &[u8],
        rng: &dyn SecureRandom,
    ) -> Result<Self, KeyRejected> {
        scrubbed::<{ stack::KEY }, _>(|| {
            let parsed = pkcs8::parse_ec(pkcs8, alg.curve.oid(), alg.curve.len())?;
            Self::from_private_key_and_public_key(
                alg,
                parsed.private_key(),
                parsed.public_key(),
                rng,
            )
        })
    }

    /// Generates a key pair with the system random number generator. As in
    /// `aws-lc-rs`.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the random number generator fails.
    pub fn generate(alg: &'static EcdsaSigningAlgorithm) -> Result<Self, Unspecified> {
        scrubbed::<{ stack::KEY }, _>(|| {
            let dit = crate::platform::dit::enable();
            let rng = SystemRandom::new();
            let mut d = Zeroizing([0; MAX_LEN]);
            match alg.curve {
                CurveId::P256 => weierstrass::generate_scalar::<P256>(&rng, &mut *d, &dit),
                CurveId::P384 => weierstrass::generate_scalar::<P384>(&rng, &mut *d, &dit),
                CurveId::P521 => weierstrass::generate_scalar::<P521>(&rng, &mut *d, &dit),
                CurveId::P256K1 => weierstrass::generate_scalar::<Secp256k1>(&rng, &mut *d, &dit),
                CurveId::BrainpoolP256R1 => {
                    weierstrass::generate_scalar::<BrainpoolP256R1>(&rng, &mut *d, &dit)
                }
                CurveId::BrainpoolP384R1 => {
                    weierstrass::generate_scalar::<BrainpoolP384R1>(&rng, &mut *d, &dit)
                }
                CurveId::BrainpoolP512R1 => {
                    weierstrass::generate_scalar::<BrainpoolP512R1>(&rng, &mut *d, &dit)
                }
            }?;
            let d = d.get(..alg.curve.len()).ok_or(Unspecified)?;
            Self::from_private_key(alg, d).map_err(|_| Unspecified)
        })
    }

    /// Parses an RFC 5915 `ECPrivateKey`, bare or in a PKCS#8 v1 document,
    /// for `alg`'s curve. Unlike [`Self::from_pkcs8`], the public key may be
    /// absent; if present, it is checked. As in `aws-lc-rs`.
    ///
    /// # Errors
    ///
    /// [`KeyRejected`] for malformed input, another curve, or a mismatched
    /// public key.
    pub fn from_private_key_der(
        alg: &'static EcdsaSigningAlgorithm,
        private_key: &[u8],
    ) -> Result<Self, KeyRejected> {
        scrubbed::<{ stack::KEY }, _>(|| {
            let parsed = pkcs8::parse_ec_der(private_key, alg.curve.oid(), alg.curve.len())?;
            let public_key = Some(parsed.public_key()).filter(|key| !key.is_empty());
            Self::from_keys(alg, parsed.private_key(), public_key)
        })
    }

    /// Builds a key pair from a big-endian private key and an uncompressed
    /// public key, checking that they match. `rng` is unused; it is
    /// `ring`'s signature.
    ///
    /// # Errors
    ///
    /// [`KeyRejected`] if the private key is not in `[1, n - 1]` or the keys
    /// do not match.
    pub fn from_private_key_and_public_key(
        alg: &'static EcdsaSigningAlgorithm,
        private_key: &[u8],
        public_key: &[u8],
        _rng: &dyn SecureRandom,
    ) -> Result<Self, KeyRejected> {
        Self::from_keys(alg, private_key, Some(public_key))
    }

    /// Builds a key pair from its big-endian private key alone, as
    /// [`EcdsaPrivateKey`] exports it with [`AsBigEndian`]: the scalar,
    /// zero-padded to the curve's length (SEC 1 §2.3.7). Not in `aws-lc-rs`.
    ///
    /// # Errors
    ///
    /// [`KeyRejected`] for the wrong length, or a private key not in
    /// `[1, n - 1]`.
    pub fn from_private_key(
        alg: &'static EcdsaSigningAlgorithm,
        private_key: &[u8],
    ) -> Result<Self, KeyRejected> {
        Self::from_keys(alg, private_key, None)
    }

    /// The key pair of `private_key`, checked against `public_key` if
    /// given.
    fn from_keys(
        alg: &'static EcdsaSigningAlgorithm,
        private_key: &[u8],
        public_key: Option<&[u8]>,
    ) -> Result<Self, KeyRejected> {
        scrubbed::<{ stack::KEY }, _>(|| {
            let dit = crate::platform::dit::enable();
            let mut key = Self {
                algorithm: alg,
                private_key: Zeroizing([0; MAX_LEN]),
                public_key: PublicKey::new(alg.0, ArrayBuf::from_array([])),
            };
            if private_key.len() != alg.curve.len() {
                return Err(KeyRejected::invalid_encoding());
            }
            key.private_key
                .iter_mut()
                .zip(private_key)
                .for_each(|(o, &b)| *o = b);
            let computed = ArrayBuf::from_fn(|out| match alg.curve {
                CurveId::P256 => public_from::<P256>(private_key, out, &dit),
                CurveId::P384 => public_from::<P384>(private_key, out, &dit),
                CurveId::P521 => public_from::<P521>(private_key, out, &dit),
                CurveId::P256K1 => public_from::<Secp256k1>(private_key, out, &dit),
                CurveId::BrainpoolP256R1 => public_from::<BrainpoolP256R1>(private_key, out, &dit),
                CurveId::BrainpoolP384R1 => public_from::<BrainpoolP384R1>(private_key, out, &dit),
                CurveId::BrainpoolP512R1 => public_from::<BrainpoolP512R1>(private_key, out, &dit),
            })
            .ok_or_else(KeyRejected::invalid_component)?;
            if public_key.is_some_and(|public_key| computed.as_ref() != public_key) {
                return Err(KeyRejected::inconsistent_components());
            }
            key.public_key = PublicKey::new(alg.0, computed);
            Ok(key)
        })
    }

    /// Serializes the key pair as a PKCS#8 v1 document, in `ring`'s format.
    /// As in `aws-lc-rs`.
    ///
    /// # Errors
    ///
    /// Never fails in practice; the `Result` matches `aws-lc-rs`.
    pub fn to_pkcs8v1(&self) -> Result<pkcs8::Document, Unspecified> {
        scrubbed::<{ stack::KEY }, _>(|| {
            pkcs8::ec_document(
                self.algorithm.curve.oid(),
                self.private_key_bytes(),
                self.public_key.as_ref(),
            )
        })
    }

    /// The private key, for export with [`AsBigEndian`] or [`AsDer`]. As in
    /// `aws-lc-rs`.
    #[must_use]
    pub const fn private_key(&self) -> EcdsaPrivateKey<'_> {
        EcdsaPrivateKey(self)
    }

    fn private_key_bytes(&self) -> &[u8] {
        self.private_key
            .get(..self.algorithm.curve.len())
            .unwrap_or_default()
    }

    /// Signs `message`. The nonce is RFC 6979's, hedged with fresh bytes
    /// from `rng` (draft-irtf-cfrg-det-sigs-with-noise-05 §4); if `rng`
    /// fails, the deterministic RFC 6979 nonce is used.
    ///
    /// # Errors
    ///
    /// Never fails in practice; the `Result` matches `ring`.
    pub fn sign(&self, rng: &dyn SecureRandom, message: &[u8]) -> Result<Signature, Unspecified> {
        self.sign_hash(rng, &digest::digest(self.algorithm.digest, message))
    }

    /// Signs a precomputed `digest` of the message, as [`Self::sign`] with
    /// the system random number generator. As in `aws-lc-rs`.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `digest` is not of the algorithm's hash.
    pub fn sign_digest(&self, digest: &digest::Digest) -> Result<Signature, Unspecified> {
        if digest.algorithm() != self.algorithm.digest {
            return Err(Unspecified);
        }
        self.sign_hash(&SystemRandom::new(), digest)
    }

    fn sign_hash(
        &self,
        rng: &dyn SecureRandom,
        digest: &digest::Digest,
    ) -> Result<Signature, Unspecified> {
        scrubbed::<{ stack::PRIVATE_OP }, _>(|| {
            let dit = crate::platform::dit::enable();
            let len = self.algorithm.curve.len();
            let private_key = self.private_key.get(..len).ok_or(Unspecified)?;
            let mut noise = [0; MAX_LEN];
            let noise = noise.get_mut(..len).ok_or(Unspecified)?;
            let hedge = rng.fill(noise).is_ok().then_some(&*noise);
            let (mut r, mut s) = ([0; MAX_LEN], [0; MAX_LEN]);
            let (r, s) = (
                r.get_mut(..len).ok_or(Unspecified)?,
                s.get_mut(..len).ok_or(Unspecified)?,
            );
            let signed = match self.algorithm.curve {
                CurveId::P256 => sign::<P256>(private_key, digest, hedge, r, s, &dit),
                CurveId::P384 => sign::<P384>(private_key, digest, hedge, r, s, &dit),
                CurveId::P521 => sign::<P521>(private_key, digest, hedge, r, s, &dit),
                CurveId::P256K1 => sign::<Secp256k1>(private_key, digest, hedge, r, s, &dit),
                CurveId::BrainpoolP256R1 => {
                    sign::<BrainpoolP256R1>(private_key, digest, hedge, r, s, &dit)
                }
                CurveId::BrainpoolP384R1 => {
                    sign::<BrainpoolP384R1>(private_key, digest, hedge, r, s, &dit)
                }
                CurveId::BrainpoolP512R1 => {
                    sign::<BrainpoolP512R1>(private_key, digest, hedge, r, s, &dit)
                }
            };
            noise.zeroize();
            signed.ok_or(Unspecified)?;
            let encoded = ArrayBuf::from_fn(|out| match self.algorithm.format {
                Format::Fixed => {
                    let (r_out, s_out) = out.split_at_mut_checked(len)?;
                    copy(r_out, r);
                    copy(s_out, s);
                    len.checked_mul(2)
                }
                Format::Asn1 => {
                    let mut pair = [0; super::MAX_LEN];
                    let mut w = Writer::new(&mut pair);
                    w.unsigned(r);
                    w.unsigned(s);
                    let pair_len = w.finish()?;
                    let mut w = Writer::new(out);
                    w.header(der::SEQUENCE, pair_len);
                    w.bytes(pair.get(..pair_len).unwrap_or_default());
                    w.finish()
                }
            });
            encoded.map(Signature).ok_or(Unspecified)
        })
    }

    /// The algorithm of this key pair.
    #[must_use]
    pub const fn algorithm(&self) -> &'static EcdsaSigningAlgorithm {
        self.algorithm
    }
}

impl KeyPair for EcdsaKeyPair {
    type PublicKey = PublicKey;

    fn public_key(&self) -> &PublicKey {
        &self.public_key
    }
}

/// The private key of an [`EcdsaKeyPair`]: [`AsBigEndian`] gives it as a
/// fixed-length integer, and [`AsDer`] as an RFC 5915 `ECPrivateKey` with
/// its curve and public key.
pub struct EcdsaPrivateKey<'a>(&'a EcdsaKeyPair);

impl crate::encoding::sealed::Sealed for EcdsaPrivateKey<'_> {}

impl AsBigEndian<EcPrivateKeyBin<'static>> for EcdsaPrivateKey<'_> {
    fn as_be_bytes(&self) -> Result<EcPrivateKeyBin<'static>, Unspecified> {
        scrubbed::<{ stack::KEY }, _>(|| {
            EcPrivateKeyBin::from_writer(|w| {
                w.bytes(self.0.private_key_bytes());
            })
        })
    }
}

impl AsDer<EcPrivateKeyRfc5915Der<'static>> for EcdsaPrivateKey<'_> {
    fn as_der(&self) -> Result<EcPrivateKeyRfc5915Der<'static>, Unspecified> {
        scrubbed::<{ stack::KEY }, _>(|| {
            let key = self.0;
            EcPrivateKeyRfc5915Der::from_writer(|w| {
                pkcs8::write_ec_private_key(
                    w,
                    key.algorithm.curve.oid(),
                    key.private_key_bytes(),
                    key.public_key.as_ref(),
                );
            })
        })
    }
}

impl fmt::Debug for EcdsaPrivateKey<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("EcdsaPrivateKey")
            .field(self.0.algorithm)
            .finish()
    }
}

impl fmt::Debug for EcdsaKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EcdsaKeyPair")
            .field("algorithm", self.algorithm)
            .field("public_key", &self.public_key)
            .finish_non_exhaustive()
    }
}

/// A fresh key pair into the buffers; returns the public key's length.
fn generate<C: Curve>(
    rng: &dyn SecureRandom,
    private_key: &mut [u8],
    public_key: &mut [u8],
    dit: &Guard,
) -> Result<usize, Unspecified> {
    weierstrass::generate_scalar::<C>(rng, private_key, dit)?;
    let d = private_key.get(..C::Scalar::LEN).ok_or(Unspecified)?;
    weierstrass::public_key::<C>(d, public_key, dit)?;
    Ok(point_len::<C>())
}

/// `[d]G` into `out` and its length, or `None` unless `d` is in
/// `[1, n - 1]`.
fn public_from<C: Curve>(d: &[u8], out: &mut [u8], dit: &Guard) -> Option<usize> {
    weierstrass::public_key::<C>(d, out, dit).ok()?;
    Some(point_len::<C>())
}
