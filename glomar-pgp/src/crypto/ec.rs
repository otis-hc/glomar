//! The elliptic curve primitives the algorithm modules share, over glomar.

use glomar::agreement::{self, PrivateKey, UnparsedPublicKey as AgreementPublic};
use glomar::error::Unspecified;
use glomar::signature::{
    self, EcdsaKeyPair, EcdsaSigningAlgorithm, Ed448KeyPair, Ed25519KeyPair, KeyPair as _,
    UnparsedPublicKey, VerificationAlgorithm,
};
use glomar::zeroize::Zeroizing;

use crate::crypto::ecc_curve::ECCCurve;
use crate::crypto::hash::HashAlgorithm;
use crate::errors::{Error, Result, backtrace};

/// A short Weierstrass curve: NIST's, Brainpool's or, for ECDSA,
/// secp256k1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Prime {
    P256,
    P384,
    P521,
    K256,
    Bp256,
    Bp384,
    Bp512,
}

fn ec_err(source: Unspecified) -> Error {
    Error::EllipticCurve {
        source,
        backtrace: backtrace(),
    }
}

impl Prime {
    /// The length of a scalar and of each coordinate.
    pub(crate) const fn field_len(self) -> usize {
        match self {
            Self::P256 | Self::K256 | Self::Bp256 => 32,
            Self::P384 | Self::Bp384 => 48,
            Self::Bp512 => 64,
            Self::P521 => 66,
        }
    }

    pub(crate) const fn curve(self) -> ECCCurve {
        match self {
            Self::P256 => ECCCurve::P256,
            Self::P384 => ECCCurve::P384,
            Self::P521 => ECCCurve::P521,
            Self::K256 => ECCCurve::Secp256k1,
            Self::Bp256 => ECCCurve::BrainpoolP256r1,
            Self::Bp384 => ECCCurve::BrainpoolP384r1,
            Self::Bp512 => ECCCurve::BrainpoolP512r1,
        }
    }

    pub(crate) const fn from_curve(curve: &ECCCurve) -> Option<Self> {
        Some(match curve {
            ECCCurve::P256 => Self::P256,
            ECCCurve::P384 => Self::P384,
            ECCCurve::P521 => Self::P521,
            ECCCurve::Secp256k1 => Self::K256,
            ECCCurve::BrainpoolP256r1 => Self::Bp256,
            ECCCurve::BrainpoolP384r1 => Self::Bp384,
            ECCCurve::BrainpoolP512r1 => Self::Bp512,
            _ => return None,
        })
    }

    fn agreement(self) -> &'static agreement::Algorithm {
        match self {
            Self::P256 => &agreement::ECDH_P256,
            Self::P384 => &agreement::ECDH_P384,
            Self::P521 => &agreement::ECDH_P521,
            Self::K256 => &agreement::ECDH_P256K1,
            Self::Bp256 => &agreement::ECDH_BRAINPOOLP256R1,
            Self::Bp384 => &agreement::ECDH_BRAINPOOLP384R1,
            Self::Bp512 => &agreement::ECDH_BRAINPOOLP512R1,
        }
    }

    fn signing(self, hash: HashAlgorithm) -> Result<&'static EcdsaSigningAlgorithm> {
        use HashAlgorithm as H;
        Ok(match (self, hash) {
            (Self::P256, H::Sha256) => &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            (Self::P256, H::Sha384) => &signature::ECDSA_P256_SHA384_FIXED_SIGNING,
            (Self::P256, H::Sha512) => &signature::ECDSA_P256_SHA512_FIXED_SIGNING,
            (Self::P256, H::Sha3_256) => &signature::ECDSA_P256_SHA3_256_FIXED_SIGNING,
            (Self::P256, H::Sha3_512) => &signature::ECDSA_P256_SHA3_512_FIXED_SIGNING,
            (Self::P384, H::Sha384) => &signature::ECDSA_P384_SHA384_FIXED_SIGNING,
            (Self::P384, H::Sha512) => &signature::ECDSA_P384_SHA512_FIXED_SIGNING,
            (Self::P384, H::Sha3_512) => &signature::ECDSA_P384_SHA3_512_FIXED_SIGNING,
            (Self::P521, H::Sha512) => &signature::ECDSA_P521_SHA512_FIXED_SIGNING,
            (Self::P521, H::Sha3_512) => &signature::ECDSA_P521_SHA3_512_FIXED_SIGNING,
            (Self::K256, H::Sha256) => &signature::ECDSA_P256K1_SHA256_FIXED_SIGNING,
            (Self::K256, H::Sha384) => &signature::ECDSA_P256K1_SHA384_FIXED_SIGNING,
            (Self::K256, H::Sha512) => &signature::ECDSA_P256K1_SHA512_FIXED_SIGNING,
            (Self::K256, H::Sha3_256) => &signature::ECDSA_P256K1_SHA3_256_FIXED_SIGNING,
            (Self::K256, H::Sha3_512) => &signature::ECDSA_P256K1_SHA3_512_FIXED_SIGNING,
            (Self::Bp256, H::Sha256) => &signature::ECDSA_BRAINPOOLP256R1_SHA256_FIXED_SIGNING,
            (Self::Bp256, H::Sha384) => &signature::ECDSA_BRAINPOOLP256R1_SHA384_FIXED_SIGNING,
            (Self::Bp256, H::Sha512) => &signature::ECDSA_BRAINPOOLP256R1_SHA512_FIXED_SIGNING,
            (Self::Bp256, H::Sha3_256) => &signature::ECDSA_BRAINPOOLP256R1_SHA3_256_FIXED_SIGNING,
            (Self::Bp256, H::Sha3_512) => &signature::ECDSA_BRAINPOOLP256R1_SHA3_512_FIXED_SIGNING,
            (Self::Bp384, H::Sha384) => &signature::ECDSA_BRAINPOOLP384R1_SHA384_FIXED_SIGNING,
            (Self::Bp384, H::Sha512) => &signature::ECDSA_BRAINPOOLP384R1_SHA512_FIXED_SIGNING,
            (Self::Bp384, H::Sha3_512) => &signature::ECDSA_BRAINPOOLP384R1_SHA3_512_FIXED_SIGNING,
            (Self::Bp512, H::Sha512) => &signature::ECDSA_BRAINPOOLP512R1_SHA512_FIXED_SIGNING,
            (Self::Bp512, H::Sha3_512) => &signature::ECDSA_BRAINPOOLP512R1_SHA3_512_FIXED_SIGNING,
            (curve, hash) => {
                return Err(unsupported_err!("ECDSA on {curve:?} with {hash}"));
            }
        })
    }

    /// Verification allows the composites' shorter digests on the larger
    /// curves too (draft-ietf-openpgp-nist-bp-comp-05 §6.3.1).
    fn verification(self, hash: HashAlgorithm) -> Result<&'static dyn VerificationAlgorithm> {
        use HashAlgorithm as H;
        Ok(match (self, hash) {
            (Self::P384, H::Sha256) => &signature::ECDSA_P384_SHA256_FIXED,
            (Self::P384, H::Sha3_256) => &signature::ECDSA_P384_SHA3_256_FIXED,
            (Self::P521, H::Sha256) => &signature::ECDSA_P521_SHA256_FIXED,
            (Self::P521, H::Sha384) => &signature::ECDSA_P521_SHA384_FIXED,
            (Self::P521, H::Sha3_256) => &signature::ECDSA_P521_SHA3_256_FIXED,
            (Self::Bp384, H::Sha256) => &signature::ECDSA_BRAINPOOLP384R1_SHA256_FIXED,
            (Self::Bp384, H::Sha3_256) => &signature::ECDSA_BRAINPOOLP384R1_SHA3_256_FIXED,
            (Self::Bp512, H::Sha256) => &signature::ECDSA_BRAINPOOLP512R1_SHA256_FIXED,
            (Self::Bp512, H::Sha384) => &signature::ECDSA_BRAINPOOLP512R1_SHA384_FIXED,
            (Self::Bp512, H::Sha3_256) => &signature::ECDSA_BRAINPOOLP512R1_SHA3_256_FIXED,
            (curve, hash) => &**curve.signing(hash)?,
        })
    }

    /// A fresh secret scalar from `rng`, rejection-sampled into range.
    pub(crate) fn generate<R: rand_core::RngCore + ?Sized>(
        self,
        rng: &mut R,
    ) -> Result<Zeroizing<Vec<u8>>> {
        for _ in 0..64 {
            let mut scalar = Zeroizing::new(vec![0; self.field_len()]);
            rng.fill_bytes(&mut scalar);
            if self == Self::P521
                && let Some(top) = scalar.first_mut()
            {
                *top &= 1;
            }
            if PrivateKey::from_private_key(self.agreement(), &scalar).is_ok() {
                return Ok(scalar);
            }
        }
        Err(format_err!(
            "the random number generator gives no valid scalars"
        ))
    }

    /// The uncompressed SEC1 public point of `scalar`.
    pub(crate) fn public_point(self, scalar: &[u8]) -> Result<Vec<u8>> {
        let key = PrivateKey::from_private_key(self.agreement(), scalar)
            .map_err(|_| ec_err(Unspecified))?;
        Ok(key.compute_public_key().map_err(ec_err)?.as_ref().to_vec())
    }

    /// ECDH: the x-coordinate of `scalar * point`.
    pub(crate) fn agree(self, scalar: &[u8], point: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let key = PrivateKey::from_private_key(self.agreement(), scalar)
            .map_err(|_| ec_err(Unspecified))?;
        agree(&key, self.agreement(), point)
    }

    /// Ephemeral ECDH with `point`: the ephemeral point and the shared
    /// x-coordinate. The ephemeral scalar comes from glomar's generator.
    pub(crate) fn encapsulate(self, point: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        let key = PrivateKey::generate(self.agreement()).map_err(ec_err)?;
        let ephemeral = key.compute_public_key().map_err(ec_err)?.as_ref().to_vec();
        Ok((ephemeral, agree(&key, self.agreement(), point)?))
    }

    /// As [`Self::agree`], but the whole shared point.
    pub(crate) fn agree_point(self, scalar: &[u8], point: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let key = PrivateKey::from_private_key(self.agreement(), scalar)
            .map_err(|_| ec_err(Unspecified))?;
        agree_point(&key, self.agreement(), point)
    }

    /// As [`Self::encapsulate`], but with the whole shared point.
    pub(crate) fn encapsulate_point(self, point: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        let key = PrivateKey::generate(self.agreement()).map_err(ec_err)?;
        let ephemeral = key.compute_public_key().map_err(ec_err)?.as_ref().to_vec();
        Ok((ephemeral, agree_point(&key, self.agreement(), point)?))
    }

    /// The fixed-length `r || s` ECDSA signature of `digest`.
    pub(crate) fn sign(self, scalar: &[u8], hash: HashAlgorithm, digest: &[u8]) -> Result<Vec<u8>> {
        let alg = self.signing(hash)?;
        let pair = EcdsaKeyPair::from_private_key(alg, scalar).map_err(|_| ec_err(Unspecified))?;
        let digest = hash.glomar_digest(digest)?;
        let sig = pair
            .sign_digest(&digest)
            .map_err(|source| Error::SigningError { source })?;
        Ok(sig.as_ref().to_vec())
    }

    /// Verifies the fixed-length `r || s` ECDSA signature of `digest`.
    pub(crate) fn verify(
        self,
        point: &[u8],
        hash: HashAlgorithm,
        digest: &[u8],
        sig: &[u8],
    ) -> Result<()> {
        let alg = self.verification(hash)?;
        UnparsedPublicKey::new(alg, point)
            .verify_digest(&hash.glomar_digest(digest)?, sig)
            .map_err(|source| Error::SignatureError { source })
    }
}

fn agree(
    key: &PrivateKey,
    alg: &'static agreement::Algorithm,
    point: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    agreement::agree(key, AgreementPublic::new(alg, point), Unspecified, |z| {
        Ok(Zeroizing::new(z.to_vec()))
    })
    .map_err(ec_err)
}

fn agree_point(
    key: &PrivateKey,
    alg: &'static agreement::Algorithm,
    point: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let peer = AgreementPublic::new(alg, point);
    agreement::agree_point(key, peer, |z| Zeroizing::new(z.to_vec())).map_err(ec_err)
}

/// X25519 or X448, by key length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Montgomery {
    X25519,
    X448,
}

impl Montgomery {
    pub(crate) const fn len(self) -> usize {
        match self {
            Self::X25519 => 32,
            Self::X448 => 56,
        }
    }

    fn agreement(self) -> &'static agreement::Algorithm {
        match self {
            Self::X25519 => &agreement::X25519,
            Self::X448 => &agreement::X448,
        }
    }

    /// A fresh secret, stored clamped (RFC 7748 §5). It is the same key
    /// either way, but rPGP clamps X448 secrets before checking a v4 key's
    /// checksum, so unclamped ones fail to load there.
    pub(crate) fn generate<R: rand_core::RngCore + ?Sized>(
        self,
        rng: &mut R,
    ) -> Zeroizing<Vec<u8>> {
        let mut secret = Zeroizing::new(vec![0; self.len()]);
        rng.fill_bytes(&mut secret);
        let (low, high) = match self {
            Self::X25519 => (0xf8, 0x40),
            Self::X448 => (0xfc, 0x80),
        };
        if let Some(first) = secret.first_mut() {
            *first &= low;
        }
        if let Some(last) = secret.last_mut() {
            *last = *last & 0x7f | high;
        }
        secret
    }

    pub(crate) fn public(self, secret: &[u8]) -> Result<Vec<u8>> {
        let key = PrivateKey::from_private_key(self.agreement(), secret)
            .map_err(|_| ec_err(Unspecified))?;
        Ok(key.compute_public_key().map_err(ec_err)?.as_ref().to_vec())
    }

    pub(crate) fn agree(self, secret: &[u8], public: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let key = PrivateKey::from_private_key(self.agreement(), secret)
            .map_err(|_| ec_err(Unspecified))?;
        agree(&key, self.agreement(), public)
    }

    /// The ephemeral public key and shared secret of an encryption to
    /// `public`.
    pub(crate) fn encapsulate(self, public: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        let key = PrivateKey::generate(self.agreement()).map_err(ec_err)?;
        let ephemeral = key.compute_public_key().map_err(ec_err)?.as_ref().to_vec();
        Ok((ephemeral, agree(&key, self.agreement(), public)?))
    }
}

/// Ed25519 or Ed448, by seed length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Edwards {
    Ed25519,
    Ed448,
}

impl Edwards {
    pub(crate) fn public(self, seed: &[u8]) -> Result<Vec<u8>> {
        Ok(match self {
            Self::Ed25519 => {
                let pair =
                    Ed25519KeyPair::from_seed_unchecked(seed).map_err(|_| ec_err(Unspecified))?;
                pair.public_key().as_ref().to_vec()
            }
            Self::Ed448 => {
                let pair =
                    Ed448KeyPair::from_seed_unchecked(seed).map_err(|_| ec_err(Unspecified))?;
                pair.public_key().as_ref().to_vec()
            }
        })
    }

    pub(crate) fn sign(self, seed: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
        Ok(match self {
            Self::Ed25519 => {
                let pair =
                    Ed25519KeyPair::from_seed_unchecked(seed).map_err(|_| ec_err(Unspecified))?;
                pair.sign(msg).as_ref().to_vec()
            }
            Self::Ed448 => {
                let pair =
                    Ed448KeyPair::from_seed_unchecked(seed).map_err(|_| ec_err(Unspecified))?;
                pair.sign(msg).as_ref().to_vec()
            }
        })
    }

    pub(crate) fn verify(self, public: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
        let alg: &'static dyn VerificationAlgorithm = match self {
            Self::Ed25519 => &signature::ED25519,
            Self::Ed448 => &signature::ED448,
        };
        UnparsedPublicKey::new(alg, public)
            .verify(msg, sig)
            .map_err(|source| Error::SignatureError { source })
    }
}

/// The minimum digest size of an `EdDSALegacy`, Ed25519, Ed448 or PQ
/// signature (RFC 9580 §5.2.3.3 to §5.2.3.5, RFC 9980 §5.3.1 and §6.2.1).
pub(crate) fn ensure_digest_len(hash: HashAlgorithm, bytes: usize) -> Result<()> {
    let len = hash.digest_size().unwrap_or(0);
    ensure!(
        len >= bytes,
        "{hash} is too short for this signature algorithm"
    );
    Ok(())
}
