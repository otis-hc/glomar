//! ECDSA (RFC 9580 §5.2.3.2) on the NIST curves, Brainpool's (RFC 5639)
//! and secp256k1.

use std::io::Write;

use bytes::BytesMut;

use crate::crypto::Signer;
use crate::crypto::ec::Prime;
use crate::crypto::ecc_curve::ECCCurve;
use crate::crypto::hash::HashAlgorithm;
use crate::errors::Result;
use crate::ser::Serialize;
use crate::types::{EcdsaPublicParams, Mpi, SignatureBytes};
use crate::util::left_pad;

/// An ECDSA secret scalar, big-endian.
#[derive(Clone, PartialEq, Eq)]
#[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
pub enum SecretKey {
    P256(zeroize::Zeroizing<Vec<u8>>),
    P384(zeroize::Zeroizing<Vec<u8>>),
    P521(zeroize::Zeroizing<Vec<u8>>),
    Secp256k1(zeroize::Zeroizing<Vec<u8>>),
    Brainpool256(zeroize::Zeroizing<Vec<u8>>),
    Brainpool384(zeroize::Zeroizing<Vec<u8>>),
    Brainpool512(zeroize::Zeroizing<Vec<u8>>),
    Unsupported { curve: ECCCurve, mpi_data: BytesMut },
}

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ecdsa::SecretKey({})", self.curve())
    }
}

fn prime(curve: &ECCCurve) -> Result<Prime> {
    Prime::from_curve(curve).ok_or_else(|| unsupported_err!("ECDSA on {curve}"))
}

impl SecretKey {
    /// A fresh key on `curve` from `rng`.
    ///
    /// # Errors
    ///
    /// For an unsupported curve.
    pub fn generate<R: rand_core::CryptoRng + rand_core::RngCore>(
        mut rng: R,
        curve: &ECCCurve,
    ) -> Result<Self> {
        let prime = prime(curve)?;
        Ok(Self::from_scalar(
            prime,
            zeroize::Zeroizing::new(core::mem::take(&mut *prime.generate(&mut rng)?)),
        ))
    }

    const fn from_scalar(prime: Prime, scalar: zeroize::Zeroizing<Vec<u8>>) -> Self {
        match prime {
            Prime::P256 => Self::P256(scalar),
            Prime::P384 => Self::P384(scalar),
            Prime::P521 => Self::P521(scalar),
            Prime::K256 => Self::Secp256k1(scalar),
            Prime::Bp256 => Self::Brainpool256(scalar),
            Prime::Bp384 => Self::Brainpool384(scalar),
            Prime::Bp512 => Self::Brainpool512(scalar),
        }
    }

    /// The curve.
    #[must_use]
    pub fn curve(&self) -> ECCCurve {
        match self {
            Self::P256(_) => ECCCurve::P256,
            Self::P384(_) => ECCCurve::P384,
            Self::P521(_) => ECCCurve::P521,
            Self::Secp256k1(_) => ECCCurve::Secp256k1,
            Self::Brainpool256(_) => ECCCurve::BrainpoolP256r1,
            Self::Brainpool384(_) => ECCCurve::BrainpoolP384r1,
            Self::Brainpool512(_) => ECCCurve::BrainpoolP512r1,
            Self::Unsupported { curve, .. } => curve.clone(),
        }
    }

    /// The scalar, big-endian.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::Unsupported { mpi_data, .. } => mpi_data.to_vec(),
            _ => self.scalar().map(|(_, s)| s.to_vec()).unwrap_or_default(),
        }
    }

    pub(crate) fn from_mpi(public: &EcdsaPublicParams, mpi: &[u8]) -> Result<Self> {
        let curve = public.curve();
        let Ok(prime) = prime(&curve) else {
            return Ok(Self::Unsupported {
                curve,
                mpi_data: BytesMut::from(mpi),
            });
        };
        let scalar = zeroize::Zeroizing::new(
            left_pad(mpi, prime.field_len()).ok_or_else(|| format_err!("ECDSA secret too long"))?,
        );
        Ok(Self::from_scalar(prime, scalar))
    }

    fn scalar(&self) -> Result<(Prime, &[u8])> {
        Ok(match self {
            Self::P256(s) => (Prime::P256, s.as_slice()),
            Self::P384(s) => (Prime::P384, s.as_slice()),
            Self::P521(s) => (Prime::P521, s.as_slice()),
            Self::Secp256k1(s) => (Prime::K256, s.as_slice()),
            Self::Brainpool256(s) => (Prime::Bp256, s.as_slice()),
            Self::Brainpool384(s) => (Prime::Bp384, s.as_slice()),
            Self::Brainpool512(s) => (Prime::Bp512, s.as_slice()),
            Self::Unsupported { curve, .. } => return Err(unsupported_err!("ECDSA on {curve}")),
        })
    }

    pub(crate) fn public_params(&self) -> Result<EcdsaPublicParams> {
        let (prime, scalar) = self.scalar()?;
        let key = Mpi::from_slice(&prime.public_point(scalar)?);
        Ok(EcdsaPublicParams::from_point(prime, key))
    }
}

impl TryFrom<&SecretKey> for EcdsaPublicParams {
    type Error = crate::errors::Error;

    fn try_from(key: &SecretKey) -> Result<Self> {
        key.public_params()
    }
}

impl Signer for SecretKey {
    fn sign(&self, hash: HashAlgorithm, digest: &[u8]) -> Result<SignatureBytes> {
        let (prime, scalar) = self.scalar()?;
        let sig = prime.sign(scalar, hash, digest)?;
        let (r, s) = sig.split_at(prime.field_len());
        Ok(SignatureBytes::Mpis(vec![
            Mpi::from_slice(r),
            Mpi::from_slice(s),
        ]))
    }
}

impl Serialize for SecretKey {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        Mpi::from_slice(&self.to_bytes()).to_writer(w)
    }

    fn write_len(&self) -> usize {
        Mpi::from_slice(&self.to_bytes()).write_len()
    }
}

/// Verifies the signature `(r, s)` of `hashed`.
///
/// # Errors
///
/// [`crate::errors::Error::SignatureError`] unless it verifies.
pub fn verify(
    params: &EcdsaPublicParams,
    hash: HashAlgorithm,
    hashed: &[u8],
    sig: &[Mpi],
) -> Result<()> {
    let prime = prime(&params.curve())?;
    let [r, s] = sig else {
        bail!("an ECDSA signature has two MPIs, not {}", sig.len());
    };
    let pad = |m: &Mpi| {
        left_pad(m.as_bytes(), prime.field_len())
            .ok_or_else(|| format_err!("ECDSA signature value too long"))
    };
    let fixed = [pad(r)?, pad(s)?].concat();
    prime.verify(params.point(), hash, hashed, &fixed)
}
