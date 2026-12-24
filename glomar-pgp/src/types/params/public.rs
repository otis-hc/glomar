//! The algorithm-specific public key material (RFC 9580 §5.5.5, RFC 9980,
//! draft-ietf-openpgp-nist-bp-comp-05).
//!
//! Material is kept as encoded, so fingerprints hash exactly what was read;
//! it is validated when used.

use std::io::{BufRead, Write};

use bytes::Bytes;

use crate::crypto::ec::{Montgomery, Prime};
use crate::crypto::ecc_curve::{ECCCurve, ecc_curve_from_oid};
use crate::crypto::hash::HashAlgorithm;
use crate::crypto::kem::Ecdh;
use crate::crypto::kyber::ParameterSet;
use crate::crypto::public_key::PublicKeyAlgorithm;
use crate::crypto::sym::SymmetricKeyAlgorithm;
use crate::errors::{Error, Result};
use crate::parsing::{Reader, reader_from};
use crate::ser::Serialize;
use crate::types::Mpi;
use crate::util::write_u8_prefixed;

/// The public key material of any algorithm.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant, reason = "rPGP's layout")]
pub enum PublicParams {
    /// RSA.
    RSA(RsaPublicParams),
    /// DSA.
    DSA(DsaPublicParams),
    /// ECDSA.
    ECDSA(EcdsaPublicParams),
    /// ECDH.
    ECDH(EcdhPublicParams),
    /// ElGamal.
    Elgamal(ElgamalPublicParams),
    /// `EdDSALegacy`.
    EdDSALegacy(EddsaLegacyPublicParams),
    /// Ed25519.
    Ed25519(Ed25519PublicParams),
    /// X25519.
    X25519(X25519PublicParams),
    /// X448.
    X448(X448PublicParams),
    /// Ed448.
    Ed448(Ed448PublicParams),
    /// LibrePGP's ML-KEM + ECDH. Not in rPGP.
    Kyber(KyberPublicParams),
    /// ML-KEM-768 + X25519.
    MlKem768X25519(MlKem768X25519PublicParams),
    /// ML-KEM-1024 + X448.
    MlKem1024X448(MlKem1024X448PublicParams),
    /// ML-KEM-768 + ECDH P-384.
    MlKem768P384(MlKem768P384PublicParams),
    /// ML-KEM-768 + ECDH brainpoolP384r1.
    MlKem768BrainpoolP384(MlKem768BrainpoolP384PublicParams),
    /// ML-KEM-1024 + ECDH P-521.
    MlKem1024P521(MlKem1024P521PublicParams),
    /// ML-KEM-1024 + ECDH brainpoolP512r1.
    MlKem1024BrainpoolP512(MlKem1024BrainpoolP512PublicParams),
    /// ML-DSA-65 + Ed25519.
    MlDsa65Ed25519(MlDsa65Ed25519PublicParams),
    /// ML-DSA-87 + Ed448.
    MlDsa87Ed448(MlDsa87Ed448PublicParams),
    /// ML-DSA-65 + ECDSA P-384.
    MlDsa65P384(MlDsa65P384PublicParams),
    /// ML-DSA-65 + ECDSA brainpoolP384r1.
    MlDsa65BrainpoolP384(MlDsa65BrainpoolP384PublicParams),
    /// ML-DSA-87 + ECDSA P-521.
    MlDsa87P521(MlDsa87P521PublicParams),
    /// ML-DSA-87 + ECDSA brainpoolP512r1.
    MlDsa87BrainpoolP512(MlDsa87BrainpoolP512PublicParams),
    /// SLH-DSA-SHAKE-128s.
    SlhDsaShake128s(SlhDsaShake128sPublicParams),
    /// SLH-DSA-SHAKE-128f.
    SlhDsaShake128f(SlhDsaShake128fPublicParams),
    /// SLH-DSA-SHAKE-256s.
    SlhDsaShake256s(SlhDsaShake256sPublicParams),
    /// An unknown or unsupported algorithm's material, as encoded.
    Unknown {
        /// The encoded material.
        data: Bytes,
    },
}

/// RSA: modulus and exponent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RsaPublicParams {
    /// The modulus `n`.
    pub n: Mpi,
    /// The exponent `e`.
    pub e: Mpi,
}

/// DSA: the domain parameters and `y`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
pub struct DsaPublicParams {
    pub p: Mpi,
    pub q: Mpi,
    pub g: Mpi,
    pub y: Mpi,
}

/// ElGamal: `p`, `g` and `y`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
pub struct ElgamalPublicParams {
    pub p: Mpi,
    pub g: Mpi,
    pub y: Mpi,
    /// Of algorithm 16 rather than 20.
    pub encrypt_only: bool,
}

/// ECDSA: an uncompressed SEC1 point on the curve.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
pub enum EcdsaPublicParams {
    P256 { key: Mpi },
    P384 { key: Mpi },
    P521 { key: Mpi },
    Secp256k1 { key: Mpi },
    Brainpool256 { key: Mpi },
    Brainpool384 { key: Mpi },
    Brainpool512 { key: Mpi },
    Unsupported { curve: ECCCurve, opaque: Bytes },
}

/// How ECDH's KDF names the recipient.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EcdhKdfType {
    /// By the key's own fingerprint.
    Native,
    /// By another key's v4 fingerprint (draft-wussler-openpgp-forwarding §5.1).
    Replaced {
        /// The fingerprint the KDF uses.
        replacement_fingerprint: [u8; 20],
    },
}

impl From<EcdhKdfType> for u8 {
    fn from(typ: EcdhKdfType) -> Self {
        match typ {
            EcdhKdfType::Native => 0x01,
            EcdhKdfType::Replaced { .. } => 0xff,
        }
    }
}

/// ECDH: the point and the KDF parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
pub enum EcdhPublicParams {
    /// The native X25519 public key, without the 0x40 prefix.
    Curve25519Legacy {
        p: [u8; 32],
        hash: HashAlgorithm,
        alg_sym: SymmetricKeyAlgorithm,
        ecdh_kdf_type: EcdhKdfType,
    },
    P256 {
        p: Mpi,
        hash: HashAlgorithm,
        alg_sym: SymmetricKeyAlgorithm,
    },
    P384 {
        p: Mpi,
        hash: HashAlgorithm,
        alg_sym: SymmetricKeyAlgorithm,
    },
    P521 {
        p: Mpi,
        hash: HashAlgorithm,
        alg_sym: SymmetricKeyAlgorithm,
    },
    Brainpool256 {
        p: Mpi,
        hash: HashAlgorithm,
        alg_sym: SymmetricKeyAlgorithm,
    },
    Brainpool384 {
        p: Mpi,
        hash: HashAlgorithm,
        alg_sym: SymmetricKeyAlgorithm,
    },
    Brainpool512 {
        p: Mpi,
        hash: HashAlgorithm,
        alg_sym: SymmetricKeyAlgorithm,
    },
    /// GnuPG's. Not in rPGP.
    Secp256k1 {
        p: Mpi,
        hash: HashAlgorithm,
        alg_sym: SymmetricKeyAlgorithm,
    },
    /// GnuPG's X448 (`cv448`): the native public key. Not in rPGP.
    Curve448Legacy {
        p: [u8; 56],
        hash: HashAlgorithm,
        alg_sym: SymmetricKeyAlgorithm,
    },
    Unsupported {
        curve: ECCCurve,
        opaque: Bytes,
        hash: HashAlgorithm,
        alg_sym: SymmetricKeyAlgorithm,
    },
}

/// `EdDSALegacy`: the native Ed25519 public key, without the 0x40 prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
pub enum EddsaLegacyPublicParams {
    Ed25519 {
        key: [u8; 32],
    },
    /// GnuPG's Ed448: the native public key. Not in rPGP.
    Ed448 {
        key: [u8; 57],
    },
    Unsupported {
        curve: ECCCurve,
        opaque: Bytes,
    },
}

macro_rules! fixed_params {
    ($($(#[$meta:meta])* $name:ident { $($field:ident: $ty:ty = $len:literal),+ $(,)? })+) => {$(
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct $name {
            $(
                #[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
                pub $field: $ty,
            )+
        }

        impl $name {
            /// The encoded length.
            pub const LEN: usize = 0 $(+ $len)+;

            /// Reads the material.
            ///
            /// # Errors
            ///
            /// If the input ends early.
            pub fn try_from_reader<B: BufRead>(r: B) -> Result<Self> {
                Self::parse(&mut reader_from(r)?)
            }

            pub(crate) fn parse(r: &mut Reader) -> Result<Self> {
                Ok(Self { $($field: fixed(r)?,)+ })
            }
        }

        impl Serialize for $name {
            fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
                $(w.write_all(self.$field.as_ref())?;)+
                Ok(())
            }

            fn write_len(&self) -> usize {
                Self::LEN
            }
        }
    )+};
}

/// A fixed-length array, boxed or not, from the reader.
trait Fixed: Sized {
    fn read(r: &mut Reader) -> Result<Self>;
}

impl<const N: usize> Fixed for [u8; N] {
    fn read(r: &mut Reader) -> Result<Self> {
        Ok(r.array::<N>("public key")?)
    }
}

impl<const N: usize> Fixed for Box<[u8; N]> {
    fn read(r: &mut Reader) -> Result<Self> {
        let bytes = r.take(N, "public key")?;
        let boxed: Box<[u8]> = bytes.to_vec().into_boxed_slice();
        boxed
            .try_into()
            .map_err(|_| format_err!("public key length"))
    }
}

fn fixed<T: Fixed>(r: &mut Reader) -> Result<T> {
    T::read(r)
}

fixed_params! {
    /// Ed25519 (RFC 9580 §5.5.5.9).
    Ed25519PublicParams { key: [u8; 32] = 32 }
    /// Ed448 (RFC 9580 §5.5.5.10).
    Ed448PublicParams { key: [u8; 57] = 57 }
    /// X25519 (RFC 9580 §5.5.5.7).
    X25519PublicParams { key: [u8; 32] = 32 }
    /// X448 (RFC 9580 §5.5.5.8).
    X448PublicParams { key: [u8; 56] = 56 }
    /// ML-KEM-768 + X25519 (RFC 9980 §4.3.2.1).
    MlKem768X25519PublicParams { x25519_key: [u8; 32] = 32, ml_kem_key: Box<[u8; 1184]> = 1184 }
    /// ML-KEM-1024 + X448 (RFC 9980 §4.3.2.1).
    MlKem1024X448PublicParams { x448_key: [u8; 56] = 56, ml_kem_key: Box<[u8; 1568]> = 1568 }
    /// ML-KEM-768 + ECDH P-384, SEC1 uncompressed point first.
    MlKem768P384PublicParams { ecdh_key: Box<[u8; 97]> = 97, ml_kem_key: Box<[u8; 1184]> = 1184 }
    /// ML-KEM-768 + ECDH brainpoolP384r1, SEC1 uncompressed point first.
    MlKem768BrainpoolP384PublicParams { ecdh_key: Box<[u8; 97]> = 97, ml_kem_key: Box<[u8; 1184]> = 1184 }
    /// ML-KEM-1024 + ECDH P-521, SEC1 uncompressed point first.
    MlKem1024P521PublicParams { ecdh_key: Box<[u8; 133]> = 133, ml_kem_key: Box<[u8; 1568]> = 1568 }
    /// ML-KEM-1024 + ECDH brainpoolP512r1, SEC1 uncompressed point first.
    MlKem1024BrainpoolP512PublicParams { ecdh_key: Box<[u8; 129]> = 129, ml_kem_key: Box<[u8; 1568]> = 1568 }
    /// ML-DSA-65 + Ed25519 (RFC 9980 §5.3.2.1).
    MlDsa65Ed25519PublicParams { ed25519: [u8; 32] = 32, ml_dsa: Box<[u8; 1952]> = 1952 }
    /// ML-DSA-87 + Ed448 (RFC 9980 §5.3.2.1).
    MlDsa87Ed448PublicParams { ed448: [u8; 57] = 57, ml_dsa: Box<[u8; 2592]> = 2592 }
    /// ML-DSA-65 + ECDSA P-384, SEC1 uncompressed point first.
    MlDsa65P384PublicParams { ecdsa: Box<[u8; 97]> = 97, ml_dsa: Box<[u8; 1952]> = 1952 }
    /// ML-DSA-65 + ECDSA brainpoolP384r1, SEC1 uncompressed point first.
    MlDsa65BrainpoolP384PublicParams { ecdsa: Box<[u8; 97]> = 97, ml_dsa: Box<[u8; 1952]> = 1952 }
    /// ML-DSA-87 + ECDSA P-521, SEC1 uncompressed point first.
    MlDsa87P521PublicParams { ecdsa: Box<[u8; 133]> = 133, ml_dsa: Box<[u8; 2592]> = 2592 }
    /// ML-DSA-87 + ECDSA brainpoolP512r1, SEC1 uncompressed point first.
    MlDsa87BrainpoolP512PublicParams { ecdsa: Box<[u8; 129]> = 129, ml_dsa: Box<[u8; 2592]> = 2592 }
    /// SLH-DSA-SHAKE-128s (RFC 9980 §6.2.2.1).
    SlhDsaShake128sPublicParams { key: [u8; 32] = 32 }
    /// SLH-DSA-SHAKE-128f (RFC 9980 §6.2.2.1).
    SlhDsaShake128fPublicParams { key: [u8; 32] = 32 }
    /// SLH-DSA-SHAKE-256s (RFC 9980 §6.2.2.1).
    SlhDsaShake256sPublicParams { key: [u8; 64] = 64 }
}

fn read_oid(r: &mut Reader) -> Result<(Bytes, ECCCurve)> {
    let oid = r.u8_prefixed("curve OID")?;
    let curve = ecc_curve_from_oid(&oid).unwrap_or_else(|| ECCCurve::Unknown(oid.to_vec()));
    Ok((oid, curve))
}

/// The 0x40-prefixed native point of the legacy 25519 encodings.
fn native_25519(point: &Mpi) -> Result<[u8; 32]> {
    match point.as_bytes().split_first() {
        Some((0x40, rest)) => Ok(rest
            .try_into()
            .map_err(|_| format_err!("invalid 25519 point"))?),
        _ => Err(format_err!("invalid 25519 point prefix")),
    }
}

/// LibrePGP's composite of ECDH and ML-KEM (draft-koch-librepgp-05
/// §5.6.7), for v5 keys. Not in rPGP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KyberPublicParams {
    curve: ECCCurve,
    /// As encoded: GnuPG prefixes the native key with 0x40 on Curve25519,
    /// not on X448; an uncompressed point on the others.
    ecdh_key: Mpi,
    parameters: ParameterSet,
    ml_kem_key: Bytes,
}

/// LibrePGP requires RFC 8410's Curve25519 OID here, not its own.
const X25519_OID: &[u8] = &[0x2b, 0x65, 0x6e];

impl KyberPublicParams {
    pub(crate) fn new(
        ecdh: &crate::crypto::ecdh::SecretKey,
        parameters: ParameterSet,
        ml_kem_key: &[u8],
    ) -> Result<Self> {
        Ok(Self {
            curve: ecdh.curve(),
            ecdh_key: ecdh.public_params()?.point(),
            parameters,
            ml_kem_key: Bytes::copy_from_slice(ml_kem_key),
        })
    }

    /// Reads the material.
    ///
    /// # Errors
    ///
    /// If it is malformed, or for a curve or ML-KEM size LibrePGP does not
    /// define.
    pub fn try_from_reader<B: BufRead>(r: B) -> Result<Self> {
        Self::parse(&mut reader_from(r)?)
    }

    fn parse(r: &mut Reader) -> Result<Self> {
        let oid = r.u8_prefixed("curve OID")?;
        let curve = if oid == X25519_OID {
            ECCCurve::Curve25519Legacy
        } else {
            ecc_curve_from_oid(&oid)
                .filter(|curve| *curve != ECCCurve::Curve25519Legacy)
                .ok_or_else(|| {
                    unsupported_err!("Kyber with curve OID {}", crate::util::hex(&oid))
                })?
        };
        Self::ecdh_of(&curve)?;
        let ecdh_key = Mpi::parse_with_sos(r, true)?;
        let len = usize::try_from(r.be_u32("ML-KEM key length")?)?;
        let parameters = ParameterSet::from_public_len(len)
            .ok_or_else(|| unsupported_err!("a Kyber key of {len} octets"))?;
        let params = Self {
            curve,
            ecdh_key,
            parameters,
            ml_kem_key: r.take(len, "ML-KEM key")?,
        };
        params.native_key()?;
        Ok(params)
    }

    /// ECDH over `curve`, if LibrePGP's Table 17 has it.
    pub(crate) fn ecdh_of(curve: &ECCCurve) -> Result<Ecdh> {
        match curve {
            ECCCurve::Curve25519Legacy => Some(Ecdh::Montgomery(Montgomery::X25519)),
            ECCCurve::Curve448Legacy => Some(Ecdh::Montgomery(Montgomery::X448)),
            ECCCurve::Secp256k1 => None,
            _ => Prime::from_curve(curve).map(Ecdh::Prime),
        }
        .ok_or_else(|| unsupported_err!("Kyber with {curve}"))
    }

    /// The curve.
    #[must_use]
    pub const fn curve(&self) -> &ECCCurve {
        &self.curve
    }

    /// The ML-KEM parameter set.
    #[must_use]
    pub const fn parameter_set(&self) -> ParameterSet {
        self.parameters
    }

    /// The ML-KEM encapsulation key.
    #[must_use]
    pub fn ml_kem_key(&self) -> &[u8] {
        &self.ml_kem_key
    }

    pub(crate) fn native_key(&self) -> Result<Vec<u8>> {
        self.native_point(&self.ecdh_key)
    }

    /// `point` as the KDF hashes it: without LibrePGP's 0x40 prefix.
    pub(crate) fn native_point(&self, point: &Mpi) -> Result<Vec<u8>> {
        Ok(match self.curve {
            ECCCurve::Curve25519Legacy => native_or_prefixed::<32>(point)?.to_vec(),
            ECCCurve::Curve448Legacy => native_or_prefixed::<56>(point)?.to_vec(),
            _ => point.as_bytes().to_vec(),
        })
    }

    /// An ephemeral point as GnuPG writes it, never prefixed.
    pub(crate) fn encode_point(&self, native: &[u8]) -> Mpi {
        match self.curve {
            ECCCurve::Curve25519Legacy | ECCCurve::Curve448Legacy => Mpi::sos(native),
            _ => Mpi::from_slice(native),
        }
    }

    fn oid(&self) -> Vec<u8> {
        match self.curve {
            ECCCurve::Curve25519Legacy => X25519_OID.to_vec(),
            _ => self.curve.oid(),
        }
    }
}

impl Serialize for KyberPublicParams {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        write_u8_prefixed(w, &self.oid())?;
        self.ecdh_key.to_writer(w)?;
        crate::util::write_be_u32(w, u32::try_from(self.ml_kem_key.len())?)?;
        Ok(w.write_all(&self.ml_kem_key)?)
    }

    fn write_len(&self) -> usize {
        self.oid()
            .len()
            .saturating_add(self.ecdh_key.write_len())
            .saturating_add(self.ml_kem_key.len())
            .saturating_add(5)
    }
}

/// A native 448 key from GnuPG's MPI: its leading zero octets dropped, and
/// perhaps prefixed with 0x40.
pub(crate) fn native_or_prefixed<const N: usize>(point: &Mpi) -> Result<[u8; N]> {
    let bytes = match point.as_bytes().split_first() {
        Some((0x40, rest)) if rest.len() == N => rest,
        _ => point.as_bytes(),
    };
    crate::util::left_pad(bytes, N)
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| format_err!("invalid Curve25519 or 448 point"))
}

fn prefixed_25519(key: &[u8; 32]) -> Mpi {
    let mut point = vec![0x40];
    point.extend_from_slice(key);
    Mpi::from_slice(&point)
}

impl RsaPublicParams {
    /// Reads the material.
    ///
    /// # Errors
    ///
    /// If the input ends early.
    pub fn try_from_reader<B: BufRead>(r: B) -> Result<Self> {
        Self::parse(&mut reader_from(r)?)
    }

    pub(crate) fn parse(r: &mut Reader) -> Result<Self> {
        Ok(Self {
            n: Mpi::parse(r)?,
            e: Mpi::parse(r)?,
        })
    }
}

impl DsaPublicParams {
    /// Reads the material.
    ///
    /// # Errors
    ///
    /// If the input ends early.
    pub fn try_from_reader<B: BufRead>(r: B) -> Result<Self> {
        Self::parse(&mut reader_from(r)?)
    }

    fn parse(r: &mut Reader) -> Result<Self> {
        Ok(Self {
            p: Mpi::parse(r)?,
            q: Mpi::parse(r)?,
            g: Mpi::parse(r)?,
            y: Mpi::parse(r)?,
        })
    }
}

impl ElgamalPublicParams {
    /// Reads the material; `encrypt_only` for algorithm 16.
    ///
    /// # Errors
    ///
    /// If the input ends early.
    pub fn try_from_reader<B: BufRead>(r: B, encrypt_only: bool) -> Result<Self> {
        Self::parse(&mut reader_from(r)?, encrypt_only)
    }

    fn parse(r: &mut Reader, encrypt_only: bool) -> Result<Self> {
        Ok(Self {
            p: Mpi::parse(r)?,
            g: Mpi::parse(r)?,
            y: Mpi::parse(r)?,
            encrypt_only,
        })
    }
}

impl EcdsaPublicParams {
    /// Reads the material; `len` is unused, as in rPGP.
    ///
    /// # Errors
    ///
    /// If the input ends early.
    pub fn try_from_reader<B: BufRead>(r: B, _len: Option<usize>) -> Result<Self> {
        Self::parse(&mut reader_from(r)?)
    }

    fn parse(r: &mut Reader) -> Result<Self> {
        let (_, curve) = read_oid(r)?;
        let key = Mpi::parse(r)?;
        if let Some(prime) = Prime::from_curve(&curve) {
            return Ok(Self::from_point(prime, key));
        }
        let mut opaque = Vec::new();
        key.to_writer(&mut opaque)?;
        Ok(Self::Unsupported {
            curve,
            opaque: opaque.into(),
        })
    }

    pub(crate) const fn from_point(prime: Prime, key: Mpi) -> Self {
        match prime {
            Prime::P256 => Self::P256 { key },
            Prime::P384 => Self::P384 { key },
            Prime::P521 => Self::P521 { key },
            Prime::K256 => Self::Secp256k1 { key },
            Prime::Bp256 => Self::Brainpool256 { key },
            Prime::Bp384 => Self::Brainpool384 { key },
            Prime::Bp512 => Self::Brainpool512 { key },
        }
    }

    /// The curve.
    #[must_use]
    pub fn curve(&self) -> ECCCurve {
        match self {
            Self::P256 { .. } => ECCCurve::P256,
            Self::P384 { .. } => ECCCurve::P384,
            Self::P521 { .. } => ECCCurve::P521,
            Self::Secp256k1 { .. } => ECCCurve::Secp256k1,
            Self::Brainpool256 { .. } => ECCCurve::BrainpoolP256r1,
            Self::Brainpool384 { .. } => ECCCurve::BrainpoolP384r1,
            Self::Brainpool512 { .. } => ECCCurve::BrainpoolP512r1,
            Self::Unsupported { curve, .. } => curve.clone(),
        }
    }

    /// Whether glomar implements the curve.
    #[must_use]
    pub const fn is_supported(&self) -> bool {
        !matches!(self, Self::Unsupported { .. })
    }

    /// The length of a secret scalar on the curve.
    #[must_use]
    pub const fn secret_key_length(&self) -> Option<usize> {
        match self {
            Self::P256 { .. } | Self::Secp256k1 { .. } | Self::Brainpool256 { .. } => Some(32),
            Self::P384 { .. } | Self::Brainpool384 { .. } => Some(48),
            Self::Brainpool512 { .. } => Some(64),
            Self::P521 { .. } => Some(66),
            Self::Unsupported { .. } => None,
        }
    }

    pub(crate) fn point(&self) -> &[u8] {
        match self {
            Self::P256 { key }
            | Self::P384 { key }
            | Self::P521 { key }
            | Self::Secp256k1 { key }
            | Self::Brainpool256 { key }
            | Self::Brainpool384 { key }
            | Self::Brainpool512 { key } => key.as_bytes(),
            Self::Unsupported { opaque, .. } => opaque,
        }
    }
}

impl Serialize for EcdsaPublicParams {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        write_u8_prefixed(w, &self.curve().oid())?;
        match self {
            Self::Unsupported { opaque, .. } => Ok(w.write_all(opaque)?),
            _ => Mpi::from_slice(self.point()).to_writer(w),
        }
    }

    fn write_len(&self) -> usize {
        let body = match self {
            Self::Unsupported { opaque, .. } => opaque.len(),
            _ => Mpi::from_slice(self.point()).write_len(),
        };
        self.curve()
            .oid()
            .len()
            .saturating_add(1)
            .saturating_add(body)
    }
}

impl EcdhPublicParams {
    /// Reads the material; `len` is unused, as in rPGP.
    ///
    /// # Errors
    ///
    /// If the input ends early, or for invalid KDF parameters.
    pub fn try_from_reader<B: BufRead>(r: B, _len: Option<usize>) -> Result<Self> {
        Self::parse(&mut reader_from(r)?)
    }

    fn parse(r: &mut Reader) -> Result<Self> {
        let (_, curve) = read_oid(r)?;
        let p = Mpi::parse_with_sos(r, curve == ECCCurve::Curve448Legacy)?;
        let kdf = r.u8_prefixed("ECDH KDF parameters")?;
        let mut kdf = Reader::new(kdf);
        let version = kdf.u8("ECDH KDF version")?;
        let hash = HashAlgorithm::from(kdf.u8("ECDH KDF hash")?);
        let alg_sym = SymmetricKeyAlgorithm::from(kdf.u8("ECDH KDF cipher")?);
        let ecdh_kdf_type = match version {
            1 => EcdhKdfType::Native,
            0xff => EcdhKdfType::Replaced {
                replacement_fingerprint: kdf.array("ECDH KDF fingerprint")?,
            },
            other => bail!("unknown ECDH KDF parameters version {other}"),
        };
        ensure!(kdf.is_empty(), "trailing ECDH KDF parameters");
        Ok(match curve {
            ECCCurve::Curve25519Legacy => Self::Curve25519Legacy {
                p: native_25519(&p)?,
                hash,
                alg_sym,
                ecdh_kdf_type,
            },
            _ if ecdh_kdf_type != EcdhKdfType::Native => {
                bail!("replaced ECDH KDF fingerprint on {curve}")
            }
            ECCCurve::P256 => Self::P256 { p, hash, alg_sym },
            ECCCurve::P384 => Self::P384 { p, hash, alg_sym },
            ECCCurve::P521 => Self::P521 { p, hash, alg_sym },
            ECCCurve::BrainpoolP256r1 => Self::Brainpool256 { p, hash, alg_sym },
            ECCCurve::BrainpoolP384r1 => Self::Brainpool384 { p, hash, alg_sym },
            ECCCurve::BrainpoolP512r1 => Self::Brainpool512 { p, hash, alg_sym },
            ECCCurve::Secp256k1 => Self::Secp256k1 { p, hash, alg_sym },
            ECCCurve::Curve448Legacy => Self::Curve448Legacy {
                p: native_or_prefixed(&p)?,
                hash,
                alg_sym,
            },
            curve => {
                let mut opaque = Vec::new();
                p.to_writer(&mut opaque)?;
                Self::Unsupported {
                    curve,
                    opaque: opaque.into(),
                    hash,
                    alg_sym,
                }
            }
        })
    }

    /// The curve.
    #[must_use]
    pub fn curve(&self) -> ECCCurve {
        match self {
            Self::Curve25519Legacy { .. } => ECCCurve::Curve25519Legacy,
            Self::P256 { .. } => ECCCurve::P256,
            Self::P384 { .. } => ECCCurve::P384,
            Self::P521 { .. } => ECCCurve::P521,
            Self::Brainpool256 { .. } => ECCCurve::BrainpoolP256r1,
            Self::Brainpool384 { .. } => ECCCurve::BrainpoolP384r1,
            Self::Brainpool512 { .. } => ECCCurve::BrainpoolP512r1,
            Self::Secp256k1 { .. } => ECCCurve::Secp256k1,
            Self::Curve448Legacy { .. } => ECCCurve::Curve448Legacy,
            Self::Unsupported { curve, .. } => curve.clone(),
        }
    }

    /// Whether glomar implements the curve.
    #[must_use]
    pub const fn is_supported(&self) -> bool {
        !matches!(self, Self::Unsupported { .. })
    }

    /// A SEC1 point on `prime`.
    pub(crate) const fn from_point(
        prime: Prime,
        p: Mpi,
        hash: HashAlgorithm,
        alg_sym: SymmetricKeyAlgorithm,
    ) -> Self {
        match prime {
            Prime::P256 => Self::P256 { p, hash, alg_sym },
            Prime::P384 => Self::P384 { p, hash, alg_sym },
            Prime::P521 => Self::P521 { p, hash, alg_sym },
            Prime::Bp256 => Self::Brainpool256 { p, hash, alg_sym },
            Prime::Bp384 => Self::Brainpool384 { p, hash, alg_sym },
            Prime::Bp512 => Self::Brainpool512 { p, hash, alg_sym },
            Prime::K256 => Self::Secp256k1 { p, hash, alg_sym },
        }
    }

    /// The KDF hash and key wrap cipher.
    pub(crate) const fn kdf(&self) -> (HashAlgorithm, SymmetricKeyAlgorithm) {
        match self {
            Self::Curve25519Legacy { hash, alg_sym, .. }
            | Self::P256 { hash, alg_sym, .. }
            | Self::P384 { hash, alg_sym, .. }
            | Self::P521 { hash, alg_sym, .. }
            | Self::Brainpool256 { hash, alg_sym, .. }
            | Self::Brainpool384 { hash, alg_sym, .. }
            | Self::Brainpool512 { hash, alg_sym, .. }
            | Self::Secp256k1 { hash, alg_sym, .. }
            | Self::Curve448Legacy { hash, alg_sym, .. }
            | Self::Unsupported { hash, alg_sym, .. } => (*hash, *alg_sym),
        }
    }

    /// The point as encoded in the MPI.
    pub(crate) fn point(&self) -> Mpi {
        match self {
            Self::Curve25519Legacy { p, .. } => prefixed_25519(p),
            Self::P256 { p, .. }
            | Self::P384 { p, .. }
            | Self::P521 { p, .. }
            | Self::Brainpool256 { p, .. }
            | Self::Brainpool384 { p, .. }
            | Self::Brainpool512 { p, .. }
            | Self::Secp256k1 { p, .. } => p.clone(),
            Self::Curve448Legacy { p, .. } => Mpi::sos(p),
            Self::Unsupported { opaque, .. } => {
                Mpi::parse(&mut Reader::new(opaque.clone())).unwrap_or_default()
            }
        }
    }

    fn kdf_params(&self) -> Vec<u8> {
        let (hash, sym) = self.kdf();
        match self {
            Self::Curve25519Legacy {
                ecdh_kdf_type:
                    EcdhKdfType::Replaced {
                        replacement_fingerprint,
                    },
                ..
            } => [
                &[0xff, hash.into(), sym.into()],
                replacement_fingerprint.as_slice(),
            ]
            .concat(),
            _ => vec![1, hash.into(), sym.into()],
        }
    }
}

impl Serialize for EcdhPublicParams {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        write_u8_prefixed(w, &self.curve().oid())?;
        match self {
            Self::Unsupported { opaque, .. } => w.write_all(opaque)?,
            _ => self.point().to_writer(w)?,
        }
        write_u8_prefixed(w, &self.kdf_params())
    }

    fn write_len(&self) -> usize {
        let point = match self {
            Self::Unsupported { opaque, .. } => opaque.len(),
            _ => self.point().write_len(),
        };
        self.curve()
            .oid()
            .len()
            .saturating_add(point)
            .saturating_add(self.kdf_params().len())
            .saturating_add(2)
    }
}

impl EddsaLegacyPublicParams {
    /// Reads the material; `len` is unused, as in rPGP.
    ///
    /// # Errors
    ///
    /// If the input ends early or the point is malformed.
    pub fn try_from_reader<B: BufRead>(r: B, _len: Option<usize>) -> Result<Self> {
        Self::parse(&mut reader_from(r)?)
    }

    fn parse(r: &mut Reader) -> Result<Self> {
        let (_, curve) = read_oid(r)?;
        let point = Mpi::parse_with_sos(r, curve == ECCCurve::Ed448Legacy)?;
        Ok(match curve {
            ECCCurve::Ed25519Legacy => Self::Ed25519 {
                key: native_25519(&point)?,
            },
            ECCCurve::Ed448Legacy => Self::Ed448 {
                key: native_or_prefixed(&point)?,
            },
            curve => {
                let mut opaque = Vec::new();
                point.to_writer(&mut opaque)?;
                Self::Unsupported {
                    curve,
                    opaque: opaque.into(),
                }
            }
        })
    }

    /// The curve.
    #[must_use]
    pub fn curve(&self) -> ECCCurve {
        match self {
            Self::Ed25519 { .. } => ECCCurve::Ed25519Legacy,
            Self::Ed448 { .. } => ECCCurve::Ed448Legacy,
            Self::Unsupported { curve, .. } => curve.clone(),
        }
    }
}

impl Serialize for EddsaLegacyPublicParams {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        write_u8_prefixed(w, &self.curve().oid())?;
        match self {
            Self::Ed25519 { key } => prefixed_25519(key).to_writer(w),
            Self::Ed448 { key } => Mpi::sos(key).to_writer(w),
            Self::Unsupported { opaque, .. } => Ok(w.write_all(opaque)?),
        }
    }

    fn write_len(&self) -> usize {
        let body = match self {
            Self::Ed25519 { .. } => 35,
            Self::Ed448 { key } => Mpi::sos(key).write_len(),
            Self::Unsupported { opaque, .. } => opaque.len(),
        };
        self.curve()
            .oid()
            .len()
            .saturating_add(1)
            .saturating_add(body)
    }
}

impl Serialize for RsaPublicParams {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        self.n.to_writer(w)?;
        self.e.to_writer(w)
    }

    fn write_len(&self) -> usize {
        self.n.write_len().saturating_add(self.e.write_len())
    }
}

impl Serialize for DsaPublicParams {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        [&self.p, &self.q, &self.g, &self.y]
            .iter()
            .try_for_each(|m| m.to_writer(w))
    }

    fn write_len(&self) -> usize {
        [&self.p, &self.q, &self.g, &self.y]
            .iter()
            .map(Serialize::write_len)
            .fold(0, usize::saturating_add)
    }
}

impl Serialize for ElgamalPublicParams {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        [&self.p, &self.g, &self.y]
            .iter()
            .try_for_each(|m| m.to_writer(w))
    }

    fn write_len(&self) -> usize {
        [&self.p, &self.g, &self.y]
            .iter()
            .map(Serialize::write_len)
            .fold(0, usize::saturating_add)
    }
}

impl PublicParams {
    /// Reads `alg`'s material; `len` is the v6 material length, if known.
    ///
    /// # Errors
    ///
    /// If the input ends early or is malformed.
    pub fn try_from_reader<B: BufRead>(
        alg: PublicKeyAlgorithm,
        len: Option<usize>,
        r: B,
    ) -> Result<Self> {
        let mut r = reader_from(r)?;
        Self::parse(alg, len, &mut r)
    }

    pub(crate) fn parse(
        alg: PublicKeyAlgorithm,
        len: Option<usize>,
        r: &mut Reader,
    ) -> Result<Self> {
        let Some(len) = len else {
            return Self::parse_material(alg, r);
        };
        let mut inner = Reader::new(r.take(len, "public key material")?);
        let params = Self::parse_material(alg, &mut inner)?;
        ensure!(inner.is_empty(), "trailing public key material");
        Ok(params)
    }

    fn parse_material(alg: PublicKeyAlgorithm, r: &mut Reader) -> Result<Self> {
        use PublicKeyAlgorithm as A;
        Ok(match alg {
            A::RSA | A::RSAEncrypt | A::RSASign => Self::RSA(RsaPublicParams::parse(r)?),
            A::DSA => Self::DSA(DsaPublicParams::parse(r)?),
            A::ElgamalEncrypt => Self::Elgamal(ElgamalPublicParams::parse(r, true)?),
            A::Elgamal => Self::Elgamal(ElgamalPublicParams::parse(r, false)?),
            A::ECDSA => Self::ECDSA(EcdsaPublicParams::parse(r)?),
            A::ECDH => Self::ECDH(EcdhPublicParams::parse(r)?),
            A::EdDSALegacy => Self::EdDSALegacy(EddsaLegacyPublicParams::parse(r)?),
            A::Ed25519 => Self::Ed25519(Ed25519PublicParams::parse(r)?),
            A::Ed448 => Self::Ed448(Ed448PublicParams::parse(r)?),
            A::X25519 => Self::X25519(X25519PublicParams::parse(r)?),
            A::X448 => Self::X448(X448PublicParams::parse(r)?),
            A::Kyber => {
                let mut data = r.clone();
                match KyberPublicParams::parse(r) {
                    Err(Error::Unsupported { .. }) => {
                        r.rest();
                        Self::Unknown { data: data.rest() }
                    }
                    params => Self::Kyber(params?),
                }
            }
            A::MlKem768X25519 => Self::MlKem768X25519(MlKem768X25519PublicParams::parse(r)?),
            A::MlKem1024X448 => Self::MlKem1024X448(MlKem1024X448PublicParams::parse(r)?),
            A::MlKem768P384 => Self::MlKem768P384(MlKem768P384PublicParams::parse(r)?),
            A::MlKem768BrainpoolP384 => {
                Self::MlKem768BrainpoolP384(MlKem768BrainpoolP384PublicParams::parse(r)?)
            }
            A::MlKem1024P521 => Self::MlKem1024P521(MlKem1024P521PublicParams::parse(r)?),
            A::MlKem1024BrainpoolP512 => {
                Self::MlKem1024BrainpoolP512(MlKem1024BrainpoolP512PublicParams::parse(r)?)
            }
            A::MlDsa65Ed25519 => Self::MlDsa65Ed25519(MlDsa65Ed25519PublicParams::parse(r)?),
            A::MlDsa87Ed448 => Self::MlDsa87Ed448(MlDsa87Ed448PublicParams::parse(r)?),
            A::MlDsa65P384 => Self::MlDsa65P384(MlDsa65P384PublicParams::parse(r)?),
            A::MlDsa65BrainpoolP384 => {
                Self::MlDsa65BrainpoolP384(MlDsa65BrainpoolP384PublicParams::parse(r)?)
            }
            A::MlDsa87P521 => Self::MlDsa87P521(MlDsa87P521PublicParams::parse(r)?),
            A::MlDsa87BrainpoolP512 => {
                Self::MlDsa87BrainpoolP512(MlDsa87BrainpoolP512PublicParams::parse(r)?)
            }
            A::SlhDsaShake128s => Self::SlhDsaShake128s(SlhDsaShake128sPublicParams::parse(r)?),
            A::SlhDsaShake128f => Self::SlhDsaShake128f(SlhDsaShake128fPublicParams::parse(r)?),
            A::SlhDsaShake256s => Self::SlhDsaShake256s(SlhDsaShake256sPublicParams::parse(r)?),
            _ => Self::Unknown { data: r.rest() },
        })
    }

    /// The default hash for signatures by this key (as rPGP chooses).
    #[must_use]
    pub const fn hash_alg(&self) -> HashAlgorithm {
        match self {
            Self::ECDSA(
                EcdsaPublicParams::P384 { .. } | EcdsaPublicParams::Brainpool384 { .. },
            )
            | Self::MlDsa65P384(_)
            | Self::MlDsa65BrainpoolP384(_) => HashAlgorithm::Sha384,
            Self::ECDSA(
                EcdsaPublicParams::P521 { .. } | EcdsaPublicParams::Brainpool512 { .. },
            )
            | Self::EdDSALegacy(EddsaLegacyPublicParams::Ed448 { .. })
            | Self::MlDsa87P521(_)
            | Self::MlDsa87BrainpoolP512(_) => HashAlgorithm::Sha512,
            Self::Ed448(_) | Self::MlDsa87Ed448(_) | Self::SlhDsaShake256s(_) => {
                HashAlgorithm::Sha3_512
            }
            Self::MlDsa65Ed25519(_) | Self::SlhDsaShake128s(_) | Self::SlhDsaShake128f(_) => {
                HashAlgorithm::Sha3_256
            }
            _ => HashAlgorithm::Sha256,
        }
    }

    /// Whether this is the material of `alg`.
    pub(crate) const fn matches(&self, alg: PublicKeyAlgorithm) -> bool {
        use PublicKeyAlgorithm as A;
        matches!(
            (self, alg),
            (Self::RSA(_), A::RSA | A::RSAEncrypt | A::RSASign)
                | (Self::DSA(_), A::DSA)
                | (Self::Elgamal(_), A::Elgamal | A::ElgamalEncrypt)
                | (Self::ECDSA(_), A::ECDSA)
                | (Self::ECDH(_), A::ECDH)
                | (Self::EdDSALegacy(_), A::EdDSALegacy)
                | (Self::Ed25519(_), A::Ed25519)
                | (Self::Ed448(_), A::Ed448)
                | (Self::X25519(_), A::X25519)
                | (Self::X448(_), A::X448)
                | (Self::Kyber(_), A::Kyber)
                | (Self::MlKem768X25519(_), A::MlKem768X25519)
                | (Self::MlKem1024X448(_), A::MlKem1024X448)
                | (Self::MlKem768P384(_), A::MlKem768P384)
                | (Self::MlKem768BrainpoolP384(_), A::MlKem768BrainpoolP384)
                | (Self::MlKem1024P521(_), A::MlKem1024P521)
                | (Self::MlKem1024BrainpoolP512(_), A::MlKem1024BrainpoolP512)
                | (Self::MlDsa65Ed25519(_), A::MlDsa65Ed25519)
                | (Self::MlDsa87Ed448(_), A::MlDsa87Ed448)
                | (Self::MlDsa65P384(_), A::MlDsa65P384)
                | (Self::MlDsa65BrainpoolP384(_), A::MlDsa65BrainpoolP384)
                | (Self::MlDsa87P521(_), A::MlDsa87P521)
                | (Self::MlDsa87BrainpoolP512(_), A::MlDsa87BrainpoolP512)
                | (Self::SlhDsaShake128s(_), A::SlhDsaShake128s)
                | (Self::SlhDsaShake128f(_), A::SlhDsaShake128f)
                | (Self::SlhDsaShake256s(_), A::SlhDsaShake256s)
                | (Self::Unknown { .. }, _)
        )
    }
}

impl Serialize for PublicParams {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        match self {
            Self::RSA(p) => p.to_writer(w),
            Self::DSA(p) => p.to_writer(w),
            Self::ECDSA(p) => p.to_writer(w),
            Self::ECDH(p) => p.to_writer(w),
            Self::Elgamal(p) => p.to_writer(w),
            Self::EdDSALegacy(p) => p.to_writer(w),
            Self::Ed25519(p) => p.to_writer(w),
            Self::X25519(p) => p.to_writer(w),
            Self::X448(p) => p.to_writer(w),
            Self::Ed448(p) => p.to_writer(w),
            Self::Kyber(p) => p.to_writer(w),
            Self::MlKem768X25519(p) => p.to_writer(w),
            Self::MlKem1024X448(p) => p.to_writer(w),
            Self::MlKem768P384(p) => p.to_writer(w),
            Self::MlKem768BrainpoolP384(p) => p.to_writer(w),
            Self::MlKem1024P521(p) => p.to_writer(w),
            Self::MlKem1024BrainpoolP512(p) => p.to_writer(w),
            Self::MlDsa65Ed25519(p) => p.to_writer(w),
            Self::MlDsa87Ed448(p) => p.to_writer(w),
            Self::MlDsa65P384(p) => p.to_writer(w),
            Self::MlDsa65BrainpoolP384(p) => p.to_writer(w),
            Self::MlDsa87P521(p) => p.to_writer(w),
            Self::MlDsa87BrainpoolP512(p) => p.to_writer(w),
            Self::SlhDsaShake128s(p) => p.to_writer(w),
            Self::SlhDsaShake128f(p) => p.to_writer(w),
            Self::SlhDsaShake256s(p) => p.to_writer(w),
            Self::Unknown { data } => Ok(w.write_all(data)?),
        }
    }

    fn write_len(&self) -> usize {
        match self {
            Self::RSA(p) => p.write_len(),
            Self::DSA(p) => p.write_len(),
            Self::ECDSA(p) => p.write_len(),
            Self::ECDH(p) => p.write_len(),
            Self::Elgamal(p) => p.write_len(),
            Self::EdDSALegacy(p) => p.write_len(),
            Self::Ed25519(p) => p.write_len(),
            Self::X25519(p) => p.write_len(),
            Self::X448(p) => p.write_len(),
            Self::Ed448(p) => p.write_len(),
            Self::Kyber(p) => p.write_len(),
            Self::MlKem768X25519(p) => p.write_len(),
            Self::MlKem1024X448(p) => p.write_len(),
            Self::MlKem768P384(p) => p.write_len(),
            Self::MlKem768BrainpoolP384(p) => p.write_len(),
            Self::MlKem1024P521(p) => p.write_len(),
            Self::MlKem1024BrainpoolP512(p) => p.write_len(),
            Self::MlDsa65Ed25519(p) => p.write_len(),
            Self::MlDsa87Ed448(p) => p.write_len(),
            Self::MlDsa65P384(p) => p.write_len(),
            Self::MlDsa65BrainpoolP384(p) => p.write_len(),
            Self::MlDsa87P521(p) => p.write_len(),
            Self::MlDsa87BrainpoolP512(p) => p.write_len(),
            Self::SlhDsaShake128s(p) => p.write_len(),
            Self::SlhDsaShake128f(p) => p.write_len(),
            Self::SlhDsaShake256s(p) => p.write_len(),
            Self::Unknown { data } => data.len(),
        }
    }
}
