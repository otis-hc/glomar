//! ECDH (RFC 9580 §11.5, RFC 6637) on Curve25519, the NIST curves,
//! Brainpool's, and GnuPG's secp256k1 and X448: One-Pass Diffie-Hellman, the
//! OpenPGP KDF and AES key wrap.

use std::io::Write;

use bytes::{Bytes, BytesMut};
use glomar::zeroize::Zeroizing;

use crate::secret::Secret;

use crate::crypto::Decryptor;
use crate::crypto::aes_kw;
use crate::crypto::ec::{Montgomery, Prime};
use crate::crypto::ecc_curve::ECCCurve;
use crate::crypto::hash::HashAlgorithm;
use crate::crypto::public_key::PublicKeyAlgorithm;
use crate::crypto::sym::SymmetricKeyAlgorithm;
use crate::crypto::x448;
use crate::errors::Result;
use crate::ser::Serialize;

use crate::types::{EcdhKdfType, EcdhPublicParams, Mpi, PkeskBytes, native_or_prefixed};

/// The 20 octets of "Anonymous Sender" padded with spaces.
const ANONYMOUS_SENDER: &[u8; 20] = b"Anonymous Sender    ";

/// A Curve25519 secret in the legacy ECDH encoding.
#[derive(Clone, PartialEq, Eq)]
pub struct Curve25519Legacy(Secret<[u8; 32]>);

impl std::fmt::Debug for Curve25519Legacy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Curve25519Legacy(***)")
    }
}

impl Curve25519Legacy {
    /// A fresh secret from `rng`, clamped as RFC 9580 §5.5.5.6.1.1 requires.
    pub fn generate<R: rand_core::CryptoRng + rand_core::RngCore>(mut rng: R) -> Self {
        let mut secret = Zeroizing::new([0; 32]);
        secret.copy_from_slice(&Montgomery::X25519.generate(&mut rng));
        Self(secret.into())
    }

    /// The native (little-endian) X25519 secret.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The secret as OpenPGP stores it: big-endian, so reversed.
    #[must_use]
    pub fn to_bytes_rev(&self) -> [u8; 32] {
        let mut out = *self.0;
        out.reverse();
        out
    }

    /// The secret from OpenPGP's big-endian MPI contents.
    ///
    /// # Errors
    ///
    /// If longer than 32 octets.
    pub fn try_from_bytes_rev(bytes: &[u8]) -> Result<Self> {
        let padded = crate::util::left_pad(bytes, 32)
            .ok_or_else(|| format_err!("Curve25519 secret too long"))?;
        let mut secret = Zeroizing::new([0; 32]);
        secret.copy_from_slice(&padded);
        secret.reverse();
        Ok(Self(secret.into()))
    }
}

/// An ECDH secret key.
#[derive(Clone, PartialEq, Eq)]
#[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
pub enum SecretKey {
    Curve25519Legacy(Curve25519Legacy),
    P256 {
        secret: zeroize::Zeroizing<Vec<u8>>,
    },
    P384 {
        secret: zeroize::Zeroizing<Vec<u8>>,
    },
    P521 {
        secret: zeroize::Zeroizing<Vec<u8>>,
    },
    Brainpool256 {
        secret: zeroize::Zeroizing<Vec<u8>>,
    },
    Brainpool384 {
        secret: zeroize::Zeroizing<Vec<u8>>,
    },
    Brainpool512 {
        secret: zeroize::Zeroizing<Vec<u8>>,
    },
    /// GnuPG's. Not in rPGP.
    Secp256k1 {
        secret: zeroize::Zeroizing<Vec<u8>>,
    },
    /// GnuPG's X448 (`cv448`), native. Not in rPGP.
    Curve448Legacy(x448::SecretKey),
    Unsupported {
        curve: ECCCurve,
        mpi_data: BytesMut,
    },
}

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ecdh::SecretKey({})", self.curve())
    }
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
        match curve {
            ECCCurve::Curve25519Legacy => {
                return Ok(Self::Curve25519Legacy(Curve25519Legacy::generate(rng)));
            }
            ECCCurve::Curve448Legacy => {
                return Ok(Self::Curve448Legacy(x448::SecretKey::generate(rng)));
            }
            _ => {}
        }
        let prime = Prime::from_curve(curve).ok_or_else(|| unsupported_err!("ECDH on {curve}"))?;
        Ok(Self::from_scalar(
            prime,
            zeroize::Zeroizing::new(core::mem::take(&mut *prime.generate(&mut rng)?)),
        ))
    }

    const fn from_scalar(prime: Prime, secret: zeroize::Zeroizing<Vec<u8>>) -> Self {
        match prime {
            Prime::P256 => Self::P256 { secret },
            Prime::P384 => Self::P384 { secret },
            Prime::P521 => Self::P521 { secret },
            Prime::Bp256 => Self::Brainpool256 { secret },
            Prime::Bp384 => Self::Brainpool384 { secret },
            Prime::Bp512 => Self::Brainpool512 { secret },
            Prime::K256 => Self::Secp256k1 { secret },
        }
    }

    pub(crate) fn scalar(&self) -> Option<(Prime, &[u8])> {
        Some(match self {
            Self::P256 { secret } => (Prime::P256, secret.as_slice()),
            Self::P384 { secret } => (Prime::P384, secret.as_slice()),
            Self::P521 { secret } => (Prime::P521, secret.as_slice()),
            Self::Brainpool256 { secret } => (Prime::Bp256, secret.as_slice()),
            Self::Brainpool384 { secret } => (Prime::Bp384, secret.as_slice()),
            Self::Brainpool512 { secret } => (Prime::Bp512, secret.as_slice()),
            Self::Secp256k1 { secret } => (Prime::K256, secret.as_slice()),
            Self::Curve25519Legacy(_) | Self::Curve448Legacy(_) | Self::Unsupported { .. } => {
                return None;
            }
        })
    }

    /// The curve.
    #[must_use]
    pub fn curve(&self) -> ECCCurve {
        match (self, self.scalar()) {
            (Self::Curve25519Legacy(_), _) => ECCCurve::Curve25519Legacy,
            (Self::Curve448Legacy(_), _) => ECCCurve::Curve448Legacy,
            (Self::Unsupported { curve, .. }, _) => curve.clone(),
            (_, Some((prime, _))) => prime.curve(),
            (_, None) => ECCCurve::Unknown(Vec::new()),
        }
    }

    /// The secret as OpenPGP stores it, big-endian.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        match (self, self.scalar()) {
            (Self::Curve25519Legacy(k), _) => k.to_bytes_rev().to_vec(),
            (Self::Curve448Legacy(k), _) => k.as_bytes().to_vec(),
            (Self::Unsupported { mpi_data, .. }, _) => mpi_data.to_vec(),
            (_, Some((_, secret))) => secret.to_vec(),
            (_, None) => Vec::new(),
        }
    }

    /// The key from the MPI contents of `public`'s curve.
    pub(crate) fn from_mpi(public: &EcdhPublicParams, mpi: &[u8]) -> Result<Self> {
        Self::from_native_or_mpi(&public.curve(), mpi)
    }

    /// The key on `curve` from its MPI contents: native for X448,
    /// big-endian otherwise.
    pub(crate) fn from_native_or_mpi(curve: &ECCCurve, mpi: &[u8]) -> Result<Self> {
        match curve {
            ECCCurve::Curve25519Legacy => {
                return Ok(Self::Curve25519Legacy(
                    Curve25519Legacy::try_from_bytes_rev(mpi)?,
                ));
            }
            // Unlike Curve25519's, GnuPG's X448 secret is native.
            ECCCurve::Curve448Legacy => {
                let secret = crate::util::left_pad(mpi, x448::KEY_LEN)
                    .and_then(|s| <[u8; x448::KEY_LEN]>::try_from(s.as_slice()).ok())
                    .map(Zeroizing::new)
                    .ok_or_else(|| format_err!("X448 secret too long"))?;
                return Ok(Self::Curve448Legacy(x448::SecretKey::try_from_bytes(
                    *secret,
                )?));
            }
            _ => {}
        }
        let Some(prime) = Prime::from_curve(curve) else {
            return Ok(Self::Unsupported {
                curve: curve.clone(),
                mpi_data: BytesMut::from(mpi),
            });
        };
        let secret = crate::util::left_pad(mpi, prime.field_len())
            .map(zeroize::Zeroizing::new)
            .ok_or_else(|| format_err!("ECDH secret too long"))?;
        Ok(Self::from_scalar(prime, secret))
    }

    /// The public key, with the curve's default KDF parameters.
    pub(crate) fn public_params(&self) -> Result<EcdhPublicParams> {
        let curve = self.curve();
        let (hash, alg_sym) = (curve.hash_algo()?, curve.sym_algo()?);
        if let Self::Curve25519Legacy(k) = self {
            let public = Montgomery::X25519.public(k.as_bytes())?;
            return Ok(EcdhPublicParams::Curve25519Legacy {
                p: public
                    .try_into()
                    .map_err(|_| format_err!("X25519 public key"))?,
                hash,
                alg_sym,
                ecdh_kdf_type: EcdhKdfType::Native,
            });
        }
        if let Self::Curve448Legacy(k) = self {
            return Ok(EcdhPublicParams::Curve448Legacy {
                p: crate::types::X448PublicParams::from(k).key,
                hash,
                alg_sym,
            });
        }
        let (prime, secret) = self
            .scalar()
            .ok_or_else(|| unsupported_err!("ECDH on {curve}"))?;
        let p = Mpi::from_slice(&prime.public_point(secret)?);
        Ok(EcdhPublicParams::from_point(prime, p, hash, alg_sym))
    }

    /// The shared secret with the ephemeral point `point`, without the 0x40
    /// prefix of Curve25519.
    pub(crate) fn agree(&self, point: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if let Self::Curve25519Legacy(k) = self {
            return Montgomery::X25519.agree(k.as_bytes(), point);
        }
        if let Self::Curve448Legacy(k) = self {
            let point = native_or_prefixed::<{ x448::KEY_LEN }>(&Mpi::from_slice(point))?;
            return k.agree(&point);
        }
        let (prime, secret) = self
            .scalar()
            .ok_or_else(|| unsupported_err!("ECDH on {}", self.curve()))?;
        prime.agree(secret, point)
    }
}

impl TryFrom<&SecretKey> for EcdhPublicParams {
    type Error = crate::errors::Error;

    fn try_from(key: &SecretKey) -> Result<Self> {
        key.public_params()
    }
}

impl SecretKey {
    fn mpi(&self) -> Mpi {
        match self {
            Self::Curve448Legacy(k) => Mpi::sos(k.as_bytes()),
            _ => Mpi::from_slice(&self.to_bytes()),
        }
    }
}

impl Serialize for SecretKey {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        self.mpi().to_writer(w)
    }

    fn write_len(&self) -> usize {
        self.mpi().write_len()
    }
}

/// The PKESK fields of an ECDH encryption.
#[derive(Debug)]
pub struct EncryptionFields<'a> {
    /// The ephemeral point.
    pub public_point: &'a Mpi,
    /// The wrapped session key.
    pub encrypted_session_key: &'a [u8],
    /// The KDF hash.
    pub hash: HashAlgorithm,
    /// The key wrap cipher.
    pub alg_sym: SymmetricKeyAlgorithm,
    /// The curve.
    pub curve: ECCCurve,
    /// The fingerprint the KDF names (the recipient's, or its replacement).
    pub fingerprint: &'a [u8],
}

impl Decryptor for SecretKey {
    type EncryptionFields<'a> = EncryptionFields<'a>;

    fn decrypt(&self, data: EncryptionFields<'_>) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        let point = data.public_point.as_bytes();
        let point = match self {
            Self::Curve25519Legacy(_) => point
                .strip_prefix(&[0x40])
                .ok_or_else(|| format_err!("invalid Curve25519 ephemeral point"))?,
            _ => point,
        };
        let shared = self.agree(point)?;
        derive_session_key(
            &shared,
            data.encrypted_session_key,
            data.alg_sym.key_size(),
            data.curve,
            data.hash,
            data.alg_sym,
            data.fingerprint,
        )
    }
}

/// The KDF parameters of RFC 9580 §11.5, without the curve's KDF type.
#[must_use]
pub fn build_ecdh_param(
    oid: &[u8],
    alg_sym: SymmetricKeyAlgorithm,
    hash: HashAlgorithm,
    fingerprint: &[u8],
) -> Vec<u8> {
    let mut param = Vec::with_capacity(
        oid.len()
            .saturating_add(fingerprint.len())
            .saturating_add(26),
    );
    param.push(u8::try_from(oid.len()).unwrap_or(u8::MAX));
    param.extend_from_slice(oid);
    param.push(PublicKeyAlgorithm::ECDH.into());
    param.extend_from_slice(&[3, 1, hash.into(), alg_sym.into()]);
    param.extend_from_slice(ANONYMOUS_SENDER);
    param.extend_from_slice(fingerprint);
    param
}

/// The KDF of RFC 9580 §11.4: `Hash(00 00 00 01 || X || param)`, cut to
/// `length` octets.
///
/// # Errors
///
/// For an unsupported or legacy hash (RFC 9580 §11.5), or one shorter than
/// `length`.
pub fn kdf(hash: HashAlgorithm, x: &[u8], length: usize, param: &[u8]) -> Result<Vec<u8>> {
    ensure!(!hash.is_legacy(), "ECDH KDF with {hash}");
    let mut hasher = hash.new_hasher()?;
    hasher.update(&[0, 0, 0, 1]);
    hasher.update(x);
    hasher.update(param);
    let mut digest = hasher.finish()?;
    ensure!(
        digest.len() >= length,
        "{hash} too short for a {length}-octet KEK"
    );
    digest.truncate(length);
    Ok(digest)
}

/// Unwraps the session key encoding from the shared secret `shared`.
///
/// # Errors
///
/// If the KEK does not unwrap the key or its padding is invalid.
#[allow(clippy::needless_pass_by_value, reason = "rPGP's signature")]
pub fn derive_session_key(
    shared: &[u8],
    encrypted_session_key: &[u8],
    key_len: usize,
    curve: ECCCurve,
    hash: HashAlgorithm,
    alg_sym: SymmetricKeyAlgorithm,
    fingerprint: &[u8],
) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    let param = build_ecdh_param(&curve.oid(), alg_sym, hash, fingerprint);
    let kek = Zeroizing::new(kdf(hash, shared, key_len, &param)?);
    let padded = aes_kw::unwrap(&kek, encrypted_session_key)?;
    unpad_pkcs5(&padded)
}

/// Encrypts the session key encoding `plaintext` to `params`, for the
/// recipient `fingerprint`.
///
/// # Errors
///
/// For an unsupported curve or KDF parameters.
pub fn encrypt<R: rand_core::CryptoRng + rand_core::RngCore>(
    _rng: R,
    params: &EcdhPublicParams,
    fingerprint: &[u8],
    plaintext: &[u8],
) -> Result<PkeskBytes> {
    let (hash, alg_sym) = params.kdf();
    ensure!(
        matches!(
            alg_sym,
            SymmetricKeyAlgorithm::AES128
                | SymmetricKeyAlgorithm::AES192
                | SymmetricKeyAlgorithm::AES256
        ),
        "ECDH key wrap with {alg_sym:?}"
    );
    let fingerprint = match params {
        EcdhPublicParams::Curve25519Legacy {
            ecdh_kdf_type: EcdhKdfType::Replaced { .. },
            ..
        } => bail!("refusing to encrypt to a forwarding key"),
        _ => fingerprint,
    };
    let (public_point, shared) = match params {
        EcdhPublicParams::Curve25519Legacy { p, .. } => {
            let (eph, shared) = Montgomery::X25519.encapsulate(p)?;
            (Mpi::from_slice(&[&[0x40], eph.as_slice()].concat()), shared)
        }
        EcdhPublicParams::Curve448Legacy { p, .. } => {
            let (eph, shared) = Montgomery::X448.encapsulate(p)?;
            (Mpi::sos(&eph), shared)
        }
        other => {
            let (eph, shared) = Prime::from_curve(&other.curve())
                .ok_or_else(|| unsupported_err!("ECDH on {}", other.curve()))?
                .encapsulate(other.point().as_bytes())?;
            (Mpi::from_slice(&eph), shared)
        }
    };
    let param = build_ecdh_param(&params.curve().oid(), alg_sym, hash, fingerprint);
    let kek = Zeroizing::new(kdf(hash, &shared, alg_sym.key_size(), &param)?);
    let wrapped = aes_kw::wrap(&kek, &pad_pkcs5(plaintext))?;
    Ok(PkeskBytes::Ecdh {
        public_point,
        encrypted_session_key: Bytes::from(wrapped),
    })
}

/// PKCS#5 padding to a multiple of 8 octets (RFC 8018 §6.1.1).
fn pad_pkcs5(data: &[u8]) -> Zeroizing<Vec<u8>> {
    let pad = data
        .len()
        .saturating_add(1)
        .next_multiple_of(8)
        .saturating_sub(data.len());
    let mut out = Zeroizing::new(data.to_vec());
    out.extend(std::iter::repeat_n(u8::try_from(pad).unwrap_or(8), pad));
    out
}

/// Removes PKCS#5 padding, which RFC 9580 §11.5 lets run past 8 octets to
/// hide the key size: 21, 13 and 5 octets pad every AES key to 40.
fn unpad_pkcs5(data: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    let pad = usize::from(
        *data
            .last()
            .ok_or_else(|| format_err!("empty ECDH session key"))?,
    );
    ensure!(
        pad > 0 && pad < data.len() && data.len().is_multiple_of(8),
        "invalid ECDH session key padding"
    );
    let (body, padding) = data.split_at(data.len().saturating_sub(pad));
    ensure!(
        padding.iter().all(|&b| usize::from(b) == pad),
        "invalid ECDH session key padding"
    );
    Ok(zeroize::Zeroizing::new(body.to_vec()))
}
