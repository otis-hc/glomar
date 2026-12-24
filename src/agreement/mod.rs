//! Key agreement: X25519 and X448 (RFC 7748), and ECDH (SEC 1 §3.3.1,
//! SP 800-56A §5.7.1.2) on P-256, P-384, P-521, secp256k1 and
//! brainpoolP256r1, P384r1 and P512r1 (RFC 5639).
//!
//! ECDH on GOST R 34.10-2012's curves (RFC 9367) has little-endian keys and
//! secrets: see [`ECDH_GC256A`].
//!
//! ECDH public keys are uncompressed SEC 1 points, `0x04 || X || Y`, and
//! shared secrets the big-endian x-coordinate, as in `ring`. Peer keys are
//! fully validated: both coordinates below p and the point on the curve.
//!
//! `aws-lc-rs`'s reusable [`PrivateKey`] and [`agree`] take peer keys in
//! more encodings, through [`ParsedPublicKey`]: X.509 `SubjectPublicKeyInfo`,
//! and compressed and hybrid SEC 1 points. Keys import and export through
//! [`crate::encoding`].
//!
//! # Example
//!
//! ```
//! use glomar::{agreement, rand};
//!
//! let rng = rand::SystemRandom::new();
//! let alice = agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rng)?;
//! let bob = agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rng)?;
//!
//! let alice_public = alice.compute_public_key()?;
//! let bob_public = agreement::UnparsedPublicKey::new(&agreement::X25519, bob.compute_public_key()?);
//!
//! let alice_secret = agreement::agree_ephemeral(alice, &bob_public, |s| s.to_vec())?;
//! let bob_secret = agreement::agree_ephemeral(
//!     bob,
//!     &agreement::UnparsedPublicKey::new(&agreement::X25519, alice_public),
//!     |s| s.to_vec(),
//! )?;
//! assert_eq!(alice_secret, bob_secret);
//! # Ok::<(), glomar::error::Unspecified>(())
//! ```

mod parsed;

pub use parsed::{ParsedPublicKey, ParsedPublicKeyFormat};

use crate::encoding::{
    AsBigEndian, AsDer, Curve448SeedBin, Curve25519SeedBin, EcPrivateKeyBin,
    EcPrivateKeyRfc5915Der, EcPublicKeyCompressedBin, EcPublicKeyUncompressedBin, Pkcs8V1Der,
    PublicKeyX509Der,
};
use crate::error::{KeyRejected, Unspecified};
use crate::field::{Field, MAX_LEN};
use crate::pkcs8;
use crate::platform::array::{ArrayBuf, copy};
use crate::platform::ct;
use crate::platform::dit::Guard;
use crate::platform::hex::Hex;
use crate::platform::stack::{self, scrubbed};
use crate::platform::zeroize::{Zeroize, Zeroizing};
use crate::rand::{SecureRandom, SystemRandom};
use crate::weierstrass::brainpool::{BrainpoolP256R1, BrainpoolP384R1, BrainpoolP512R1};
use crate::weierstrass::gost::CurveId;
use crate::weierstrass::sm2::Sm2;
use crate::weierstrass::{
    self, Curve, MAX_POINT_LEN, p256::P256, p384::P384, p521::P521, secp256k1::Secp256k1,
};
use crate::{curve448, curve25519};
use core::fmt;

/// A key agreement algorithm.
pub struct Algorithm {
    id: Id,
    name: &'static str,
}

/// By id: a derived `eq` would compare names through `bcmp`.
impl PartialEq for Algorithm {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}

impl Eq for Algorithm {}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Id {
    X25519,
    X448,
    P256,
    P384,
    P521,
    P256K1,
    BrainpoolP256R1,
    BrainpoolP384R1,
    BrainpoolP512R1,
    Sm2,
    Gost(CurveId),
}

impl Algorithm {
    /// The length of a public key as [`PrivateKey::compute_public_key`]
    /// gives it: a u-coordinate for X25519 and X448, an uncompressed point
    /// for ECDH. Not in `ring` or `aws-lc-rs`.
    #[must_use]
    pub const fn public_key_len(&self) -> usize {
        self.id.public_key_len()
    }
}

impl fmt::Debug for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name)
    }
}

/// X25519 (ECDH on Curve25519) as described in RFC 7748.
///
/// Public keys are 32-byte little-endian u-coordinates. Agreement fails if the
/// shared secret is all zeros (a low-order peer key), as RFC 7748 §6.1 allows
/// and `ring` does.
pub static X25519: Algorithm = Algorithm {
    id: Id::X25519,
    name: "X25519",
};

/// X448 (ECDH on Curve448) as described in RFC 7748. Not in `ring` or
/// `aws-lc-rs`.
///
/// Public keys are 56-byte little-endian u-coordinates. Agreement fails if
/// the shared secret is all zeros, as for [`X25519`] (RFC 7748 §6.2).
pub static X448: Algorithm = Algorithm {
    id: Id::X448,
    name: "X448",
};

/// ECDH on NIST P-256 (secp256r1).
pub static ECDH_P256: Algorithm = Algorithm {
    id: Id::P256,
    name: "ECDH_P256",
};

/// ECDH on NIST P-384 (secp384r1).
pub static ECDH_P384: Algorithm = Algorithm {
    id: Id::P384,
    name: "ECDH_P384",
};

/// ECDH on NIST P-521 (secp521r1). Not in `ring`.
pub static ECDH_P521: Algorithm = Algorithm {
    id: Id::P521,
    name: "ECDH_P521",
};

/// ECDH on secp256k1. Not in `ring` or `aws-lc-rs`.
pub static ECDH_P256K1: Algorithm = Algorithm {
    id: Id::P256K1,
    name: "ECDH_P256K1",
};

/// ECDH on brainpoolP256r1 (RFC 5639). Not in `ring` or `aws-lc-rs`.
pub static ECDH_BRAINPOOLP256R1: Algorithm = Algorithm {
    id: Id::BrainpoolP256R1,
    name: "ECDH_BRAINPOOLP256R1",
};

/// ECDH on brainpoolP384r1 (RFC 5639). Not in `ring` or `aws-lc-rs`.
pub static ECDH_BRAINPOOLP384R1: Algorithm = Algorithm {
    id: Id::BrainpoolP384R1,
    name: "ECDH_BRAINPOOLP384R1",
};

/// ECDH on brainpoolP512r1 (RFC 5639). Not in `ring` or `aws-lc-rs`.
pub static ECDH_BRAINPOOLP512R1: Algorithm = Algorithm {
    id: Id::BrainpoolP512R1,
    name: "ECDH_BRAINPOOLP512R1",
};

/// ECDH on SM2's curve, as RFC 8998 §3.1 uses it for TLS 1.3's `curveSM2`.
///
/// The shared secret is the x-coordinate, as for the NIST curves (this is
/// not GB/T 32918.3's key exchange protocol). Not in `ring` or `aws-lc-rs`.
pub static ECDH_SM2: Algorithm = Algorithm {
    id: Id::Sm2,
    name: "ECDH_SM2",
};

/// ECDH on GOST R 34.10-2012's `id-tc26-gost-3410-2012-256-paramSetA` (RFC 7836 §A.2), TLS 1.3's
/// `GC256A`. Not in `ring` or `aws-lc-rs`.
///
/// As TLS 1.3 defines it (RFC 9367 §6.1.1). Public keys are `X || Y` and the
/// shared secret is the x-coordinate of `[h d]Q`, all little-endian, for the
/// cofactor `h`. Private keys are little-endian too.
/// [`crate::gost::vko_256`] and [`crate::gost::vko_512`] derive keys from the
/// same private keys as VKO does.
pub static ECDH_GC256A: Algorithm = Algorithm {
    id: Id::Gost(CurveId::Gc256A),
    name: "ECDH_GC256A",
};

/// ECDH on GOST R 34.10-2012's `id-GostR3410-2001-CryptoPro-A-ParamSet` (RFC 4357 §11.4), TLS 1.3's
/// `GC256B`. Not in `ring` or `aws-lc-rs`.
///
/// See [`ECDH_GC256A`].
pub static ECDH_GC256B: Algorithm = Algorithm {
    id: Id::Gost(CurveId::Gc256B),
    name: "ECDH_GC256B",
};

/// ECDH on GOST R 34.10-2012's `id-GostR3410-2001-CryptoPro-B-ParamSet` (RFC 4357 §11.4), TLS 1.3's
/// `GC256C`. Not in `ring` or `aws-lc-rs`.
///
/// See [`ECDH_GC256A`].
pub static ECDH_GC256C: Algorithm = Algorithm {
    id: Id::Gost(CurveId::Gc256C),
    name: "ECDH_GC256C",
};

/// ECDH on GOST R 34.10-2012's `id-GostR3410-2001-CryptoPro-C-ParamSet` (RFC 4357 §11.4), TLS 1.3's
/// `GC256D`. Not in `ring` or `aws-lc-rs`.
///
/// See [`ECDH_GC256A`].
pub static ECDH_GC256D: Algorithm = Algorithm {
    id: Id::Gost(CurveId::Gc256D),
    name: "ECDH_GC256D",
};

/// ECDH on GOST R 34.10-2012's `id-tc26-gost-3410-12-512-paramSetA` (RFC 7836 §A.1), TLS 1.3's
/// `GC512A`. Not in `ring` or `aws-lc-rs`.
///
/// See [`ECDH_GC256A`].
pub static ECDH_GC512A: Algorithm = Algorithm {
    id: Id::Gost(CurveId::Gc512A),
    name: "ECDH_GC512A",
};

/// ECDH on GOST R 34.10-2012's `id-tc26-gost-3410-12-512-paramSetB` (RFC 7836 §A.1), TLS 1.3's
/// `GC512B`. Not in `ring` or `aws-lc-rs`.
///
/// See [`ECDH_GC256A`].
pub static ECDH_GC512B: Algorithm = Algorithm {
    id: Id::Gost(CurveId::Gc512B),
    name: "ECDH_GC512B",
};

/// ECDH on GOST R 34.10-2012's `id-tc26-gost-3410-2012-512-paramSetC` (RFC 7836 §A.2), TLS 1.3's
/// `GC512C`. Not in `ring` or `aws-lc-rs`.
///
/// See [`ECDH_GC256A`].
pub static ECDH_GC512C: Algorithm = Algorithm {
    id: Id::Gost(CurveId::Gc512C),
    name: "ECDH_GC512C",
};

impl Id {
    const fn private_key_len(self) -> usize {
        match self {
            Self::X25519 | Self::P256 | Self::P256K1 | Self::BrainpoolP256R1 | Self::Sm2 => 32,
            Self::P384 | Self::BrainpoolP384R1 => 48,
            Self::X448 => 56,
            Self::BrainpoolP512R1 => 64,
            Self::P521 => 66,
            Self::Gost(curve) => curve.len(),
        }
    }

    const fn public_key_len(self) -> usize {
        match self {
            Self::X25519 => 32,
            Self::X448 => 56,
            Self::P256 | Self::P256K1 | Self::BrainpoolP256R1 | Self::Sm2 => 65,
            Self::P384 | Self::BrainpoolP384R1 => 97,
            Self::BrainpoolP512R1 => 129,
            Self::P521 => 133,
            Self::Gost(curve) => curve.public_key_len(),
        }
    }

    /// Whether keys take SEC 1's and RFC 5915's encodings.
    const fn is_ecdh(self) -> bool {
        !matches!(self, Self::X25519 | Self::X448 | Self::Gost(_))
    }

    /// The named curve's `OBJECT IDENTIFIER`, for ECDH.
    const fn curve_oid(self) -> &'static [u8] {
        match self {
            Self::X25519 | Self::X448 | Self::Gost(_) => &[],
            Self::P256 => P256::OID,
            Self::P384 => P384::OID,
            Self::P521 => P521::OID,
            Self::P256K1 => Secp256k1::OID,
            Self::BrainpoolP256R1 => BrainpoolP256R1::OID,
            Self::BrainpoolP384R1 => BrainpoolP384R1::OID,
            Self::BrainpoolP512R1 => BrainpoolP512R1::OID,
            Self::Sm2 => Sm2::OID,
        }
    }

    /// RFC 8410 §3 for X25519 and X448; RFC 5480 §2.1.1 for ECDH; RFC 9215
    /// §4 for GOST.
    const fn spki_algorithm(self) -> [&'static [u8]; 2] {
        match self {
            Self::X25519 => [&[0x06, 0x03, 0x2b, 0x65, 0x6e], &[]],
            Self::X448 => [&[0x06, 0x03, 0x2b, 0x65, 0x6f], &[]],
            Self::Gost(curve) => curve.spki_algorithm(),
            _ => [&pkcs8::EC_PUBLIC_KEY, self.curve_oid()],
        }
    }

    /// What precedes the key in an SPKI's `BIT STRING`.
    const fn spki_key_prefix(self) -> &'static [u8] {
        match self {
            Self::Gost(curve) => curve.spki_key_prefix(),
            _ => &[],
        }
    }
}

/// A private key for any number of agreements with [`agree`]. As in
/// `aws-lc-rs`.
///
/// Wiped from memory on drop (best effort).
pub struct PrivateKey {
    scalar: Zeroizing<[u8; MAX_LEN]>,
    algorithm: &'static Algorithm,
}

impl PrivateKey {
    /// Generates a new private key for `alg` from the system RNG: random
    /// bytes for X25519 and X448, which clamp them; a uniform scalar in
    /// `[1, n - 1]` for ECDH (FIPS 186-5 §A.2.2).
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the RNG fails.
    pub fn generate(alg: &'static Algorithm) -> Result<Self, Unspecified> {
        Self::generate_with(alg, &SystemRandom::new())
    }

    fn generate_with(alg: &'static Algorithm, rng: &dyn SecureRandom) -> Result<Self, Unspecified> {
        scrubbed::<{ stack::SMALL_KEY }, _>(|| {
            let dit = crate::platform::dit::enable();
            let mut key = Self::zero(alg);
            let scalar = &mut *key.scalar;
            match alg.id {
                Id::X25519 | Id::X448 => rng.fill(
                    scalar
                        .get_mut(..alg.id.private_key_len())
                        .ok_or(Unspecified)?,
                )?,
                Id::P256 => weierstrass::generate_scalar::<P256>(rng, scalar, &dit)?,
                Id::P384 => weierstrass::generate_scalar::<P384>(rng, scalar, &dit)?,
                Id::P521 => weierstrass::generate_scalar::<P521>(rng, scalar, &dit)?,
                Id::P256K1 => weierstrass::generate_scalar::<Secp256k1>(rng, scalar, &dit)?,
                Id::BrainpoolP256R1 => {
                    weierstrass::generate_scalar::<BrainpoolP256R1>(rng, scalar, &dit)?;
                }
                Id::BrainpoolP384R1 => {
                    weierstrass::generate_scalar::<BrainpoolP384R1>(rng, scalar, &dit)?;
                }
                Id::BrainpoolP512R1 => {
                    weierstrass::generate_scalar::<BrainpoolP512R1>(rng, scalar, &dit)?;
                }
                Id::Sm2 => {
                    weierstrass::generate_scalar::<Sm2>(rng, scalar, &dit)?;
                }
                Id::Gost(curve) => curve.generate(rng, scalar, &dit)?,
            }
            Ok(key)
        })
    }

    /// An X25519 key from its 32 raw bytes.
    pub(crate) fn x25519(raw: &[u8; 32]) -> Self {
        let mut key = Self::zero(&X25519);
        if let Some(scalar) = key.scalar.0.first_chunk_mut::<32>() {
            *scalar = *raw;
        }
        key
    }

    const fn zero(algorithm: &'static Algorithm) -> Self {
        Self {
            scalar: Zeroizing([0; MAX_LEN]),
            algorithm,
        }
    }

    /// The key from its raw encoding: the little-endian X25519 or X448
    /// scalar (RFC 7748 §5), or the big-endian ECDH scalar, zero-padded to
    /// the curve's length (SEC 1 §2.3.7), or the little-endian GOST one.
    ///
    /// # Errors
    ///
    /// [`KeyRejected`] if `key_bytes` has the wrong length, or an ECDH
    /// scalar is not in `[1, n - 1]`.
    pub fn from_private_key(
        alg: &'static Algorithm,
        key_bytes: &[u8],
    ) -> Result<Self, KeyRejected> {
        scrubbed::<{ stack::SMALL_KEY }, _>(|| {
            if key_bytes.len() != alg.id.private_key_len() {
                return Err(KeyRejected::wrong_algorithm());
            }
            let dit = crate::platform::dit::enable();
            let valid = match alg.id {
                Id::X25519 | Id::X448 => true,
                Id::P256 => weierstrass::in_range::<P256>(key_bytes, &dit),
                Id::P384 => weierstrass::in_range::<P384>(key_bytes, &dit),
                Id::P521 => weierstrass::in_range::<P521>(key_bytes, &dit),
                Id::P256K1 => weierstrass::in_range::<Secp256k1>(key_bytes, &dit),
                Id::BrainpoolP256R1 => weierstrass::in_range::<BrainpoolP256R1>(key_bytes, &dit),
                Id::BrainpoolP384R1 => weierstrass::in_range::<BrainpoolP384R1>(key_bytes, &dit),
                Id::BrainpoolP512R1 => weierstrass::in_range::<BrainpoolP512R1>(key_bytes, &dit),
                Id::Sm2 => weierstrass::in_range::<Sm2>(key_bytes, &dit),
                Id::Gost(curve) => curve.is_private_key(key_bytes, &dit),
            };
            if !valid {
                return Err(KeyRejected::invalid_component());
            }
            let mut key = Self::zero(alg);
            copy(&mut *key.scalar, key_bytes);
            Ok(key)
        })
    }

    /// Parses an ECDH key from an RFC 5915 `ECPrivateKey`, bare or in a
    /// PKCS#8 v1 document, or a GOST key from a PKCS#8 document (RFC 9548
    /// §5), as [`crate::signature::GostKeyPair::from_pkcs8`] does. Its
    /// public key may be absent; if present, it must match.
    ///
    /// # Errors
    ///
    /// [`KeyRejected`] for X25519 and X448, malformed input, another curve,
    /// or a mismatched public key.
    pub fn from_private_key_der(
        alg: &'static Algorithm,
        key_bytes: &[u8],
    ) -> Result<Self, KeyRejected> {
        scrubbed::<{ stack::SMALL_KEY }, _>(|| {
            if let Id::Gost(curve) = alg.id {
                let dit = crate::platform::dit::enable();
                let (d, public_key) = curve.pkcs8_key(key_bytes, &dit)?;
                let key = Self::from_private_key(alg, d.as_ref())?;
                return match public_key {
                    Some(public) if key.compute_public_key()?.as_ref() != public => {
                        Err(KeyRejected::inconsistent_components())
                    }
                    _ => Ok(key),
                };
            }
            if !alg.id.is_ecdh() {
                return Err(KeyRejected::invalid_encoding());
            }
            let parsed =
                pkcs8::parse_ec_der(key_bytes, alg.id.curve_oid(), alg.id.private_key_len())?;
            let key = Self::from_private_key(alg, parsed.private_key())?;
            let public_key = parsed.public_key();
            if !public_key.is_empty() && key.compute_public_key()?.as_ref() != public_key {
                return Err(KeyRejected::inconsistent_components());
            }
            Ok(key)
        })
    }

    /// Computes the public key to send to the peer.
    ///
    /// # Errors
    ///
    /// Never fails in practice; the `Result` matches `ring`.
    pub fn compute_public_key(&self) -> Result<PublicKey, Unspecified> {
        scrubbed::<{ stack::KEY }, _>(|| {
            let dit = crate::platform::dit::enable();
            let mut public = PublicKey {
                bytes: ArrayBuf::zeroed(self.algorithm.id.public_key_len()).ok_or(Unspecified)?,
                algorithm: self.algorithm,
            };
            let (d, out) = (&self.scalar, public.bytes.as_mut());
            match self.algorithm.id {
                Id::X25519 => copy(out, &curve25519::x25519_base(prefix(d), &dit)),
                Id::X448 => copy(out, &curve448::x448_base(prefix(d), &dit)),
                Id::P256 => ec_public::<P256>(d, out, &dit)?,
                Id::P384 => ec_public::<P384>(d, out, &dit)?,
                Id::P521 => ec_public::<P521>(d, out, &dit)?,
                Id::P256K1 => ec_public::<Secp256k1>(d, out, &dit)?,
                Id::BrainpoolP256R1 => ec_public::<BrainpoolP256R1>(d, out, &dit)?,
                Id::BrainpoolP384R1 => ec_public::<BrainpoolP384R1>(d, out, &dit)?,
                Id::BrainpoolP512R1 => ec_public::<BrainpoolP512R1>(d, out, &dit)?,
                Id::Sm2 => ec_public::<Sm2>(d, out, &dit)?,
                Id::Gost(curve) => curve.public_key(self.bytes(), out, &dit)?,
            }
            Ok(public)
        })
    }

    /// The algorithm this key is for.
    #[must_use]
    pub const fn algorithm(&self) -> &'static Algorithm {
        self.algorithm
    }

    /// The raw private key: as [`Self::from_private_key`] takes it.
    pub(crate) fn bytes(&self) -> &[u8] {
        self.scalar
            .get(..self.algorithm.id.private_key_len())
            .unwrap_or_default()
    }

    /// Agrees on a secret with `peer`, an X25519 or X448 u-coordinate or an
    /// uncompressed point, and passes it to `kdf`, then wipes it.
    fn agree_with<R>(&self, peer: &[u8], kdf: impl FnOnce(&[u8]) -> R) -> Result<R, Unspecified> {
        let d = &self.scalar;
        self.agree_by(
            |shared| Ok(kdf(shared)),
            |shared, dit| match self.algorithm.id {
                Id::X25519 => x_agree(shared, peer, |p| curve25519::x25519(prefix(d), p, dit)),
                Id::X448 => x_agree(shared, peer, |p| curve448::x448(prefix(d), p, dit)),
                Id::P256 => ecdh::<P256>(d, peer, shared, dit),
                Id::P384 => ecdh::<P384>(d, peer, shared, dit),
                Id::P521 => ecdh::<P521>(d, peer, shared, dit),
                Id::P256K1 => ecdh::<Secp256k1>(d, peer, shared, dit),
                Id::BrainpoolP256R1 => ecdh::<BrainpoolP256R1>(d, peer, shared, dit),
                Id::BrainpoolP384R1 => ecdh::<BrainpoolP384R1>(d, peer, shared, dit),
                Id::BrainpoolP512R1 => ecdh::<BrainpoolP512R1>(d, peer, shared, dit),
                Id::Sm2 => ecdh::<Sm2>(d, peer, shared, dit),
                Id::Gost(curve) => {
                    let mut point = [0; 2 * MAX_LEN];
                    let agreed = curve.agree(self.bytes(), peer, &[1], &mut point, dit);
                    copy(shared, &point);
                    point.zeroize();
                    agreed
                }
            },
        )
    }

    /// The whole ECDH point, SEC 1 uncompressed, passed to `kdf`, then wiped.
    fn agree_point_with<R>(
        &self,
        peer: &[u8],
        kdf: impl FnOnce(&[u8]) -> R,
    ) -> Result<R, Unspecified> {
        scrubbed::<{ stack::KEY }, _>(|| {
            let dit = &crate::platform::dit::enable();
            let (d, point) = (&self.scalar, &mut [0; MAX_POINT_LEN]);
            let result = match self.algorithm.id {
                Id::P256 => ecdh_point::<P256>(d, peer, point, dit),
                Id::P384 => ecdh_point::<P384>(d, peer, point, dit),
                Id::P521 => ecdh_point::<P521>(d, peer, point, dit),
                Id::P256K1 => ecdh_point::<Secp256k1>(d, peer, point, dit),
                Id::BrainpoolP256R1 => ecdh_point::<BrainpoolP256R1>(d, peer, point, dit),
                Id::BrainpoolP384R1 => ecdh_point::<BrainpoolP384R1>(d, peer, point, dit),
                Id::BrainpoolP512R1 => ecdh_point::<BrainpoolP512R1>(d, peer, point, dit),
                Id::Sm2 => ecdh_point::<Sm2>(d, peer, point, dit),
                Id::X25519 | Id::X448 | Id::Gost(_) => Err(Unspecified),
            }
            .and_then(|()| {
                let len = self.algorithm.id.public_key_len();
                point.get(..len).map(kdf).ok_or(Unspecified)
            });
            point.zeroize();
            result
        })
    }

    pub(crate) const fn gost_curve(&self) -> Option<CurveId> {
        match self.algorithm.id {
            Id::Gost(curve) => Some(curve),
            _ => None,
        }
    }

    /// VKO's point (RFC 7836 §4.3), little-endian `X || Y`, for a GOST key
    /// and a peer key on the same curve, passed to `kdf`, then wiped.
    pub(crate) fn vko_with<R>(
        &self,
        peer: &UnparsedPublicKey<impl AsRef<[u8]>>,
        ukm: &[u8],
        kdf: impl FnOnce(&[u8]) -> R,
    ) -> Result<R, Unspecified> {
        let curve = self.gost_curve().ok_or(Unspecified)?;
        if self.algorithm != peer.algorithm {
            return Err(Unspecified);
        }
        scrubbed::<{ stack::KEY }, _>(|| {
            let dit = crate::platform::dit::enable();
            let mut point = [0; 2 * MAX_LEN];
            let result = curve
                .agree(self.bytes(), peer.as_ref(), ukm, &mut point, &dit)
                .and_then(|()| {
                    point
                        .get(..curve.public_key_len())
                        .map(kdf)
                        .ok_or(Unspecified)
                });
            point.zeroize();
            result
        })
    }

    /// [`Self::agree_with`] for an X25519 key only, so a caller that needs
    /// no other curve links none, with a fallible `kdf`.
    pub(crate) fn x25519_with<R>(
        &self,
        peer: &[u8],
        kdf: impl FnOnce(&[u8]) -> Result<R, Unspecified>,
    ) -> Result<R, Unspecified> {
        if self.algorithm.id != Id::X25519 {
            return Err(Unspecified);
        }
        self.agree_by(kdf, |shared, dit| {
            x_agree(shared, peer, |p| {
                curve25519::x25519(prefix(&self.scalar), p, dit)
            })
        })
    }

    /// The secret that `agree` writes, passed to `kdf`, then wiped.
    fn agree_by<R>(
        &self,
        kdf: impl FnOnce(&[u8]) -> Result<R, Unspecified>,
        agree: impl FnOnce(&mut [u8; MAX_LEN], &Guard) -> Result<(), Unspecified>,
    ) -> Result<R, Unspecified> {
        scrubbed::<{ stack::KEY }, _>(|| {
            let dit = crate::platform::dit::enable();
            let mut shared = [0; MAX_LEN];
            let result = agree(&mut shared, &dit).and_then(|()| {
                shared
                    .get(..self.algorithm.id.private_key_len())
                    .ok_or(Unspecified)
                    .and_then(kdf)
            });
            shared.zeroize();
            result
        })
    }
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateKey")
            .field("algorithm", self.algorithm)
            .finish_non_exhaustive()
    }
}

impl crate::encoding::sealed::Sealed for PrivateKey {}

impl AsDer<EcPrivateKeyRfc5915Der<'static>> for PrivateKey {
    /// An RFC 5915 `ECPrivateKey` with its curve and public key.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] for X25519, X448 and GOST.
    fn as_der(&self) -> Result<EcPrivateKeyRfc5915Der<'static>, Unspecified> {
        scrubbed::<{ stack::SMALL_KEY }, _>(|| {
            let public_key = self.ec_public_key()?;
            EcPrivateKeyRfc5915Der::from_writer(|w| {
                pkcs8::write_ec_private_key(
                    w,
                    self.algorithm.id.curve_oid(),
                    self.bytes(),
                    public_key.as_ref(),
                );
            })
        })
    }
}

impl AsDer<Pkcs8V1Der<'static>> for PrivateKey {
    /// A PKCS#8 v1 document, in `ring`'s format for EC keys, or RFC 9548's
    /// for GOST ones.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] for X25519 and X448.
    fn as_der(&self) -> Result<Pkcs8V1Der<'static>, Unspecified> {
        scrubbed::<{ stack::KEY }, _>(|| {
            let id = self.algorithm.id;
            let doc = if let Id::Gost(curve) = id {
                pkcs8::v1_document(curve.spki_algorithm(), self.bytes())?
            } else {
                let public_key = self.ec_public_key()?;
                pkcs8::ec_document(id.curve_oid(), self.bytes(), public_key.as_ref())?
            };
            Pkcs8V1Der::from_writer(|w| w.bytes(doc.as_ref()))
        })
    }
}

impl AsBigEndian<EcPrivateKeyBin<'static>> for PrivateKey {
    /// # Errors
    ///
    /// [`Unspecified`] for X25519, X448 and GOST.
    fn as_be_bytes(&self) -> Result<EcPrivateKeyBin<'static>, Unspecified> {
        scrubbed::<{ stack::SMALL_KEY }, _>(|| {
            if !self.algorithm.id.is_ecdh() {
                return Err(Unspecified);
            }
            EcPrivateKeyBin::from_writer(|w| w.bytes(self.bytes()))
        })
    }
}

impl AsBigEndian<Curve25519SeedBin<'static>> for PrivateKey {
    /// The raw X25519 private key.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] unless the key is for X25519.
    fn as_be_bytes(&self) -> Result<Curve25519SeedBin<'static>, Unspecified> {
        scrubbed::<{ stack::SMALL_KEY }, _>(|| {
            if self.algorithm.id != Id::X25519 {
                return Err(Unspecified);
            }
            Curve25519SeedBin::from_writer(|w| w.bytes(self.bytes()))
        })
    }
}

impl AsBigEndian<Curve448SeedBin<'static>> for PrivateKey {
    /// The raw X448 private key, little-endian as RFC 7748 §5 encodes it
    /// (the trait's name follows the X25519 impl). Not in `aws-lc-rs`.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] unless the key is for X448.
    fn as_be_bytes(&self) -> Result<Curve448SeedBin<'static>, Unspecified> {
        scrubbed::<{ stack::SMALL_KEY }, _>(|| {
            if self.algorithm.id != Id::X448 {
                return Err(Unspecified);
            }
            Curve448SeedBin::from_writer(|w| w.bytes(self.bytes()))
        })
    }
}

impl PrivateKey {
    fn ec_public_key(&self) -> Result<PublicKey, Unspecified> {
        if self.algorithm.id.is_ecdh() {
            self.compute_public_key()
        } else {
            Err(Unspecified)
        }
    }
}

/// An ephemeral private key, consumed by [`agree_ephemeral`].
///
/// Wiped from memory on drop (best effort).
pub struct EphemeralPrivateKey(PrivateKey);

impl EphemeralPrivateKey {
    /// Generates a new private key for `alg`, as [`PrivateKey::generate`]
    /// but from `rng`.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `rng` fails.
    pub fn generate(alg: &'static Algorithm, rng: &dyn SecureRandom) -> Result<Self, Unspecified> {
        scrubbed::<{ stack::SMALL_KEY }, _>(|| PrivateKey::generate_with(alg, rng).map(Self))
    }

    /// Computes the public key to send to the peer.
    ///
    /// # Errors
    ///
    /// Never fails in practice; the `Result` matches `ring`.
    pub fn compute_public_key(&self) -> Result<PublicKey, Unspecified> {
        self.0.compute_public_key()
    }

    /// The algorithm this key is for.
    #[must_use]
    pub const fn algorithm(&self) -> &'static Algorithm {
        self.0.algorithm
    }
}

impl fmt::Debug for EphemeralPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EphemeralPrivateKey")
            .field("algorithm", self.0.algorithm)
            .finish_non_exhaustive()
    }
}

/// Whether the big-endian `d` is in `[1, n - 1]`.
fn ec_public<C: Curve>(d: &[u8; MAX_LEN], out: &mut [u8], dit: &Guard) -> Result<(), Unspecified> {
    let d = d.get(..C::Scalar::LEN).ok_or(Unspecified)?;
    weierstrass::public_key::<C>(d, out, dit)
}

/// The first `N` bytes of `bytes`.
fn prefix<const N: usize>(bytes: &[u8; MAX_LEN]) -> &[u8; N] {
    bytes.first_chunk::<N>().unwrap_or(&[0; N])
}

/// A public key computed from a private key.
#[derive(Clone)]
pub struct PublicKey {
    bytes: ArrayBuf<MAX_POINT_LEN>,
    algorithm: &'static Algorithm,
}

impl PublicKey {
    /// The algorithm this key is for.
    #[must_use]
    pub const fn algorithm(&self) -> &'static Algorithm {
        self.algorithm
    }
}

impl AsRef<[u8]> for PublicKey {
    fn as_ref(&self) -> &[u8] {
        self.bytes.as_ref()
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicKey")
            .field("algorithm", self.algorithm)
            .field("bytes", &Hex(self.as_ref()))
            .finish_non_exhaustive()
    }
}

impl crate::encoding::sealed::Sealed for PublicKey {}

impl AsDer<PublicKeyX509Der<'static>> for PublicKey {
    /// An X.509 `SubjectPublicKeyInfo`: RFC 8410 for X25519 and X448, RFC
    /// 5480 for ECDH, RFC 9215 for GOST.
    fn as_der(&self) -> Result<PublicKeyX509Der<'static>, Unspecified> {
        PublicKeyX509Der::from_writer(|w| {
            let id = self.algorithm.id;
            w.spki_prefixed(id.spki_algorithm(), id.spki_key_prefix(), self.as_ref());
        })
    }
}

impl AsBigEndian<EcPublicKeyCompressedBin<'static>> for PublicKey {
    /// # Errors
    ///
    /// [`Unspecified`] for X25519, X448 and GOST.
    fn as_be_bytes(&self) -> Result<EcPublicKeyCompressedBin<'static>, Unspecified> {
        let (x, y) = self.ec_coordinates()?;
        let parity = y.last().map_or(0, |b| b & 1);
        EcPublicKeyCompressedBin::from_writer(|w| {
            w.bytes(&[0x02 | parity]);
            w.bytes(x);
        })
    }
}

impl AsBigEndian<EcPublicKeyUncompressedBin<'static>> for PublicKey {
    /// The same bytes as [`AsRef`].
    ///
    /// # Errors
    ///
    /// [`Unspecified`] for X25519, X448 and GOST.
    fn as_be_bytes(&self) -> Result<EcPublicKeyUncompressedBin<'static>, Unspecified> {
        self.ec_coordinates()?;
        EcPublicKeyUncompressedBin::from_writer(|w| w.bytes(self.as_ref()))
    }
}

impl PublicKey {
    fn ec_coordinates(&self) -> Result<(&[u8], &[u8]), Unspecified> {
        if !self.algorithm.id.is_ecdh() {
            return Err(Unspecified);
        }
        let xy = self.as_ref().get(1..).ok_or(Unspecified)?;
        Ok(xy.split_at(xy.len().saturating_div(2)))
    }
}

/// An unparsed, possibly malformed, peer public key.
#[derive(Clone, Copy)]
pub struct UnparsedPublicKey<B> {
    algorithm: &'static Algorithm,
    bytes: B,
}

impl<B> UnparsedPublicKey<B> {
    /// Wraps `bytes` as a public key for `algorithm`; it is validated during
    /// agreement.
    pub const fn new(algorithm: &'static Algorithm, bytes: B) -> Self {
        Self { algorithm, bytes }
    }

    /// The algorithm this key is for.
    pub const fn algorithm(&self) -> &'static Algorithm {
        self.algorithm
    }

    /// The wrapped bytes.
    pub const fn bytes(&self) -> &B {
        &self.bytes
    }
}

impl<B: AsRef<[u8]>> AsRef<[u8]> for UnparsedPublicKey<B> {
    fn as_ref(&self) -> &[u8] {
        self.bytes.as_ref()
    }
}

impl<B: AsRef<[u8]>> fmt::Debug for UnparsedPublicKey<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnparsedPublicKey")
            .field("algorithm", self.algorithm)
            .field("bytes", &Hex(self.bytes.as_ref()))
            .finish()
    }
}

/// Performs a key agreement and passes the shared secret to `kdf`.
///
/// The shared secret is wiped (best effort) after `kdf` returns; `kdf`
/// should derive keys from it rather than use it directly.
///
/// # Errors
///
/// [`Unspecified`] if the algorithms differ, the peer key is malformed (for
/// ECDH: not an uncompressed point on the curve), or an X25519 or X448
/// shared secret is all zeros.
pub fn agree_ephemeral<B: AsRef<[u8]>, R>(
    my_private_key: EphemeralPrivateKey,
    peer_public_key: &UnparsedPublicKey<B>,
    kdf: impl FnOnce(&[u8]) -> R,
) -> Result<R, Unspecified> {
    if my_private_key.0.algorithm != peer_public_key.algorithm {
        return Err(Unspecified);
    }
    let result = my_private_key
        .0
        .agree_with(peer_public_key.bytes.as_ref(), kdf);
    // Ephemeral: destroyed (and wiped) as soon as it has been used once.
    drop(my_private_key);
    result
}

/// Performs a key agreement with a reusable private key and passes the
/// shared secret to `kdf`, as in `aws-lc-rs`. `peer_public_key` is anything
/// that parses into a [`ParsedPublicKey`], such as an [`UnparsedPublicKey`].
///
/// The shared secret is wiped (best effort) after `kdf` returns.
///
/// # Errors
///
/// `error_value` if the peer key does not parse, is for another algorithm,
/// or (for X25519 and X448) gives an all-zero secret; otherwise what `kdf`
/// returns.
pub fn agree<B: TryInto<ParsedPublicKey>, F, R, E>(
    my_private_key: &PrivateKey,
    peer_public_key: B,
    error_value: E,
    kdf: F,
) -> Result<R, E>
where
    F: FnOnce(&[u8]) -> Result<R, E>,
{
    let peer = match peer_public_key.try_into() {
        Ok(peer) if peer.alg() == my_private_key.algorithm => peer,
        _ => return Err(error_value),
    };
    my_private_key
        .agree_with(peer.key(), kdf)
        .unwrap_or(Err(error_value))
}

/// Performs an ECDH as [`agree`] does, but passes `kdf` the whole shared
/// point, uncompressed, for a protocol that hashes more than its
/// x-coordinate, such as GnuPG's Kyber encryption.
///
/// The point is wiped (best effort) after `kdf` returns.
///
/// # Errors
///
/// [`Unspecified`] if the peer key does not parse or is for another
/// algorithm, or the algorithm is not ECDH over a NIST, Brainpool, secp256k1
/// or SM2 curve.
pub fn agree_point<B: TryInto<ParsedPublicKey>, R>(
    my_private_key: &PrivateKey,
    peer_public_key: B,
    kdf: impl FnOnce(&[u8]) -> R,
) -> Result<R, Unspecified> {
    let peer = peer_public_key.try_into().map_err(|_| Unspecified)?;
    if peer.alg() != my_private_key.algorithm {
        return Err(Unspecified);
    }
    my_private_key.agree_point_with(peer.key(), kdf)
}

/// X25519 or X448 into `shared`, rejecting peer keys of the wrong length
/// and all-zero secrets.
fn x_agree<const N: usize>(
    shared: &mut [u8; MAX_LEN],
    peer: &[u8],
    x: impl FnOnce(&[u8; N]) -> [u8; N],
) -> Result<(), Unspecified> {
    let peer: &[u8; N] = peer.try_into().map_err(|_| Unspecified)?;
    let mut out = x(peer);
    copy(shared, &out);
    let zero = ct::bytes_equal(&out, &[0; N]).declassify();
    out.zeroize();
    if zero { Err(Unspecified) } else { Ok(()) }
}

fn ecdh<C: Curve>(
    d: &[u8; MAX_LEN],
    peer: &[u8],
    shared: &mut [u8; MAX_LEN],
    dit: &Guard,
) -> Result<(), Unspecified> {
    let len = C::Scalar::LEN;
    let d = d.get(..len).ok_or(Unspecified)?;
    weierstrass::ecdh::<C>(d, peer, dit, |s| s.x.write_be(shared))
}

fn ecdh_point<C: Curve>(
    d: &[u8; MAX_LEN],
    peer: &[u8],
    point: &mut [u8; MAX_POINT_LEN],
    dit: &Guard,
) -> Result<(), Unspecified> {
    let len = C::Scalar::LEN;
    let d = d.get(..len).ok_or(Unspecified)?;
    weierstrass::ecdh::<C>(d, peer, dit, |s| s.encode(point))
}

#[cfg(test)]
mod tests;
