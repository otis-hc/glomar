//! Peer public keys in every encoding `aws-lc-rs` reads.

use super::{Algorithm, Id, UnparsedPublicKey, copy};
use crate::der;
use crate::error::KeyRejected;
use crate::platform::hex::Hex;
use crate::weierstrass::brainpool::{BrainpoolP256R1, BrainpoolP384R1, BrainpoolP512R1};
use crate::weierstrass::sm2::Sm2;
use crate::weierstrass::{
    Affine, Curve, MAX_POINT_LEN, p256::P256, p384::P384, p521::P521, point_len,
    secp256k1::Secp256k1,
};
use core::fmt;

/// The longest encoding: a 512-bit GOST key in an RFC 9215 SPKI that names
/// its digest too.
const MAX_ENCODED_LEN: usize = der::tlv_len(
    der::tlv_len(10 + der::tlv_len(11 + 10)).saturating_add(der::tlv_len(1 + 3 + 128)),
);

/// A validated peer public key for [`super::agree`], parsed from an
/// [`UnparsedPublicKey`]. As in `aws-lc-rs`.
///
/// X25519 and X448 keys are raw u-coordinates or RFC 8410 SPKIs. ECDH keys
/// are SEC 1 points in any form (uncompressed, compressed or hybrid), bare
/// or in an RFC 5480 SPKI, and fully validated. GOST keys are `X || Y`, bare
/// or in an RFC 9215 SPKI, and fully validated.
#[derive(Clone)]
pub struct ParsedPublicKey {
    algorithm: &'static Algorithm,
    format: ParsedPublicKeyFormat,
    encoded: [u8; MAX_ENCODED_LEN],
    encoded_len: usize,
    /// The u-coordinate, or the uncompressed point.
    key: [u8; MAX_POINT_LEN],
    key_len: usize,
}

/// The encoding a [`ParsedPublicKey`] was parsed from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum ParsedPublicKeyFormat {
    /// An X.509 `SubjectPublicKeyInfo`.
    X509,
    /// An uncompressed SEC 1 point, `04 || X || Y`.
    Uncompressed,
    /// A compressed SEC 1 point, `02` or `03 || X`.
    Compressed,
    /// A hybrid SEC 1 point, `06` or `07 || X || Y`.
    Hybrid,
    /// A raw X25519 or X448 u-coordinate, or a GOST `X || Y`.
    Raw,
    /// Never produced here; kept for `aws-lc-rs` compatibility.
    Unknown,
}

impl ParsedPublicKey {
    /// The encoding the key was parsed from.
    #[must_use]
    pub const fn format(&self) -> ParsedPublicKeyFormat {
        self.format
    }

    /// The algorithm this key is for.
    #[must_use]
    pub const fn alg(&self) -> &'static Algorithm {
        self.algorithm
    }

    /// The key in the form agreement takes: the u-coordinate, or the
    /// uncompressed point.
    pub(super) fn key(&self) -> &[u8] {
        self.key.get(..self.key_len).unwrap_or_default()
    }

    fn parse(algorithm: &'static Algorithm, bytes: &[u8]) -> Result<Self, KeyRejected> {
        let bad = KeyRejected::invalid_encoding;
        if bytes.is_empty() || bytes.len() > MAX_ENCODED_LEN {
            return Err(bad());
        }
        let id = algorithm.id;
        let spki_key = match id {
            Id::Gost(curve) => curve.spki_key(bytes),
            _ => der::spki_key(bytes, id.spki_algorithm()),
        };
        let (format, key) = spki_key.map_or_else(
            |_| (raw_format(id, bytes), bytes),
            |key| (ParsedPublicKeyFormat::X509, key),
        );
        let mut parsed = Self {
            algorithm,
            format,
            encoded: [0; MAX_ENCODED_LEN],
            encoded_len: bytes.len(),
            key: [0; MAX_POINT_LEN],
            key_len: 0,
        };
        copy(&mut parsed.encoded, bytes);
        let out = &mut parsed.key;
        parsed.key_len = match id {
            Id::X25519 | Id::X448 => (key.len() == id.public_key_len()).then(|| {
                copy(out, key);
                key.len()
            }),
            Id::P256 => uncompressed::<P256>(key, out),
            Id::P384 => uncompressed::<P384>(key, out),
            Id::P521 => uncompressed::<P521>(key, out),
            Id::P256K1 => uncompressed::<Secp256k1>(key, out),
            Id::BrainpoolP256R1 => uncompressed::<BrainpoolP256R1>(key, out),
            Id::BrainpoolP384R1 => uncompressed::<BrainpoolP384R1>(key, out),
            Id::BrainpoolP512R1 => uncompressed::<BrainpoolP512R1>(key, out),
            Id::Sm2 => uncompressed::<Sm2>(key, out),
            Id::Gost(curve) => curve.is_public_key(key).then(|| {
                copy(out, key);
                key.len()
            }),
        }
        .ok_or_else(bad)?;
        Ok(parsed)
    }
}

const fn raw_format(id: Id, bytes: &[u8]) -> ParsedPublicKeyFormat {
    match (id, bytes) {
        (Id::X25519 | Id::X448 | Id::Gost(_), _) => ParsedPublicKeyFormat::Raw,
        (_, [0x02 | 0x03, ..]) => ParsedPublicKeyFormat::Compressed,
        (_, [0x04, ..]) => ParsedPublicKeyFormat::Uncompressed,
        (_, [0x06 | 0x07, ..]) => ParsedPublicKeyFormat::Hybrid,
        _ => ParsedPublicKeyFormat::Unknown,
    }
}

fn uncompressed<C: Curve>(key: &[u8], out: &mut [u8]) -> Option<usize> {
    Affine::<C>::decode_sec1(key)?.encode(out)?;
    Some(point_len::<C>())
}

impl AsRef<[u8]> for ParsedPublicKey {
    /// The bytes the key was parsed from.
    fn as_ref(&self) -> &[u8] {
        self.encoded.get(..self.encoded_len).unwrap_or_default()
    }
}

impl fmt::Debug for ParsedPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedPublicKey")
            .field("algorithm", self.algorithm)
            .field("format", &self.format)
            .field("bytes", &Hex(self.as_ref()))
            .finish_non_exhaustive()
    }
}

impl<B: AsRef<[u8]>> TryFrom<&UnparsedPublicKey<B>> for ParsedPublicKey {
    type Error = KeyRejected;

    fn try_from(key: &UnparsedPublicKey<B>) -> Result<Self, KeyRejected> {
        Self::parse(key.algorithm, key.bytes.as_ref())
    }
}

impl<B: AsRef<[u8]>> TryFrom<UnparsedPublicKey<B>> for ParsedPublicKey {
    type Error = KeyRejected;

    fn try_from(key: UnparsedPublicKey<B>) -> Result<Self, KeyRejected> {
        Self::try_from(&key)
    }
}
