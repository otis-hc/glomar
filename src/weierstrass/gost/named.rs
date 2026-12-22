//! The seven curves by name, with keys as GOST encodes them: little-endian
//! private keys, and `X || Y`, both little-endian, for public ones.

use super::{Gost256A, Gost256B, Gost256C, Gost256D, Gost512A, Gost512B, Gost512C, dsa, vko};
use crate::der::{OCTET_STRING, Reader, SEQUENCE};
use crate::digest::{self, Digest};
use crate::error::{KeyRejected, Unspecified};
use crate::field::{Field, MAX_LEN};
use crate::platform::array::{ArrayBuf, copy};
use crate::platform::ct;
use crate::platform::dit::Guard;
use crate::platform::zeroize::{Zeroize, Zeroizing};
use crate::rand::SecureRandom;
use crate::weierstrass::{self, Affine, Curve};

/// A GOST R 34.10-2012 curve, by its TLS name (RFC 9367 §6.1.2).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum CurveId {
    Gc256A,
    Gc256B,
    Gc256C,
    Gc256D,
    Gc512A,
    Gc512B,
    Gc512C,
}

/// Runs `$body` with `$C` as the curve's type.
macro_rules! with_curve {
    ($id:expr, $C:ident => $body:expr) => {
        with_curve!(@ $id, $C => $body; Gc256A Gost256A, Gc256B Gost256B, Gc256C Gost256C,
            Gc256D Gost256D, Gc512A Gost512A, Gc512B Gost512B, Gc512C Gost512C)
    };
    (@ $id:expr, $C:ident => $body:expr; $($name:ident $curve:ident),+) => {
        match $id {
            $(CurveId::$name => {
                type $C = $curve;
                $body
            })+
        }
    };
}

/// `1.2.643.7.1.1.1.1` and `.2`, 256-bit and 512-bit keys (RFC 9215 §2).
const KEY_256: &[u8] = &[0x06, 0x08, 0x2a, 0x85, 0x03, 0x07, 0x01, 0x01, 0x01, 0x01];
const KEY_512: &[u8] = &[0x06, 0x08, 0x2a, 0x85, 0x03, 0x07, 0x01, 0x01, 0x01, 0x02];
/// `1.2.643.7.1.1.2.2` and `.3`, Streebog-256 and -512.
const DIGEST_256: &[u8] = &[0x06, 0x08, 0x2a, 0x85, 0x03, 0x07, 0x01, 0x01, 0x02, 0x02];
const DIGEST_512: &[u8] = &[0x06, 0x08, 0x2a, 0x85, 0x03, 0x07, 0x01, 0x01, 0x02, 0x03];

impl CurveId {
    /// The length of a private key, of a coordinate and of the hash.
    pub(crate) const fn len(self) -> usize {
        match self {
            Self::Gc256A | Self::Gc256B | Self::Gc256C | Self::Gc256D => 32,
            Self::Gc512A | Self::Gc512B | Self::Gc512C => 64,
        }
    }

    pub(crate) const fn public_key_len(self) -> usize {
        match self.len() {
            32 => 64,
            _ => 128,
        }
    }

    pub(crate) const fn digest(self) -> &'static digest::Algorithm {
        match self.len() {
            32 => &digest::STREEBOG_256,
            _ => &digest::STREEBOG_512,
        }
    }

    /// The contents of the `AlgorithmIdentifier`: the key's OID, and a
    /// `SEQUENCE` of the curve's alone, as RFC 9215 §4.2 has it for the
    /// curves TC 26 named.
    pub(crate) const fn spki_algorithm(self) -> [&'static [u8]; 2] {
        /// `SEQUENCE { 1.2.643.7.1.2.1.$bits.$set }`.
        macro_rules! parameters {
            ($bits:literal, $set:literal) => {
                &[
                    0x30, 0x0b, 0x06, 0x09, 0x2a, 0x85, 0x03, 0x07, 0x01, 0x02, 0x01, $bits, $set,
                ]
            };
        }
        match self {
            Self::Gc256A => [KEY_256, parameters!(1, 1)],
            Self::Gc256B => [KEY_256, parameters!(1, 2)],
            Self::Gc256C => [KEY_256, parameters!(1, 3)],
            Self::Gc256D => [KEY_256, parameters!(1, 4)],
            Self::Gc512A => [KEY_512, parameters!(2, 1)],
            Self::Gc512B => [KEY_512, parameters!(2, 2)],
            Self::Gc512C => [KEY_512, parameters!(2, 3)],
        }
    }

    /// The `OCTET STRING` header before a public key in its `BIT STRING`
    /// (RFC 9215 §4.3).
    pub(crate) const fn spki_key_prefix(self) -> &'static [u8] {
        match self.len() {
            32 => &[OCTET_STRING, 0x40],
            _ => &[OCTET_STRING, 0x81, 0x80],
        }
    }

    /// The curve's OIDs from RFC 4357, still the usual ones for 256-B to
    /// 256-D (`CryptoPro`'s A, B and C, the first and last under a second OID
    /// for key exchange).
    const fn older_oids(self) -> &'static [[u8; 9]] {
        match self {
            Self::Gc256B => &[
                [0x06, 0x07, 0x2a, 0x85, 0x03, 0x02, 0x02, 0x23, 0x01],
                [0x06, 0x07, 0x2a, 0x85, 0x03, 0x02, 0x02, 0x24, 0x00],
            ],
            Self::Gc256C => &[[0x06, 0x07, 0x2a, 0x85, 0x03, 0x02, 0x02, 0x23, 0x02]],
            Self::Gc256D => &[
                [0x06, 0x07, 0x2a, 0x85, 0x03, 0x02, 0x02, 0x23, 0x03],
                [0x06, 0x07, 0x2a, 0x85, 0x03, 0x02, 0x02, 0x24, 0x01],
            ],
            _ => &[],
        }
    }

    /// Whether `identifier`, the contents of an `AlgorithmIdentifier`, is
    /// for this curve, under any of its OIDs, with Streebog as the optional
    /// `digestParamSet` (RFC 9215 §4.2). Public input.
    fn is_algorithm(self, identifier: &[u8]) -> bool {
        let [key, parameters] = self.spki_algorithm();
        let digest = if self.len() == 32 {
            DIGEST_256
        } else {
            DIGEST_512
        };
        let is_curve = |oid: &[u8]| {
            parameters
                .get(2..)
                .is_some_and(|own| ct::public_equal(oid, own))
                || self
                    .older_oids()
                    .iter()
                    .any(|older| ct::public_equal(oid, older))
        };
        let Some((oid, rest)) = identifier.split_at_checked(key.len()) else {
            return false;
        };
        let mut reader = Reader::new(rest);
        let Some(actual) = reader.read(SEQUENCE).filter(|_| reader.is_empty()) else {
            return false;
        };
        ct::public_equal(oid, key)
            && (is_curve(actual)
                || actual
                    .len()
                    .checked_sub(digest.len())
                    .and_then(|at| actual.split_at_checked(at))
                    .is_some_and(|(oid, d)| is_curve(oid) && ct::public_equal(d, digest)))
    }

    /// The public key in an X.509 `SubjectPublicKeyInfo`, not validated.
    pub(crate) fn spki_key(self, spki: &[u8]) -> Result<&[u8], KeyRejected> {
        self.unwrap_public_key(crate::der::spki_key_if(spki, |id| self.is_algorithm(id))?)
    }

    /// A public key without its [`Self::spki_key_prefix`].
    fn unwrap_public_key(self, wrapped: &[u8]) -> Result<&[u8], KeyRejected> {
        let expected = self.spki_key_prefix();
        wrapped
            .split_at_checked(expected.len())
            .filter(|(prefix, key)| {
                ct::public_equal(prefix, expected) && key.len() == self.public_key_len()
            })
            .map(|(_, key)| key)
            .ok_or_else(KeyRejected::invalid_encoding)
    }

    /// The public key in a PKCS#8 document's `BIT STRING`. The RFC's own
    /// examples (RFC 9548 §A.2.4) leave out its [`Self::spki_key_prefix`]
    /// and count its trailing zero bits as unused.
    fn pkcs8_public_key(self, bits: &[u8]) -> Result<&[u8], KeyRejected> {
        let [unused, key @ ..] = bits else {
            return Err(KeyRejected::invalid_encoding());
        };
        let unused = u32::from(*unused);
        let cleared = |b: u8| b.checked_shr(unused)?.checked_shl(unused);
        if key.last().is_none_or(|last| cleared(*last) != Some(*last)) {
            return Err(KeyRejected::invalid_encoding());
        }
        if key.len() == self.public_key_len() {
            return Ok(key);
        }
        self.unwrap_public_key(key)
    }

    /// The private key of a PKCS#8 document (RFC 9548 §5), little-endian,
    /// and the encoded public key a v2 one may have.
    ///
    /// The key is `K_M || M_1 || ... || M_k`, for `K = K_M · M_1 ··· M_k mod
    /// q` and any `k`, zero included. Some software wraps an unmasked one in
    /// another `OCTET STRING`, as RFC 8410 does.
    pub(crate) fn pkcs8_key<'a>(
        self,
        document: &'a [u8],
        dit: &Guard,
    ) -> Result<(Zeroizing<ArrayBuf<MAX_LEN>>, Option<&'a [u8]>), KeyRejected> {
        let (key, public_key) = crate::pkcs8::unwrap_if(document, |id| self.is_algorithm(id))?;
        let public_key = public_key
            .map(|bits| self.pkcs8_public_key(bits))
            .transpose()?;
        let wrapped = self.len().checked_add(2);
        // The length first: an unwrapped key's first byte is secret.
        let key = if Some(key.len()) == wrapped {
            match key {
                [OCTET_STRING, len, rest @ ..] if usize::from(*len) == rest.len() => rest,
                _ => return Err(KeyRejected::invalid_encoding()),
            }
        } else {
            key
        };
        let key = with_curve!(self, C => unmask::<C>(key, dit))?;
        Ok((key, public_key))
    }

    /// Whether the little-endian `d` is a private key: in `[1, q - 1]`.
    pub(crate) fn is_private_key(self, d: &[u8], dit: &Guard) -> bool {
        d.len() == self.len()
            && with_curve!(self, C => weierstrass::in_range::<C>(reversed(d).as_ref(), dit))
    }

    /// A random private key, into the first [`Self::len`] bytes of `out`.
    pub(crate) fn generate(
        self,
        rng: &dyn SecureRandom,
        out: &mut [u8],
        dit: &Guard,
    ) -> Result<(), Unspecified> {
        // As good a key little-endian as big-endian.
        with_curve!(self, C => weierstrass::generate_scalar::<C>(rng, out, dit))?;
        out.get_mut(..self.len()).ok_or(Unspecified)?.reverse();
        Ok(())
    }

    /// The public key of the private key `d`, into the first
    /// [`Self::public_key_len`] bytes of `out`.
    pub(crate) fn public_key(
        self,
        d: &[u8],
        out: &mut [u8],
        dit: &Guard,
    ) -> Result<(), Unspecified> {
        with_curve!(self, C => public_key::<C>(d, out, dit))
    }

    /// Whether `bytes` is a public key: a point of order `q`.
    pub(crate) fn is_public_key(self, bytes: &[u8]) -> bool {
        with_curve!(self, C => Affine::<C>::decode_le(bytes).is_some())
    }

    /// [`vko::agree`] with an encoded peer key.
    pub(crate) fn agree(
        self,
        d: &[u8],
        peer: &[u8],
        ukm: &[u8],
        out: &mut [u8],
        dit: &Guard,
    ) -> Result<(), Unspecified> {
        with_curve!(self, C => {
            let q = Affine::<C>::decode_le_any_order(peer).ok_or(Unspecified)?;
            vko::agree::<C>(reversed(d).as_ref(), &q, ukm, out, dit)
        })
    }

    /// Signs `digest`, of [`Self::digest`]: `s || r`, big-endian (RFC
    /// 9215 §3), into the first [`Self::public_key_len`] bytes of `out`.
    pub(crate) fn sign(
        self,
        d: &[u8],
        digest: &Digest,
        hedge: Option<&[u8]>,
        out: &mut [u8],
        dit: &Guard,
    ) -> Option<()> {
        let (s, r) = out.split_at_mut_checked(self.len())?;
        with_curve!(self, C => dsa::sign::<C>(reversed(d).as_ref(), digest, hedge, r, s, dit))
    }

    /// Whether `signature`, as [`Self::sign`] gives it, is of `h`. Public
    /// inputs only.
    pub(crate) fn verify(self, public_key: &[u8], h: &Digest, signature: &[u8]) -> bool {
        if h.algorithm() != self.digest() || signature.len() != self.public_key_len() {
            return false;
        }
        let (s, r) = signature.split_at(self.len().min(signature.len()));
        with_curve!(self, C => {
            Affine::<C>::decode_le(public_key).is_some_and(|q| dsa::verify::<C>(&q, h, r, s))
        })
    }
}

const EMPTY: ArrayBuf<MAX_LEN> = match ArrayBuf::zeroed(0) {
    Some(empty) => empty,
    None => panic!(),
};

/// A private key in the other byte order.
fn reversed(d: &[u8]) -> Zeroizing<ArrayBuf<MAX_LEN>> {
    let mut out = ArrayBuf::zeroed(d.len().min(MAX_LEN)).unwrap_or(EMPTY);
    for (o, &b) in out.as_mut().iter_mut().zip(d.iter().rev()) {
        *o = b;
    }
    Zeroizing(out)
}

fn public_key<C: Curve>(d: &[u8], out: &mut [u8], _: &Guard) -> Result<(), Unspecified> {
    let (mut d, valid) = C::Scalar::from_be_ct(reversed(d).as_ref());
    let (point, identity) = C::mul_base(&d);
    d.zeroize();
    if !valid.declassify() || identity.declassify() {
        return Err(Unspecified);
    }
    point.encode_le(out).ok_or(Unspecified)
}

/// The product of the `LEN`-byte little-endian factors in `masked`, each in
/// `[1, q - 1]`.
fn unmask<C: Curve>(masked: &[u8], _: &Guard) -> Result<Zeroizing<ArrayBuf<MAX_LEN>>, KeyRejected> {
    let factors = masked.chunks_exact(C::Scalar::LEN.max(1));
    if masked.is_empty() || !factors.remainder().is_empty() {
        return Err(KeyRejected::invalid_encoding());
    }
    let mut product = C::Scalar::ONE;
    let mut valid = ct::Choice::from_bit(1);
    for factor in factors {
        let (mut factor, in_range) = C::Scalar::from_be_ct(reversed(factor).as_ref());
        valid = ct::Choice::from_bit(valid.bit() & in_range.bit() & (factor.is_zero().bit() ^ 1));
        product = product.mul(&factor);
        factor.zeroize();
    }
    let mut key = product.to_be();
    product.zeroize();
    let mut out = Zeroizing(ArrayBuf::zeroed(C::Scalar::LEN).unwrap_or(EMPTY));
    copy(out.as_mut(), &key);
    out.as_mut().reverse();
    key.zeroize();
    if valid.declassify() {
        Ok(out)
    } else {
        Err(KeyRejected::invalid_component())
    }
}
