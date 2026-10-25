//! RSA (RFC 8017), API-compatible with `ring::rsa` and `aws_lc_rs::rsa`.
//!
//! PKCS#1 v1.5 and PSS signatures (verification with moduli of 1024 to 8192
//! bits), OAEP and PKCS#1 v1.5 encryption, and key generation (FIPS 186-5
//! §A.1.3), with two-prime private keys of 2048 to 8192 bits.
//!
//! Keys are validated as `ring` validates them, and every private-key
//! operation is constant time. Each result is checked against the public
//! key before it is used, so a fault in the CRT computation cannot reveal a
//! prime (the Bellcore attack).
//!
//! The verification algorithms (`RSA_PKCS1_2048_8192_SHA256`, ...) and
//! signing encodings (`RSA_PKCS1_SHA256`, ...) are in
//! [`signature`](crate::signature), as in both crates.
//!
//! # Example
//!
//! ```
//! # fn sign_and_verify(pkcs8: &[u8]) -> Result<(), Box<dyn core::error::Error>> {
//! use tachyon_crypto::{rand, signature::{self, KeyPair, RsaKeyPair}};
//!
//! let key_pair = RsaKeyPair::from_pkcs8(pkcs8)?;
//! let mut sig = [0; 512];
//! let sig = &mut sig[..key_pair.public_modulus_len()];
//! key_pair.sign(&signature::RSA_PSS_SHA256, &rand::SystemRandom::new(), b"hello", sig)?;
//!
//! let peer = signature::UnparsedPublicKey::new(
//!     &signature::RSA_PSS_2048_8192_SHA256,
//!     key_pair.public_key().as_ref(),
//! );
//! peer.verify(b"hello", sig)?;
//! # Ok(())
//! # }
//! ```

pub(crate) mod crt;
pub(crate) mod eme;
mod encryption;
mod keygen;
mod keypair;
mod padding;
mod primes;

pub use encryption::{
    EncryptionAlgorithmId, OAEP_SHA1_MGF1SHA1, OAEP_SHA256_MGF1SHA256, OAEP_SHA384_MGF1SHA384,
    OAEP_SHA512_MGF1SHA512, OaepAlgorithm, OaepPrivateDecryptingKey, OaepPublicEncryptingKey,
    Pkcs1PrivateDecryptingKey, Pkcs1PublicEncryptingKey, PrivateDecryptingKey, PublicEncryptingKey,
};
pub use keygen::KeySize;
pub use keypair::{KeyPair, KeyPairComponents};
pub use padding::{
    RSA_PKCS1_SHA256, RSA_PKCS1_SHA384, RSA_PKCS1_SHA512, RSA_PSS_SHA256, RSA_PSS_SHA384,
    RSA_PSS_SHA512, RsaEncoding, RsaSignatureEncoding,
};

use crate::bignum::{MAX_LIMBS, Modulus};
use crate::der::{self, Reader, Writer};
use crate::digest;
use crate::encoding::{AsDer, PublicKeyX509Der};
use crate::error::{KeyRejected, Unspecified};
use crate::field::{words_from_be, words_to_be};
use crate::platform::hex::Hex;
use crate::signature::{VerificationAlgorithm, sealed};
use core::fmt;
use crt::N_LIMBS;

/// The longest modulus, in bytes.
const MAX_LEN: usize = MAX_LIMBS * 8;
/// The longest DER `RSAPublicKey`: an 8192-bit modulus (and its sign byte)
/// and a 33-bit exponent.
const MAX_PUBLIC_KEY_LEN: usize = 1040;

/// Parameters for RSA signature verification: padding, digest and the
/// allowed modulus lengths.
pub struct RsaParameters {
    encoding: &'static RsaSignatureEncoding,
    min_bits: usize,
    name: &'static str,
}

impl fmt::Debug for RsaParameters {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name)
    }
}

macro_rules! parameters {
    ($($(#[$doc:meta])* $name:ident: $min_bits:literal, $encoding:ident;)+) => {$(
        $(#[$doc])*
        pub static $name: RsaParameters = RsaParameters {
            encoding: &padding::$encoding,
            min_bits: $min_bits,
            name: stringify!($name),
        };
    )+};
}

parameters! {
    /// PKCS#1 v1.5 with SHA-1, moduli of 1024 to 8192 bits.
    RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY: 1024, RSA_PKCS1_SHA1;
    /// PKCS#1 v1.5 with SHA-1, moduli of 2048 to 8192 bits.
    RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY: 2048, RSA_PKCS1_SHA1;
    /// PKCS#1 v1.5 with SHA-256, moduli of 1024 to 8192 bits.
    RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY: 1024, RSA_PKCS1_SHA256;
    /// PKCS#1 v1.5 with SHA-512, moduli of 1024 to 8192 bits.
    RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY: 1024, RSA_PKCS1_SHA512;
    /// PKCS#1 v1.5 with SHA-256, moduli of 2048 to 8192 bits.
    RSA_PKCS1_2048_8192_SHA256: 2048, RSA_PKCS1_SHA256;
    /// PKCS#1 v1.5 with SHA-384, moduli of 2048 to 8192 bits.
    RSA_PKCS1_2048_8192_SHA384: 2048, RSA_PKCS1_SHA384;
    /// PKCS#1 v1.5 with SHA-512, moduli of 2048 to 8192 bits.
    RSA_PKCS1_2048_8192_SHA512: 2048, RSA_PKCS1_SHA512;
    /// PKCS#1 v1.5 with SHA-384, moduli of 3072 to 8192 bits.
    RSA_PKCS1_3072_8192_SHA384: 3072, RSA_PKCS1_SHA384;
    /// PSS with SHA-256 (MGF1 with SHA-256, 32-byte salt), moduli of 2048 to
    /// 8192 bits.
    RSA_PSS_2048_8192_SHA256: 2048, RSA_PSS_SHA256;
    /// PSS with SHA-384 (MGF1 with SHA-384, 48-byte salt), moduli of 2048 to
    /// 8192 bits.
    RSA_PSS_2048_8192_SHA384: 2048, RSA_PSS_SHA384;
    /// PSS with SHA-512 (MGF1 with SHA-512, 64-byte salt), moduli of 2048 to
    /// 8192 bits.
    RSA_PSS_2048_8192_SHA512: 2048, RSA_PSS_SHA512;
}

impl VerificationAlgorithm for RsaParameters {}

impl sealed::Sealed for RsaParameters {
    /// `public_key` is a DER `RSAPublicKey` (RFC 8017 §A.1.1).
    fn verify(&self, public_key: &[u8], msg: &[u8], signature: &[u8]) -> bool {
        parse_public_key(public_key)
            .is_some_and(|(n, e)| self.verify_components(n, e, msg, signature))
    }
}

impl RsaParameters {
    /// RSASSA-PKCS1-v1_5-VERIFY (§8.2.2) or RSASSA-PSS-VERIFY (§8.1.2).
    /// Variable time: every input is public.
    fn verify_components(&self, n: &[u8], e: &[u8], msg: &[u8], signature: &[u8]) -> bool {
        let (Ok((n, bits)), Ok(e)) = (
            parse_modulus::<MAX_LIMBS>(n, self.min_bits, MAX_LEN * 8),
            parse_exponent(e, 3),
        ) else {
            return false;
        };
        let n = Modulus::new(&n, bits);
        let mut em = [0; MAX_LEN];
        let Some(em) = em.get_mut(..byte_len(bits)) else {
            return false;
        };
        let hash = digest::digest(self.encoding.digest(), msg);
        rsavp1(&n, e, signature, em) && self.encoding.verify(hash.as_ref(), em, bits)
    }
}

/// RSAVP1 (§5.2.2): `s^e mod n` into `out`, as long as `n`, for the
/// signature `s` of that length; false unless `0 < s < n`.
fn rsavp1<const L: usize>(n: &Modulus<L>, e: u64, signature: &[u8], out: &mut [u8]) -> bool {
    if signature.len() != out.len() {
        return false;
    }
    let s = words_from_be::<L>(signature);
    if n.contains(&s).bit() == 0 || s.iter().all(|&limb| limb == 0) {
        return false;
    }
    words_to_be(&n.pow_vartime(&s, e), out);
    true
}

/// `SEQUENCE { modulus INTEGER, publicExponent INTEGER }`.
fn parse_public_key(der: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut outer = Reader::new(der);
    let mut key = Reader::new(outer.read(der::SEQUENCE)?);
    let (n, e) = (key.read_unsigned()?, key.read_unsigned()?);
    (outer.is_empty() && key.is_empty()).then_some((n, e))
}

/// A modulus with no leading zeros, odd, of at least `min_bits` rounded up
/// to whole bytes (as `ring` counts) and at most `max_bits`, and its bit
/// length. Variable time: public keys only.
fn parse_modulus<const L: usize>(
    n: &[u8],
    min_bits: usize,
    max_bits: usize,
) -> Result<([u64; L], usize), KeyRejected> {
    if n.len() > MAX_LEN.min(L.saturating_mul(8)) {
        return Err(KeyRejected::too_large());
    }
    let (Some(&first), Some(&last)) = (n.first(), n.last()) else {
        return Err(KeyRejected::invalid_encoding());
    };
    if first == 0 {
        return Err(KeyRejected::invalid_encoding());
    }
    if last & 1 == 0 {
        return Err(KeyRejected::invalid_component());
    }
    let bits = bit_len(n.len(), first);
    if n.len().saturating_mul(8) < min_bits {
        return Err(KeyRejected::too_small());
    }
    if bits > max_bits {
        return Err(KeyRejected::too_large());
    }
    Ok((words_from_be(n), bits))
}

/// A public exponent with no leading zeros: odd, in `[min, 2^33 - 1]`, as in
/// `ring`.
fn parse_exponent(e: &[u8], min: u64) -> Result<u64, KeyRejected> {
    if e.len() > 5 {
        return Err(KeyRejected::too_large());
    }
    if e.first().is_none_or(|&b| b == 0) {
        return Err(KeyRejected::invalid_encoding());
    }
    let value = e.iter().fold(0, |acc, &b| acc << 8 | u64::from(b));
    if value < min {
        return Err(KeyRejected::too_small());
    }
    if value >= 1 << 33 {
        return Err(KeyRejected::too_large());
    }
    if value & 1 == 0 {
        return Err(KeyRejected::invalid_component());
    }
    Ok(value)
}

/// The bit length of `len` big-endian bytes starting with `first != 0`.
fn bit_len(len: usize, first: u8) -> usize {
    (len << 3).saturating_sub(first.leading_zeros().try_into().unwrap_or(0))
}

/// The length of `bits` bits in whole bytes.
const fn byte_len(bits: usize) -> usize {
    bits.saturating_add(7) >> 3
}

/// The public key of a [`KeyPair`]. `as_ref` is its DER `RSAPublicKey`
/// (RFC 8017 §A.1.1), the encoding the `RSA_*` verification algorithms
/// take; [`AsDer`] gives its X.509 `SubjectPublicKeyInfo`.
#[derive(Clone)]
pub struct PublicKey {
    der: [u8; MAX_PUBLIC_KEY_LEN],
    der_len: usize,
    n: Modulus<N_LIMBS>,
    bits: usize,
    e: u64,
}

impl PublicKey {
    /// A modulus of 2048 to 8192 bits and an exponent of at least `min_e`.
    fn new(n: &[u8], e: &[u8], min_e: u64) -> Result<Self, KeyRejected> {
        let (limbs, bits) = parse_modulus::<N_LIMBS>(n, 2048, 8192)?;
        let exponent = parse_exponent(e, min_e)?;
        let mut body = [0; MAX_PUBLIC_KEY_LEN];
        let mut w = Writer::new(&mut body);
        w.unsigned(n);
        w.unsigned(e);
        let body_len = w.len();
        let body = body.get(..body_len).unwrap_or_default();
        let mut der = [0; MAX_PUBLIC_KEY_LEN];
        let mut w = Writer::new(&mut der);
        w.header(der::SEQUENCE, body.len());
        w.bytes(body);
        Ok(Self {
            der_len: w.len(),
            der,
            n: Modulus::new(&limbs, bits),
            bits,
            e: exponent,
        })
    }

    /// The length of the modulus, and of signatures, in bytes.
    #[must_use]
    pub const fn modulus_len(&self) -> usize {
        byte_len(self.bits)
    }

    /// From a DER `SubjectPublicKeyInfo` for `rsaEncryption` (RFC 8017
    /// §A.1, RFC 5280 §4.1.2.7).
    fn from_spki(spki: &[u8], min_e: u64) -> Result<Self, KeyRejected> {
        let bad = KeyRejected::invalid_encoding;
        let mut outer = Reader::new(spki);
        let mut info = Reader::new(outer.read(der::SEQUENCE).ok_or_else(bad)?);
        if info.read(der::SEQUENCE).ok_or_else(bad)? != keypair::RSA_ENCRYPTION {
            return Err(KeyRejected::wrong_algorithm());
        }
        let key = info
            .read(der::BIT_STRING)
            .and_then(|bits| bits.strip_prefix(&[0]))
            .ok_or_else(bad)?;
        let (n, e) = parse_public_key(key).ok_or_else(bad)?;
        if !(outer.is_empty() && info.is_empty()) {
            return Err(bad());
        }
        Self::new(n, e, min_e)
    }
}

impl crate::encoding::sealed::Sealed for PublicKey {}

impl AsDer<PublicKeyX509Der<'static>> for PublicKey {
    fn as_der(&self) -> Result<PublicKeyX509Der<'static>, Unspecified> {
        let key = self.as_ref();
        let algorithm_len = keypair::RSA_ENCRYPTION.len();
        let bit_string_len = key.len().saturating_add(1);
        let body_len = der::tlv_len(algorithm_len).saturating_add(der::tlv_len(bit_string_len));
        Ok(PublicKeyX509Der::from_writer(|w| {
            w.header(der::SEQUENCE, body_len);
            w.header(der::SEQUENCE, algorithm_len);
            w.bytes(&keypair::RSA_ENCRYPTION);
            w.header(der::BIT_STRING, bit_string_len);
            w.bytes(&[0]);
            w.bytes(key);
        }))
    }
}

impl AsRef<[u8]> for PublicKey {
    fn as_ref(&self) -> &[u8] {
        self.der.get(..self.der_len).unwrap_or_default()
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("PublicKey")
            .field(&Hex(self.as_ref()))
            .finish()
    }
}

/// An RSA public key as its modulus `n` and exponent `e`, each big-endian
/// without leading zeros.
#[derive(Clone, Copy)]
pub struct PublicKeyComponents<B> {
    /// The modulus.
    pub n: B,
    /// The public exponent.
    pub e: B,
}

impl<B: AsRef<[u8]>> PublicKeyComponents<B> {
    /// Verifies `signature` over `message` with `params`.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the key or signature is malformed or the signature
    /// is invalid.
    pub fn verify(
        &self,
        params: &RsaParameters,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), Unspecified> {
        if params.verify_components(self.n.as_ref(), self.e.as_ref(), message, signature) {
            Ok(())
        } else {
            Err(Unspecified)
        }
    }
}

impl<B: FromIterator<u8>> From<&PublicKey> for PublicKeyComponents<B> {
    fn from(key: &PublicKey) -> Self {
        let (n, e) = parse_public_key(key.as_ref()).unwrap_or_default();
        Self {
            n: n.iter().copied().collect(),
            e: e.iter().copied().collect(),
        }
    }
}

impl<B: fmt::Debug> fmt::Debug for PublicKeyComponents<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicKeyComponents")
            .field("n", &self.n)
            .field("e", &self.e)
            .finish()
    }
}

#[cfg(test)]
mod tests;
