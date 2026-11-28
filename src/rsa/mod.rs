//! RSA (RFC 8017).
//!
//! PKCS#1 v1.5 and PSS signatures (verification with moduli of 1024 to 8192
//! bits), and two-prime private keys of 2048 to 8192 bits. PKCS#1 v1.5
//! signatures are byte-identical to `ring`'s.
//!
//! | Operation | Variants | API |
//! |---|---|---|
//! | OAEP | SHA-1, SHA-256, SHA-384, SHA-512 | [`OaepPublicEncryptingKey`], [`OaepPrivateDecryptingKey`] |
//! | PKCS#1 v1.5 encryption (legacy) | Implicit rejection on decryption | [`Pkcs1PublicEncryptingKey`], [`Pkcs1PrivateDecryptingKey`] |
//! | Key generation (FIPS 186-5 §A.1.3) | 2048, 3072, 4096, 8192 bits, `e = 65537` | `RsaKeyPair::generate`, [`PrivateDecryptingKey::generate`] |
//!
//! Keys are validated as `ring` validates them, and every private-key
//! operation runs on constant-time Montgomery arithmetic. Each result is
//! checked against the public key before it is used, so a fault in the CRT
//! computation cannot reveal a prime (the Bellcore attack).
//!
//! The verification algorithms (`RSA_PKCS1_2048_8192_SHA256`, ...) and
//! signing encodings (`RSA_PKCS1_SHA256`, ...) are in
//! [`signature`](crate::signature), as in both crates.
//!
//! # Example
//!
//! ```
//! # fn sign_and_verify(pkcs8: &[u8]) -> Result<(), Box<dyn core::error::Error>> {
//! use glomar::{rand, signature::{self, KeyPair, RsaKeyPair}};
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
    RSA_PKCS1_SHA3_256, RSA_PKCS1_SHA3_512, RSA_PKCS1_SHA224, RSA_PKCS1_SHA256, RSA_PKCS1_SHA384,
    RSA_PKCS1_SHA512, RSA_PSS_SHA256, RSA_PSS_SHA384, RSA_PSS_SHA512, RsaEncoding,
    RsaPssSaltLength, RsaSignatureEncoding,
};

use crate::bignum::{MAX_LIMBS, Modulus};
use crate::der::{self, Reader, Writer};
use crate::digest;
use crate::encoding::{AsDer, PublicKeyX509Der};
use crate::error::{KeyRejected, Unspecified};
use crate::field::{words_from_be, words_to_be};
use crate::platform::hex::Hex;
use crate::signature::{ParsedPublicKey, VerificationAlgorithm, sealed};
use core::fmt;
use crt::N_LIMBS;

/// The longest modulus, in bytes.
const MAX_LEN: usize = MAX_LIMBS * 8;
/// The longest DER `RSAPublicKey`: an 8192-bit modulus (and its sign byte)
/// and a 33-bit exponent.
const MAX_PUBLIC_KEY_LEN: usize = 1040;
/// The `AlgorithmIdentifier` of an RSA `SubjectPublicKeyInfo`.
const SPKI_ALGORITHM: [&[u8]; 2] = [&keypair::RSA_ENCRYPTION, &[]];

/// Parameters for RSA signature verification: padding, digest and the
/// allowed modulus lengths. Equal when configured the same.
#[derive(PartialEq, Eq)]
pub struct RsaParameters {
    encoding: RsaSignatureEncoding,
    min_bits: usize,
    name: &'static str,
}

impl fmt::Debug for RsaParameters {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name)?;
        if self.encoding.salt() != RsaPssSaltLength::Digest {
            write!(f, " with RSA-PSS salt length {:?}", self.encoding.salt())?;
        }
        Ok(())
    }
}

macro_rules! parameters {
    ($($(#[$doc:meta])* $name:ident: $min_bits:literal, $encoding:ident;)+) => {$(
        $(#[$doc])*
        pub const $name: RsaParameters = RsaParameters {
            encoding: padding::$encoding,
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
    /// PKCS#1 v1.5 with MD5, moduli of 2048 to 8192 bits. Verification of
    /// old OpenPGP signatures only; not in `ring` or `aws-lc-rs`.
    ///
    /// # Security
    ///
    /// **Legacy.** MD5 collisions take seconds, so a signature over MD5
    /// proves little about which message was signed (RFC 9580 §9.5).
    RSA_PKCS1_2048_8192_MD5_FOR_LEGACY_USE_ONLY: 2048, RSA_PKCS1_MD5;
    /// PKCS#1 v1.5 with RIPEMD-160, moduli of 2048 to 8192 bits.
    /// Verification of old OpenPGP signatures only; not in `ring` or
    /// `aws-lc-rs`.
    RSA_PKCS1_2048_8192_RIPEMD160: 2048, RSA_PKCS1_RIPEMD160;
    /// PKCS#1 v1.5 with MD5, moduli of 1024 to 8192 bits: PGP 2's
    /// signatures. Verification only; not in `ring` or `aws-lc-rs`. As
    /// [`RSA_PKCS1_2048_8192_MD5_FOR_LEGACY_USE_ONLY`] says.
    RSA_PKCS1_1024_8192_MD5_FOR_LEGACY_USE_ONLY: 1024, RSA_PKCS1_MD5;
    /// PKCS#1 v1.5 with RIPEMD-160, moduli of 1024 to 8192 bits.
    /// Verification of old OpenPGP signatures only; not in `ring` or
    /// `aws-lc-rs`.
    RSA_PKCS1_1024_8192_RIPEMD160_FOR_LEGACY_USE_ONLY: 1024, RSA_PKCS1_RIPEMD160;
    /// PKCS#1 v1.5 with SHA-224, moduli of 1024 to 8192 bits. Not in `ring`
    /// or `aws-lc-rs`.
    RSA_PKCS1_1024_8192_SHA224_FOR_LEGACY_USE_ONLY: 1024, RSA_PKCS1_SHA224;
    /// PKCS#1 v1.5 with SHA-256, moduli of 1024 to 8192 bits.
    RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY: 1024, RSA_PKCS1_SHA256;
    /// PKCS#1 v1.5 with SHA-384, moduli of 1024 to 8192 bits. Not in `ring`
    /// or `aws-lc-rs`.
    RSA_PKCS1_1024_8192_SHA384_FOR_LEGACY_USE_ONLY: 1024, RSA_PKCS1_SHA384;
    /// PKCS#1 v1.5 with SHA-512, moduli of 1024 to 8192 bits.
    RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY: 1024, RSA_PKCS1_SHA512;
    /// PKCS#1 v1.5 with SHA-256, moduli of 2048 to 8192 bits.
    RSA_PKCS1_2048_8192_SHA256: 2048, RSA_PKCS1_SHA256;
    /// PKCS#1 v1.5 with SHA-384, moduli of 2048 to 8192 bits.
    RSA_PKCS1_2048_8192_SHA384: 2048, RSA_PKCS1_SHA384;
    /// PKCS#1 v1.5 with SHA-512, moduli of 2048 to 8192 bits.
    RSA_PKCS1_2048_8192_SHA512: 2048, RSA_PKCS1_SHA512;
    /// PKCS#1 v1.5 with SHA-224, moduli of 2048 to 8192 bits. Not in `ring`
    /// or `aws-lc-rs`.
    RSA_PKCS1_2048_8192_SHA224: 2048, RSA_PKCS1_SHA224;
    /// PKCS#1 v1.5 with SHA3-256, moduli of 2048 to 8192 bits. Not in `ring`
    /// or `aws-lc-rs`.
    RSA_PKCS1_2048_8192_SHA3_256: 2048, RSA_PKCS1_SHA3_256;
    /// PKCS#1 v1.5 with SHA3-512, moduli of 2048 to 8192 bits. Not in `ring`
    /// or `aws-lc-rs`.
    RSA_PKCS1_2048_8192_SHA3_512: 2048, RSA_PKCS1_SHA3_512;
    /// PKCS#1 v1.5 with SHA-384, moduli of 3072 to 8192 bits.
    RSA_PKCS1_3072_8192_SHA384: 3072, RSA_PKCS1_SHA384;
    /// PKCS#1 v1.5 over the bare SHA-1 digest, moduli of 1024 to 8192 bits.
    ///
    /// Tor's netdoc signatures (dir-spec), such as `dir-key-certification`
    /// and `dir-key-crosscert` on authority key certificates. As
    /// [`RSA_PKCS1_2048_8192_SHA512_RAW_DIGEST`] says.
    ///
    /// # Security
    ///
    /// **Legacy.** SHA-1 collisions are practical (`SHAttered`, 2017), so a
    /// signature over SHA-1 proves little about which message was signed.
    RSA_PKCS1_1024_8192_SHA1_RAW_DIGEST_FOR_LEGACY_USE_ONLY: 1024, RSA_PKCS1_SHA1_RAW_DIGEST;
    /// PKCS#1 v1.5 over the bare SHA-256 digest, moduli of 2048 to 8192 bits:
    /// I2P's su3 signature type `RSA_SHA256_2048`. As
    /// [`RSA_PKCS1_2048_8192_SHA512_RAW_DIGEST`] says.
    RSA_PKCS1_2048_8192_SHA256_RAW_DIGEST: 2048, RSA_PKCS1_SHA256_RAW_DIGEST;
    /// PKCS#1 v1.5 over the bare SHA-384 digest, moduli of 2048 to 8192 bits:
    /// I2P's su3 signature type `RSA_SHA384_3072`. As
    /// [`RSA_PKCS1_2048_8192_SHA512_RAW_DIGEST`] says.
    RSA_PKCS1_2048_8192_SHA384_RAW_DIGEST: 2048, RSA_PKCS1_SHA384_RAW_DIGEST;
    /// PKCS#1 v1.5 over the bare SHA-512 digest, moduli of 2048 to 8192 bits.
    ///
    /// Without the `DigestInfo` that RFC 8017 §9.2 puts around the digest:
    /// I2P's su3 signatures (signature type `RSA_SHA512_4096`), which Java
    /// makes with `NONEwithRSA` over the digest. Standard verifiers reject
    /// them. Not in `ring` or `aws-lc-rs`.
    ///
    /// The message is the signed content, hashed here; `verify_digest` takes
    /// its digest. Prefer [`RSA_PKCS1_2048_8192_SHA512`] for anything but
    /// I2P.
    RSA_PKCS1_2048_8192_SHA512_RAW_DIGEST: 2048, RSA_PKCS1_SHA512_RAW_DIGEST;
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
    /// A DER `RSAPublicKey` (RFC 8017 §A.1.1), bare or in an SPKI.
    fn parse<'a>(&self, public_key: &'a [u8]) -> Result<&'a [u8], KeyRejected> {
        let key = if parse_public_key(public_key).is_some() {
            public_key
        } else {
            der::spki_key(public_key, SPKI_ALGORITHM)?
        };
        let (n, e) = parse_public_key(key).ok_or_else(KeyRejected::invalid_encoding)?;
        parse_modulus::<MAX_LIMBS>(n, self.min_bits, MAX_LEN * 8)?;
        parse_exponent(e, 3)?;
        Ok(key)
    }

    fn spki_algorithm(&self) -> [&'static [u8]; 2] {
        SPKI_ALGORITHM
    }

    /// `public_key` is a DER `RSAPublicKey` (RFC 8017 §A.1.1).
    fn verify(&self, public_key: &[u8], msg: &[u8], signature: &[u8]) -> bool {
        self.verify_digest(public_key, &self.hash(msg), signature)
    }

    fn verify_digest(&self, public_key: &[u8], digest: &digest::Digest, signature: &[u8]) -> bool {
        parse_public_key(public_key)
            .is_some_and(|(n, e)| self.verify_components(n, e, digest, signature))
    }
}

impl RsaParameters {
    /// These parameters with a PSS salt of `salt_len`; PKCS#1 v1.5 ignores
    /// it. As in `aws-lc-rs`.
    ///
    /// Verification takes `&'static` parameters, so build them in a
    /// constant:
    ///
    /// ```
    /// use glomar::signature::{self, RsaPssSaltLength};
    ///
    /// const VERIFY_ALG: signature::RsaParameters =
    ///     signature::RSA_PSS_2048_8192_SHA256.with_pss_salt_length(RsaPssSaltLength::Max);
    /// let _ = signature::UnparsedPublicKey::new(&VERIFY_ALG, b"");
    /// ```
    #[must_use]
    pub const fn with_pss_salt_length(mut self, salt_len: RsaPssSaltLength) -> Self {
        self.encoding = self.encoding.with_pss_salt_length(salt_len);
        self
    }

    /// The bit length of the modulus of `public_key`, a DER `RSAPublicKey`
    /// (RFC 8017 §A.1.1).
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `public_key` is malformed.
    pub fn public_modulus_len(public_key: &[u8]) -> Result<u32, Unspecified> {
        let (n, _) = parse_public_key(public_key).ok_or(Unspecified)?;
        let first = n.first().filter(|&&b| b != 0).ok_or(Unspecified)?;
        Ok(u32::try_from(bit_len(n.len(), *first))?)
    }

    /// The shortest modulus accepted, in bits.
    #[must_use]
    pub fn min_modulus_len(&self) -> u32 {
        u32::try_from(self.min_bits).unwrap_or(u32::MAX)
    }

    /// The longest modulus accepted, in bits.
    #[must_use]
    pub fn max_modulus_len(&self) -> u32 {
        u32::try_from(MAX_LEN * 8).unwrap_or(u32::MAX)
    }

    fn hash(&self, msg: &[u8]) -> digest::Digest {
        digest::digest(self.encoding.digest(), msg)
    }

    /// RSASSA-PKCS1-v1_5-VERIFY (§8.2.2) or RSASSA-PSS-VERIFY (§8.1.2) for
    /// the message hash `digest`. Variable time: every input is public.
    fn verify_components(
        &self,
        n: &[u8],
        e: &[u8],
        digest: &digest::Digest,
        signature: &[u8],
    ) -> bool {
        if digest.algorithm() != self.encoding.digest() {
            return false;
        }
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
        rsavp1(&n, e, signature, em) && self.encoding.verify(digest.as_ref(), em, bits)
    }
}

/// The DER `RSAPublicKey` (§A.1.1) of `n` and `e` into `out`; its length.
fn encode_public_key(
    n: &[u8],
    e: &[u8],
    out: &mut [u8; MAX_PUBLIC_KEY_LEN],
) -> Result<usize, KeyRejected> {
    let mut body = [0; MAX_PUBLIC_KEY_LEN];
    let mut w = Writer::new(&mut body);
    w.unsigned(n);
    w.unsigned(e);
    let body_len = w.finish().ok_or_else(KeyRejected::too_large)?;
    let mut w = Writer::new(out);
    w.header(der::SEQUENCE, body_len);
    w.bytes(body.get(..body_len).unwrap_or_default());
    w.finish().ok_or_else(KeyRejected::too_large)
}

/// RSAVP1 (§5.2.2): `s^e mod n` into `out`, as long as `n`, for the
/// signature `s` of that length; false unless `0 < s < n`.
fn rsavp1<const L: usize>(n: &Modulus<L>, e: u64, signature: &[u8], out: &mut [u8]) -> bool {
    if signature.len() != out.len() {
        return false;
    }
    let s = words_from_be::<L>(signature);
    if !n.contains(&s).declassify() || s.iter().all(|&limb| limb == 0) {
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
        let mut der = [0; MAX_PUBLIC_KEY_LEN];
        Ok(Self {
            der_len: encode_public_key(n, e, &mut der)?,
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

    /// A key from a DER `RSAPublicKey` (RFC 8017 §A.1.1) or an X.509
    /// `SubjectPublicKeyInfo` wrapping one: a modulus of 2048 to 8192 bits
    /// and an odd exponent from 3 to `2^33 - 1`.
    ///
    /// # Errors
    ///
    /// [`KeyRejected`] if `input` is malformed or out of those ranges.
    pub fn from_der(input: &[u8]) -> Result<Self, KeyRejected> {
        match parse_public_key(input) {
            Some((n, e)) => Self::new(n, e, 3),
            None => Self::from_spki(input, 3),
        }
    }

    /// The modulus `n`.
    #[must_use]
    pub fn modulus(&self) -> crate::io::Positive<'_> {
        crate::io::Positive::new_non_empty_without_leading_zeros(self.components().0)
    }

    /// The public exponent `e`.
    #[must_use]
    pub fn exponent(&self) -> crate::io::Positive<'_> {
        crate::io::Positive::new_non_empty_without_leading_zeros(self.components().1)
    }

    /// `n` and `e`; `new` checked them.
    fn components(&self) -> (&[u8], &[u8]) {
        parse_public_key(self.as_ref()).unwrap_or_default()
    }

    /// From a DER `SubjectPublicKeyInfo` for `rsaEncryption` (RFC 8017
    /// §A.1, RFC 5280 §4.1.2.7).
    fn from_spki(spki: &[u8], min_e: u64) -> Result<Self, KeyRejected> {
        let key = der::spki_key(spki, SPKI_ALGORITHM)?;
        let (n, e) = parse_public_key(key).ok_or_else(KeyRejected::invalid_encoding)?;
        Self::new(n, e, min_e)
    }
}

impl crate::encoding::sealed::Sealed for PublicKey {}

impl AsDer<PublicKeyX509Der<'static>> for PublicKey {
    fn as_der(&self) -> Result<PublicKeyX509Der<'static>, Unspecified> {
        PublicKeyX509Der::from_writer(|w| {
            w.spki(SPKI_ALGORITHM, self.as_ref());
        })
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
        let (n, e) = (self.n.as_ref(), self.e.as_ref());
        if params.verify_components(n, e, &params.hash(message), signature) {
            Ok(())
        } else {
            Err(Unspecified)
        }
    }

    /// The key as a [`ParsedPublicKey`] for `params`, validated once for
    /// any number of verifications. As in `aws-lc-rs`.
    ///
    /// # Errors
    ///
    /// [`KeyRejected`] if `n` or `e` is malformed or out of `params`'s
    /// range.
    pub fn to_parsed_public_key(
        &self,
        params: &'static RsaParameters,
    ) -> Result<ParsedPublicKey, KeyRejected> {
        let mut der = [0; MAX_PUBLIC_KEY_LEN];
        let len = encode_public_key(self.n.as_ref(), self.e.as_ref(), &mut der)?;
        ParsedPublicKey::new(params, der.get(..len).unwrap_or_default())
    }
}

impl<B: AsRef<[u8]>> PublicKeyComponents<B> {
    /// The key, validated as [`PublicKey::from_der`] does.
    fn public_key(&self) -> Result<PublicKey, KeyRejected> {
        PublicKey::new(self.n.as_ref(), self.e.as_ref(), 3)
    }
}

impl<B> crate::encoding::sealed::Sealed for PublicKeyComponents<B> {}

impl<B: AsRef<[u8]>> AsDer<PublicKeyX509Der<'static>> for PublicKeyComponents<B> {
    /// An X.509 `SubjectPublicKeyInfo` for `rsaEncryption`.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] unless the components pass [`PublicKey::from_der`]'s
    /// checks.
    fn as_der(&self) -> Result<PublicKeyX509Der<'static>, Unspecified> {
        self.public_key()?.as_der()
    }
}

impl<B: FromIterator<u8>> From<&PublicKey> for PublicKeyComponents<B> {
    fn from(key: &PublicKey) -> Self {
        let (n, e) = key.components();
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
