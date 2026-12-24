//! RSA (RFC 9580 §5.5.5.1): PKCS#1 v1.5 signatures and encryption.
//!
//! glomar's RSA signs and decrypts with `e = 65537` and moduli of 2048 to
//! 8192 bits, and verifies from 1024 bits with any `e` from 3.

use std::io::Write;

use glomar::encoding::AsDer;
use glomar::rsa::{KeyPair, KeySize, Pkcs1PrivateDecryptingKey, Pkcs1PublicEncryptingKey};
use glomar::rsa::{PrivateDecryptingKey, PublicEncryptingKey};
use glomar::signature::{self, RsaEncoding, RsaParameters, UnparsedPublicKey};
use glomar::zeroize::Zeroizing;

use crate::secret::Secret;

use crate::crypto::der;
use crate::crypto::hash::HashAlgorithm;
use crate::crypto::{Decryptor, Signer};
use crate::errors::{Error, Result, backtrace};
use crate::ser::Serialize;
use crate::types::{Mpi, PkeskBytes, RsaPublicParams, SignatureBytes};
use crate::util::left_pad;

/// An RSA secret key, with OpenPGP's `d`, `p`, `q` and `u = p^-1 mod q`.
pub struct SecretKey {
    // Boxed: glomar's key pair has room for the largest modulus.
    pair: Box<KeyPair>,
    n: Mpi,
    e: Mpi,
    d: Secret<Vec<u8>>,
    p: Secret<Vec<u8>>,
    q: Secret<Vec<u8>>,
    u: Secret<Vec<u8>>,
}

impl Clone for SecretKey {
    fn clone(&self) -> Self {
        Self {
            pair: self.pair.clone(),
            n: self.n.clone(),
            e: self.e.clone(),
            d: self.d.clone(),
            p: self.p.clone(),
            q: self.q.clone(),
            u: self.u.clone(),
        }
    }
}

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "rsa::SecretKey({} bits)", self.size().saturating_mul(8))
    }
}

impl PartialEq for SecretKey {
    fn eq(&self, other: &Self) -> bool {
        self.n == other.n && self.e == other.e && self.d == other.d
    }
}

impl Eq for SecretKey {}

fn rsa_err(e: impl std::error::Error + Send + Sync + 'static) -> Error {
    Error::RSAError {
        source: Box::new(e),
        backtrace: backtrace(),
    }
}

impl SecretKey {
    /// Generates a key of `bit_size` bits: 3072, 4096 or 8192. The
    /// primes come from glomar's random number generator, not `rng`.
    ///
    /// # Errors
    ///
    /// For another size, or if the random number generator fails.
    pub fn generate<R: rand_core::CryptoRng + rand_core::RngCore>(
        _rng: R,
        bit_size: usize,
    ) -> Result<Self> {
        let size = match bit_size {
            3072 => KeySize::Rsa3072,
            4096 => KeySize::Rsa4096,
            8192 => KeySize::Rsa8192,
            other => return Err(unsupported_err!("RSA key size {other}")),
        };
        let pair = KeyPair::generate(size).map_err(rsa_err)?;
        Self::from_pair(pair)
    }

    /// The key from its PKCS#8 encoding's components.
    #[allow(clippy::many_single_char_names, reason = "RFC 8017's names")]
    fn from_pair(pair: KeyPair) -> Result<Self> {
        let pkcs8 = pair.as_der().map_err(rsa_err)?;
        let parts = pkcs8_components(pkcs8.as_ref()).ok_or_else(|| format_err!("RSA PKCS#8"))?;
        let [n, e, d, p, q, _, _, q_inv] = parts;
        // PKCS#1's `qInv = q^-1 mod p` is OpenPGP's `u` with the primes swapped.
        Ok(Self {
            pair: Box::new(pair),
            n: Mpi::from_slice(&n),
            e: Mpi::from_slice(&e),
            d: d.into(),
            p: q.into(),
            q: p.into(),
            u: q_inv.into(),
        })
    }

    /// The key from OpenPGP's components; `n` must match the primes.
    pub(crate) fn from_parts(
        public: &RsaPublicParams,
        d: &[u8],
        p: &[u8],
        q: &[u8],
        u: &[u8],
    ) -> Result<Self> {
        ensure!(
            public.e.as_bytes() == [1, 0, 1],
            "RSA keys need e = 65537 here"
        );
        let pair = KeyPair::from_primes(p, q).map_err(rsa_err)?;
        ensure!(
            pair.public().modulus().big_endian_without_leading_zero() == public.n.as_bytes(),
            "RSA primes do not match the modulus"
        );
        Ok(Self {
            pair: Box::new(pair),
            n: public.n.clone(),
            e: public.e.clone(),
            d: Secret::new(d.to_vec()),
            p: Secret::new(p.to_vec()),
            q: Secret::new(q.to_vec()),
            u: Secret::new(u.to_vec()),
        })
    }

    /// The modulus length in octets.
    #[must_use]
    pub const fn size(&self) -> usize {
        self.pair.public_modulus_len()
    }

    /// `d`, `p`, `q` and `u`, big-endian.
    ///
    /// # Errors
    ///
    /// Never; the `Result` matches rPGP.
    #[allow(clippy::type_complexity, reason = "rPGP's signature")]
    pub fn to_bytes(&self) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>)> {
        Ok((
            self.d.to_vec(),
            self.p.to_vec(),
            self.q.to_vec(),
            self.u.to_vec(),
        ))
    }

    pub(crate) fn public_params(&self) -> RsaPublicParams {
        RsaPublicParams {
            n: self.n.clone(),
            e: self.e.clone(),
        }
    }
}

impl From<&SecretKey> for RsaPublicParams {
    fn from(key: &SecretKey) -> Self {
        key.public_params()
    }
}

/// The contents of the eight `INTEGER`s of PKCS#8's `RSAPrivateKey`.
fn pkcs8_components(pkcs8: &[u8]) -> Option<[Zeroizing<Vec<u8>>; 8]> {
    let mut outer = der::Reader::new(der::Reader::new(pkcs8).read(der::SEQUENCE)?);
    outer.read(der::INTEGER)?;
    outer.read(der::SEQUENCE)?;
    let key = outer.read(der::OCTET_STRING)?;
    let mut key = der::Reader::new(der::Reader::new(key).read(der::SEQUENCE)?);
    key.read(der::INTEGER)?;
    let mut parts: [Zeroizing<Vec<u8>>; 8] = Default::default();
    for part in &mut parts {
        *part = Zeroizing::new(key.unsigned()?.to_vec());
    }
    Some(parts)
}

/// DER `AlgorithmIdentifier` of `rsaEncryption` (RFC 8017 §A.1).
const RSA_ENCRYPTION: [u8; 15] = [
    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
];

/// DER `SubjectPublicKeyInfo` (RFC 5280 §4.1) of `key`.
fn spki_der(key: &RsaPublicParams) -> Result<Vec<u8>> {
    let mut bits = vec![0];
    bits.extend(public_der(key)?);
    let mut body = RSA_ENCRYPTION.to_vec();
    der::put(&mut body, der::BIT_STRING, &bits).ok_or(Error::InvalidKeyLength)?;
    let mut out = Vec::new();
    der::put(&mut out, der::SEQUENCE, &body).ok_or(Error::InvalidKeyLength)?;
    Ok(out)
}

/// DER `RSAPublicKey` (RFC 8017 §A.1.1) of `key`.
fn public_der(key: &RsaPublicParams) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    der::put_unsigned(&mut body, key.n.as_bytes()).ok_or(Error::InvalidKeyLength)?;
    der::put_unsigned(&mut body, key.e.as_bytes()).ok_or(Error::InvalidKeyLength)?;
    let mut out = Vec::new();
    der::put(&mut out, der::SEQUENCE, &body).ok_or(Error::InvalidKeyLength)?;
    Ok(out)
}

fn encoding(hash: HashAlgorithm) -> Result<&'static dyn RsaEncoding> {
    Ok(match hash {
        HashAlgorithm::Sha224 => &signature::RSA_PKCS1_SHA224,
        HashAlgorithm::Sha256 => &signature::RSA_PKCS1_SHA256,
        HashAlgorithm::Sha384 => &signature::RSA_PKCS1_SHA384,
        HashAlgorithm::Sha512 => &signature::RSA_PKCS1_SHA512,
        HashAlgorithm::Sha3_256 => &signature::RSA_PKCS1_SHA3_256,
        HashAlgorithm::Sha3_512 => &signature::RSA_PKCS1_SHA3_512,
        other => return Err(unsupported_err!("RSA signatures with {other}")),
    })
}

/// Verification takes moduli from 1024 bits, for old keys; signing and
/// encryption need 2048.
fn parameters(hash: HashAlgorithm) -> Result<&'static RsaParameters> {
    Ok(match hash {
        HashAlgorithm::Md5 => &signature::RSA_PKCS1_1024_8192_MD5_FOR_LEGACY_USE_ONLY,
        HashAlgorithm::Sha1 => &signature::RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY,
        HashAlgorithm::Ripemd160 => &signature::RSA_PKCS1_1024_8192_RIPEMD160_FOR_LEGACY_USE_ONLY,
        HashAlgorithm::Sha224 => &signature::RSA_PKCS1_1024_8192_SHA224_FOR_LEGACY_USE_ONLY,
        HashAlgorithm::Sha256 => &signature::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY,
        HashAlgorithm::Sha384 => &signature::RSA_PKCS1_1024_8192_SHA384_FOR_LEGACY_USE_ONLY,
        HashAlgorithm::Sha512 => &signature::RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY,
        HashAlgorithm::Sha3_256 => &signature::RSA_PKCS1_2048_8192_SHA3_256,
        HashAlgorithm::Sha3_512 => &signature::RSA_PKCS1_2048_8192_SHA3_512,
        other => return Err(unsupported_err!("RSA signatures with {other}")),
    })
}

/// A digest as glomar's [`glomar::digest::Digest`].
fn digest(hash: HashAlgorithm, hashed: &[u8]) -> Result<glomar::digest::Digest> {
    Ok(hash.glomar_digest(hashed)?)
}

impl Signer for SecretKey {
    fn sign(&self, hash: HashAlgorithm, digest_bytes: &[u8]) -> Result<SignatureBytes> {
        let mut sig = vec![0; self.size()];
        self.pair
            .sign_digest(encoding(hash)?, &digest(hash, digest_bytes)?, &mut sig)
            .map_err(|source| Error::SigningError { source })?;
        Ok(SignatureBytes::Mpis(vec![Mpi::from_slice(&sig)]))
    }
}

impl Decryptor for SecretKey {
    type EncryptionFields<'a> = &'a Mpi;

    fn decrypt(&self, ciphertext: &Mpi) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        let key = Pkcs1PrivateDecryptingKey::new(PrivateDecryptingKey::from_key_pair(
            (*self.pair).clone(),
        ))
        .map_err(rsa_err)?;
        let ct = left_pad(ciphertext.as_bytes(), self.size()).ok_or(Error::InvalidInput {
            backtrace: backtrace(),
        })?;
        let mut out = zeroize::Zeroizing::new(vec![0; self.size()]);
        // Invalid padding gives a pseudo-random message, never an error, so
        // the session key checksum or the AEAD tag rejects it later.
        let len = key.decrypt(&ct, &mut out).map_err(rsa_err)?.len();
        out.truncate(len);
        Ok(out)
    }
}

impl Serialize for SecretKey {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        for part in [&self.d, &self.p, &self.q, &self.u] {
            Mpi::from_slice(part).to_writer(w)?;
        }
        Ok(())
    }

    fn write_len(&self) -> usize {
        [&self.d, &self.p, &self.q, &self.u]
            .iter()
            .map(|part| Mpi::from_slice(part).write_len())
            .fold(0, usize::saturating_add)
    }
}

/// Encrypts `plaintext` (the encoded session key) to `key`. The PKCS#1
/// padding comes from glomar's random number generator, not `rng`.
///
/// # Errors
///
/// For an unsupported key or a too-long plaintext.
pub fn encrypt<R: rand_core::CryptoRng + rand_core::RngCore>(
    _rng: R,
    key: &RsaPublicParams,
    plaintext: &[u8],
) -> Result<PkeskBytes> {
    let public = PublicEncryptingKey::from_der(&spki_der(key)?).map_err(rsa_err)?;
    let public = Pkcs1PublicEncryptingKey::new(public).map_err(rsa_err)?;
    let mut out = vec![0; public.ciphertext_size()];
    let ct = public.encrypt(plaintext, &mut out).map_err(rsa_err)?;
    Ok(PkeskBytes::Rsa {
        mpi: Mpi::from_slice(ct),
    })
}

/// Verifies the PKCS#1 v1.5 signature `sig` of the digest `hashed`.
///
/// # Errors
///
/// [`Error::SignatureError`] unless it verifies.
pub fn verify(key: &RsaPublicParams, hash: HashAlgorithm, hashed: &[u8], sig: &[u8]) -> Result<()> {
    if key.n.bit_len() < 2048 || hash.is_legacy() {
        super::require_legacy("RSA verification below 2048 bits or with a legacy hash")?;
    }
    let der = public_der(key)?;
    let sig = left_pad(sig, key.n.len()).ok_or(Error::SignatureError {
        source: glomar::error::Unspecified,
    })?;
    let params = parameters(hash)?;
    let peer = UnparsedPublicKey::new(params, &der);
    peer.verify_digest(&digest(hash, hashed)?, &sig)
        .map_err(|source| Error::SignatureError { source })
}
