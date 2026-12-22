//! Signing keys, for loading a key outside [`crate::default_provider`].
//!
//! `KeyProvider::load_private_key` accepts:
//!
//! | Format | Key types |
//! |---|---|
//! | PKCS #8 | RSA, ECDSA (P-256, P-384, P-521, brainpoolP256r1, P384r1, P512r1), SM2, Ed25519, Ed448, GOST R 34.10-2012, ML-DSA, SLH-DSA |
//! | PKCS #1 | RSA |
//! | SEC 1 (RFC 5915 `ECPrivateKey`) | ECDSA, SM2 |
//!
//! The key's DER encoding is wiped once parsed. Brainpool keys sign with RFC
//! 8734's schemes, SM2 keys with RFC 8998's `sm2sig_sm3` and GOST keys with
//! RFC 9367's, so in TLS 1.3 only.

use std::fmt;
use std::slice;
use std::sync::Arc;

use glomar::rand::SystemRandom;
use glomar::signature::{
    self, EcdsaKeyPair, EcdsaSigningAlgorithm, Ed448KeyPair, Ed25519KeyPair, GostKeyPair,
    GostParameters, KeyPair as _, PqdsaKeyPair, PqdsaSigningAlgorithm, RsaEncoding, RsaKeyPair,
};
use rustls::pki_types::{
    AlgorithmIdentifier, PrivateKeyDer, PrivatePkcs8KeyDer, SubjectPublicKeyInfoDer,
};
use rustls::sign::{Signer, SigningKey, public_key_to_spki};
use rustls::{Error, SignatureAlgorithm, SignatureScheme};

use crate::verify::{SM2_TLS13_ID, alg_id, scheme};

/// Loads an RSA, ECDSA, SM2, `EdDSA`, GOST, ML-DSA or SLH-DSA private key, as
/// [`rustls::crypto::KeyProvider::load_private_key`] does.
///
/// # Errors
///
/// If `der` is none of these.
///
/// # Example
///
/// ```
/// use rustls::pki_types::PrivateKeyDer;
/// use glomar::rand::SystemRandom;
/// use glomar::signature::Ed25519KeyPair;
///
/// let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())?;
/// let der = PrivateKeyDer::Pkcs8(pkcs8.as_ref().to_vec().into());
/// let key = glomar_rustls::sign::any_supported_type(&der)?;
/// assert_eq!(key.algorithm(), rustls::SignatureAlgorithm::ED25519);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn any_supported_type(der: &PrivateKeyDer<'_>) -> Result<Arc<dyn SigningKey>, Error> {
    let key = match der {
        PrivateKeyDer::Pkcs1(der) => rsa(RsaKeyPair::from_der(der.secret_pkcs1_der()).ok()),
        PrivateKeyDer::Sec1(der) => {
            ecdsa(der.secret_sec1_der()).or_else(|| sm2(der.secret_sec1_der()))
        }
        PrivateKeyDer::Pkcs8(der) => {
            let der = der.secret_pkcs8_der();
            rsa(RsaKeyPair::from_pkcs8(der).ok())
                .or_else(|| ecdsa(der))
                .or_else(|| sm2(der))
                .or_else(|| ed25519(der))
                .or_else(|| ed448(der))
                .or_else(|| gost(der))
                .or_else(|| pqdsa(der))
        }
        _ => None,
    };
    let key = key.ok_or_else(|| {
        Error::General(
            "failed to parse private key as RSA, ECDSA, SM2, EdDSA, GOST, ML-DSA or SLH-DSA".into(),
        )
    })?;
    Ok(Arc::new(key))
}

/// Loads an ECDSA private key on P-256, P-384, P-521 or a Brainpool curve:
/// SEC1 or PKCS #8.
///
/// # Errors
///
/// If `der` is neither, or is for another curve.
pub fn any_ecdsa_type(der: &PrivateKeyDer<'_>) -> Result<Arc<dyn SigningKey>, Error> {
    let key = match der {
        PrivateKeyDer::Sec1(der) => ecdsa(der.secret_sec1_der()),
        PrivateKeyDer::Pkcs8(der) => ecdsa(der.secret_pkcs8_der()),
        _ => None,
    };
    let key = key.ok_or_else(|| Error::General("failed to parse ECDSA private key".into()))?;
    Ok(Arc::new(key))
}

/// Loads an Ed25519 or Ed448 private key.
///
/// # Errors
///
/// If `der` is neither.
pub fn any_eddsa_type(der: &PrivatePkcs8KeyDer<'_>) -> Result<Arc<dyn SigningKey>, Error> {
    let der = der.secret_pkcs8_der();
    let key = ed25519(der)
        .or_else(|| ed448(der))
        .ok_or_else(|| Error::General("failed to parse EdDSA private key".into()))?;
    Ok(Arc::new(key))
}

/// An RSA signing key, for RSASSA-PSS and PKCS #1 v1.5 signatures.
#[derive(Debug)]
pub struct RsaSigningKey(Key);

impl RsaSigningKey {
    /// Loads a PKCS #1 or PKCS #8 RSA private key.
    ///
    /// # Errors
    ///
    /// If `der` is neither.
    pub fn new(der: &PrivateKeyDer<'_>) -> Result<Self, Error> {
        let pair = match der {
            PrivateKeyDer::Pkcs1(der) => RsaKeyPair::from_der(der.secret_pkcs1_der()).ok(),
            PrivateKeyDer::Pkcs8(der) => RsaKeyPair::from_pkcs8(der.secret_pkcs8_der()).ok(),
            _ => None,
        };
        rsa(pair)
            .map(Self)
            .ok_or_else(|| Error::General("failed to parse RSA private key".into()))
    }
}

impl SigningKey for RsaSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        self.0.choose_scheme(offered)
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        self.0.public_key()
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        self.0.algorithm()
    }
}

fn rsa(pair: Option<RsaKeyPair>) -> Option<Key> {
    Some(Key {
        pair: Arc::new(Pair::Rsa(Box::new(pair?))),
        schemes: &[
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA256,
        ],
        spki_alg: alg_id::RSA_ENCRYPTION,
    })
}

/// A bare RFC 5915 `ECPrivateKey`, or one in PKCS #8; its curve names the
/// scheme.
fn ecdsa(der: &[u8]) -> Option<Key> {
    ECDSA.iter().find_map(|(alg, scheme, spki_alg)| {
        Some(Key {
            pair: Arc::new(Pair::Ecdsa(
                EcdsaKeyPair::from_private_key_der(alg, der).ok()?,
            )),
            schemes: slice::from_ref(scheme),
            spki_alg: *spki_alg,
        })
    })
}

static ECDSA: [(&EcdsaSigningAlgorithm, SignatureScheme, AlgorithmIdentifier); 6] = [
    (
        &signature::ECDSA_P256_SHA256_ASN1_SIGNING,
        SignatureScheme::ECDSA_NISTP256_SHA256,
        alg_id::ECDSA_P256,
    ),
    (
        &signature::ECDSA_P384_SHA384_ASN1_SIGNING,
        SignatureScheme::ECDSA_NISTP384_SHA384,
        alg_id::ECDSA_P384,
    ),
    (
        &signature::ECDSA_P521_SHA512_ASN1_SIGNING,
        SignatureScheme::ECDSA_NISTP521_SHA512,
        alg_id::ECDSA_P521,
    ),
    (
        &signature::ECDSA_BRAINPOOLP256R1_SHA256_ASN1_SIGNING,
        scheme::ECDSA_BRAINPOOLP256R1_SHA256,
        alg_id::ECDSA_BRAINPOOLP256R1,
    ),
    (
        &signature::ECDSA_BRAINPOOLP384R1_SHA384_ASN1_SIGNING,
        scheme::ECDSA_BRAINPOOLP384R1_SHA384,
        alg_id::ECDSA_BRAINPOOLP384R1,
    ),
    (
        &signature::ECDSA_BRAINPOOLP512R1_SHA512_ASN1_SIGNING,
        scheme::ECDSA_BRAINPOOLP512R1_SHA512,
        alg_id::ECDSA_BRAINPOOLP512R1,
    ),
];

/// An SM2 key, SEC 1 or PKCS #8, for `sm2sig_sm3`.
fn sm2(der: &[u8]) -> Option<Key> {
    Some(Key {
        pair: Arc::new(Pair::Sm2(
            EcdsaKeyPair::from_private_key_der(&signature::SM2_SM3_ASN1_SIGNING, der).ok()?,
        )),
        schemes: &[scheme::SM2SIG_SM3],
        spki_alg: alg_id::SM2,
    })
}

fn ed25519(der: &[u8]) -> Option<Key> {
    Some(Key {
        pair: Arc::new(Pair::Ed25519(
            Ed25519KeyPair::from_pkcs8_maybe_unchecked(der).ok()?,
        )),
        schemes: &[SignatureScheme::ED25519],
        spki_alg: alg_id::ED25519,
    })
}

fn ed448(der: &[u8]) -> Option<Key> {
    Some(Key {
        pair: Arc::new(Pair::Ed448(
            Ed448KeyPair::from_pkcs8_maybe_unchecked(der).ok()?,
        )),
        schemes: &[SignatureScheme::ED448],
        spki_alg: alg_id::ED448,
    })
}

/// The PKCS #8 algorithm identifier names the curve.
fn gost(der: &[u8]) -> Option<Key> {
    GOST.iter().find_map(|(alg, scheme, spki_alg)| {
        Some(Key {
            pair: Arc::new(Pair::Gost(GostKeyPair::from_pkcs8(alg, der).ok()?)),
            schemes: slice::from_ref(scheme),
            spki_alg: *spki_alg,
        })
    })
}

static GOST: [(&GostParameters, SignatureScheme, AlgorithmIdentifier); 7] = [
    (
        &signature::GOST_GC256A,
        scheme::GOSTR34102012_256A,
        alg_id::GOST_TC26_256A,
    ),
    (
        &signature::GOST_GC256B,
        scheme::GOSTR34102012_256B,
        alg_id::GOST_TC26_256B,
    ),
    (
        &signature::GOST_GC256C,
        scheme::GOSTR34102012_256C,
        alg_id::GOST_TC26_256C,
    ),
    (
        &signature::GOST_GC256D,
        scheme::GOSTR34102012_256D,
        alg_id::GOST_TC26_256D,
    ),
    (
        &signature::GOST_GC512A,
        scheme::GOSTR34102012_512A,
        alg_id::GOST_TC26_512A,
    ),
    (
        &signature::GOST_GC512B,
        scheme::GOSTR34102012_512B,
        alg_id::GOST_TC26_512B,
    ),
    (
        &signature::GOST_GC512C,
        scheme::GOSTR34102012_512C,
        alg_id::GOST_TC26_512C,
    ),
];

/// The PKCS #8 algorithm identifier names the parameter set.
fn pqdsa(der: &[u8]) -> Option<Key> {
    PQDSA.iter().find_map(|(alg, scheme, spki_alg)| {
        Some(Key {
            pair: Arc::new(Pair::Pqdsa(Box::new(
                PqdsaKeyPair::from_pkcs8(alg, der).ok()?,
            ))),
            schemes: slice::from_ref(scheme),
            spki_alg: *spki_alg,
        })
    })
}

static PQDSA: [(&PqdsaSigningAlgorithm, SignatureScheme, AlgorithmIdentifier); 15] = [
    (
        &signature::ML_DSA_44_SIGNING,
        SignatureScheme::ML_DSA_44,
        alg_id::ML_DSA_44,
    ),
    (
        &signature::ML_DSA_65_SIGNING,
        SignatureScheme::ML_DSA_65,
        alg_id::ML_DSA_65,
    ),
    (
        &signature::ML_DSA_87_SIGNING,
        SignatureScheme::ML_DSA_87,
        alg_id::ML_DSA_87,
    ),
    (
        &signature::SLH_DSA_SHA2_128S_SIGNING,
        scheme::SLH_DSA_SHA2_128S,
        alg_id::SLH_DSA_SHA2_128S,
    ),
    (
        &signature::SLH_DSA_SHA2_128F_SIGNING,
        scheme::SLH_DSA_SHA2_128F,
        alg_id::SLH_DSA_SHA2_128F,
    ),
    (
        &signature::SLH_DSA_SHA2_192S_SIGNING,
        scheme::SLH_DSA_SHA2_192S,
        alg_id::SLH_DSA_SHA2_192S,
    ),
    (
        &signature::SLH_DSA_SHA2_192F_SIGNING,
        scheme::SLH_DSA_SHA2_192F,
        alg_id::SLH_DSA_SHA2_192F,
    ),
    (
        &signature::SLH_DSA_SHA2_256S_SIGNING,
        scheme::SLH_DSA_SHA2_256S,
        alg_id::SLH_DSA_SHA2_256S,
    ),
    (
        &signature::SLH_DSA_SHA2_256F_SIGNING,
        scheme::SLH_DSA_SHA2_256F,
        alg_id::SLH_DSA_SHA2_256F,
    ),
    (
        &signature::SLH_DSA_SHAKE_128S_SIGNING,
        scheme::SLH_DSA_SHAKE_128S,
        alg_id::SLH_DSA_SHAKE_128S,
    ),
    (
        &signature::SLH_DSA_SHAKE_128F_SIGNING,
        scheme::SLH_DSA_SHAKE_128F,
        alg_id::SLH_DSA_SHAKE_128F,
    ),
    (
        &signature::SLH_DSA_SHAKE_192S_SIGNING,
        scheme::SLH_DSA_SHAKE_192S,
        alg_id::SLH_DSA_SHAKE_192S,
    ),
    (
        &signature::SLH_DSA_SHAKE_192F_SIGNING,
        scheme::SLH_DSA_SHAKE_192F,
        alg_id::SLH_DSA_SHAKE_192F,
    ),
    (
        &signature::SLH_DSA_SHAKE_256S_SIGNING,
        scheme::SLH_DSA_SHAKE_256S,
        alg_id::SLH_DSA_SHAKE_256S,
    ),
    (
        &signature::SLH_DSA_SHAKE_256F_SIGNING,
        scheme::SLH_DSA_SHAKE_256F,
        alg_id::SLH_DSA_SHAKE_256F,
    ),
];

enum Pair {
    Rsa(Box<RsaKeyPair>),
    Ecdsa(EcdsaKeyPair),
    Sm2(EcdsaKeyPair),
    Ed25519(Ed25519KeyPair),
    Ed448(Ed448KeyPair),
    Gost(GostKeyPair),
    Pqdsa(Box<PqdsaKeyPair>),
}

struct Key {
    pair: Arc<Pair>,
    /// Most preferred first.
    schemes: &'static [SignatureScheme],
    spki_alg: AlgorithmIdentifier,
}

impl SigningKey for Key {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        let scheme = *self
            .schemes
            .iter()
            .find(|scheme| offered.contains(scheme))?;
        Some(Box::new(KeySigner {
            pair: Arc::clone(&self.pair),
            scheme,
        }))
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        let key = match &*self.pair {
            Pair::Rsa(pair) => pair.public_key().as_ref(),
            Pair::Ecdsa(pair) | Pair::Sm2(pair) => pair.public_key().as_ref(),
            Pair::Ed25519(pair) => pair.public_key().as_ref(),
            Pair::Ed448(pair) => pair.public_key().as_ref(),
            Pair::Gost(pair) => {
                let key = gost_octet_string(pair.public_key().as_ref());
                return Some(public_key_to_spki(&self.spki_alg, key));
            }
            Pair::Pqdsa(pair) => pair.public_key().as_ref(),
        };
        Some(public_key_to_spki(&self.spki_alg, key))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        match *self.pair {
            Pair::Rsa(_) => SignatureAlgorithm::RSA,
            Pair::Ecdsa(_) => SignatureAlgorithm::ECDSA,
            Pair::Ed25519(_) => SignatureAlgorithm::ED25519,
            Pair::Ed448(_) => SignatureAlgorithm::ED448,
            // TLS 1.2's signature algorithms predate these.
            Pair::Sm2(_) | Pair::Gost(_) | Pair::Pqdsa(_) => SignatureAlgorithm::Unknown(0),
        }
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Key")
            .field("algorithm", &self.algorithm())
            .finish_non_exhaustive()
    }
}

struct KeySigner {
    pair: Arc<Pair>,
    scheme: SignatureScheme,
}

impl Signer for KeySigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let rng = SystemRandom::new();
        match &*self.pair {
            Pair::Rsa(pair) => {
                let mut sig = vec![0; pair.public_modulus_len()];
                rsa_encoding(self.scheme)
                    .and_then(|encoding| pair.sign(encoding, &rng, message, &mut sig).ok())
                    .map(|()| sig)
            }
            Pair::Ecdsa(pair) => pair
                .sign(&rng, message)
                .ok()
                .map(|sig| sig.as_ref().to_vec()),
            // RFC 8998 section 3.2.1's identifier, not the certificates' one.
            Pair::Sm2(pair) => {
                signature::sm2_digest(pair.public_key().as_ref(), SM2_TLS13_ID, message)
                    .and_then(|digest| pair.sign_digest(&digest))
                    .ok()
                    .map(|sig| sig.as_ref().to_vec())
            }
            Pair::Ed25519(pair) => Some(pair.sign(message).as_ref().to_vec()),
            Pair::Ed448(pair) => Some(pair.sign(message).as_ref().to_vec()),
            // `r || s` little-endian (RFC 9367 section 5.3): X.509's in reverse.
            Pair::Gost(pair) => pair
                .sign(message)
                .ok()
                .map(|sig| sig.as_ref().iter().rev().copied().collect()),
            Pair::Pqdsa(pair) => {
                let mut sig = vec![0; pair.algorithm().signature_len()];
                pair.sign(message, &mut sig).ok().map(|len| {
                    sig.truncate(len);
                    sig
                })
            }
        }
        .ok_or_else(|| Error::General("signing failed".into()))
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

impl fmt::Debug for KeySigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeySigner")
            .field("scheme", &self.scheme)
            .finish_non_exhaustive()
    }
}

/// A GOST public key as its SPKI holds it (RFC 9215 section 4.3).
fn gost_octet_string(key: &[u8]) -> Vec<u8> {
    let header: &[u8] = match key.len() {
        64 => &[0x04, 0x40],
        _ => &[0x04, 0x81, 0x80],
    };
    [header, key].concat()
}

fn rsa_encoding(scheme: SignatureScheme) -> Option<&'static dyn RsaEncoding> {
    Some(match scheme {
        SignatureScheme::RSA_PSS_SHA512 => &signature::RSA_PSS_SHA512,
        SignatureScheme::RSA_PSS_SHA384 => &signature::RSA_PSS_SHA384,
        SignatureScheme::RSA_PSS_SHA256 => &signature::RSA_PSS_SHA256,
        SignatureScheme::RSA_PKCS1_SHA512 => &signature::RSA_PKCS1_SHA512,
        SignatureScheme::RSA_PKCS1_SHA384 => &signature::RSA_PKCS1_SHA384,
        SignatureScheme::RSA_PKCS1_SHA256 => &signature::RSA_PKCS1_SHA256,
        _ => return None,
    })
}
