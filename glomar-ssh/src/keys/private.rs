use std::fmt;
use std::sync::Arc;

use glomar::encoding::{AsBigEndian as _, AsDer as _};
use glomar::rand::SystemRandom;
use glomar::rsa::{KeyPair as RsaKeyPair, KeySize};
use glomar::signature::{self, EcdsaKeyPair, Ed448KeyPair, Ed25519KeyPair, KeyPair as _};
use glomar::zeroize::Zeroizing;

use super::composite::{self, Kind};
use super::encryption::{self, Cipher, Kdf};
use super::public::KeyData;
use super::ssh_key::rand_core::OsRng;
use super::{Algorithm, EcdsaCurve, Error, Fingerprint, HashAlg, LineEnding, PublicKey};
use super::{der, pem};
use crate::wire::{Reader, Writer as _};

const MAGIC: &[u8] = b"openssh-key-v1\0";
pub(super) const OPENSSH_LABEL: &str = "OPENSSH PRIVATE KEY";

/// The private half, with the encoding OpenSSH stores for re-export.
enum Secret {
    Ed25519 {
        pair: Ed25519KeyPair,
        seed: Zeroizing<[u8; 32]>,
    },
    Ed448 {
        pair: Ed448KeyPair,
        seed: Zeroizing<[u8; 57]>,
    },
    Ecdsa {
        pair: EcdsaKeyPair,
        scalar: Zeroizing<Vec<u8>>,
    },
    Rsa {
        pair: Box<RsaKeyPair>,
        d: Zeroizing<Vec<u8>>,
        iqmp: Zeroizing<Vec<u8>>,
        p: Zeroizing<Vec<u8>>,
        q: Zeroizing<Vec<u8>>,
    },
    Composite(Box<composite::SecretKey>),
}

/// An SSH private key. Clones share the key material, which is wiped
/// when the last one drops.
#[derive(Clone)]
pub struct PrivateKey {
    public: PublicKey,
    secret: Arc<Secret>,
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateKey")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

impl PrivateKey {
    /// Generates a key from glomar's system RNG. RSA keys are 4096 bits,
    /// as `ssh-key` makes them, and take about a second, varying severalfold.
    ///
    /// `rng` only keeps `ssh-key`'s call shape: per-key randomness never
    /// comes from the caller, so any other RNG is a compile error.
    ///
    /// # Errors
    ///
    /// [`Error::CouldNotReadKey`] if the RNG fails, and
    /// [`Error::UnsupportedKeyType`] for DSA, which glomar does not sign
    /// with at SSH's 1024 bits.
    pub fn random(_rng: &mut OsRng, algorithm: Algorithm) -> Result<Self, Error> {
        glomar::with_scrubbed_stack(|| {
            let rng_failed = |_| Error::CouldNotReadKey;
            match algorithm {
                Algorithm::Ed25519 => {
                    let mut seed = Zeroizing::new([0u8; 32]);
                    glomar::rand::fill(seed.as_mut_slice()).map_err(rng_failed)?;
                    Self::ed25519(seed)
                }
                Algorithm::Ed448 => {
                    let mut seed = Zeroizing::new([0u8; 57]);
                    glomar::rand::fill(seed.as_mut_slice()).map_err(rng_failed)?;
                    Self::ed448(seed)
                }
                Algorithm::Ecdsa { curve } => {
                    let pair = EcdsaKeyPair::generate(ecdsa_signing(curve)).map_err(rng_failed)?;
                    Self::ecdsa_pair(curve, pair)
                }
                Algorithm::Rsa { .. } => {
                    let pair = RsaKeyPair::generate(KeySize::Rsa4096).map_err(rng_failed)?;
                    Self::rsa(Box::new(pair))
                }
                Algorithm::MlDsa44Ed25519 | Algorithm::MlDsa87P384 => {
                    let kind = Kind::from_algorithm(algorithm).ok_or(Error::KeyIsCorrupt)?;
                    let (secret, public) = composite::SecretKey::generate(kind)?;
                    Ok(Self::composite(secret, public))
                }
                Algorithm::Dsa => Err(Error::unsupported(algorithm.as_str().as_bytes())),
            }
        })
    }

    fn composite(secret: composite::SecretKey, public: composite::PublicKey) -> Self {
        Self {
            public: PublicKey::new(KeyData::Composite(public), String::new()),
            secret: Arc::new(Secret::Composite(Box::new(secret))),
        }
    }

    /// Takes the components OpenSSH stores from glomar's PKCS#8 encoding
    /// of `pair`: its `RSAPrivateKey` (RFC 8017 §A.1.2).
    #[allow(clippy::many_single_char_names, reason = "RFC 8017's names")]
    fn rsa(pair: Box<RsaKeyPair>) -> Result<Self, Error> {
        let pkcs8 = pair.as_der().map_err(|_| Error::KeyIsCorrupt)?;
        let parse = || {
            let mut info = der::Reader::new(pkcs8.as_ref());
            let mut info = der::Reader::new(info.read(der::SEQUENCE)?);
            info.unsigned()?;
            info.read(der::SEQUENCE)?;
            let mut wrapped = der::Reader::new(info.read(der::OCTET_STRING)?);
            let mut key = der::Reader::new(wrapped.read(der::SEQUENCE)?);
            let _version = key.unsigned()?;
            let [n, e, d, p, q, _dp, _dq, iqmp] = [(); 8].map(|()| key.unsigned());
            key.is_empty().then_some(())?;
            let secret = |v: Option<&[u8]>| v.map(|v| Zeroizing::new(v.to_vec()));
            let public = KeyData::Rsa {
                e: e?.to_vec(),
                n: n?.to_vec(),
            };
            let secret = Secret::Rsa {
                pair,
                d: secret(d)?,
                iqmp: secret(iqmp)?,
                p: secret(p)?,
                q: secret(q)?,
            };
            Some(Self {
                public: PublicKey::new(public, String::new()),
                secret: Arc::new(secret),
            })
        };
        parse().ok_or(Error::KeyIsCorrupt)
    }

    fn ed25519(seed: Zeroizing<[u8; 32]>) -> Result<Self, Error> {
        let pair = Ed25519KeyPair::from_seed_unchecked(seed.as_slice())
            .map_err(|_| Error::KeyIsCorrupt)?;
        let public = pair
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| Error::KeyIsCorrupt)?;
        Ok(Self {
            public: PublicKey::new(KeyData::Ed25519(public), String::new()),
            secret: Arc::new(Secret::Ed25519 { pair, seed }),
        })
    }

    fn ed448(seed: Zeroizing<[u8; 57]>) -> Result<Self, Error> {
        let pair =
            Ed448KeyPair::from_seed_unchecked(seed.as_slice()).map_err(|_| Error::KeyIsCorrupt)?;
        let public = pair
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| Error::KeyIsCorrupt)?;
        Ok(Self {
            public: PublicKey::new(KeyData::Ed448(public), String::new()),
            secret: Arc::new(Secret::Ed448 { pair, seed }),
        })
    }

    fn ecdsa_pair(curve: EcdsaCurve, pair: EcdsaKeyPair) -> Result<Self, Error> {
        let scalar = pair
            .private_key()
            .as_be_bytes()
            .map_err(|_| Error::KeyIsCorrupt)?;
        let scalar = Zeroizing::new(scalar.as_ref().to_vec());
        Ok(Self::ecdsa(curve, pair, scalar))
    }

    fn ecdsa(curve: EcdsaCurve, pair: EcdsaKeyPair, scalar: Zeroizing<Vec<u8>>) -> Self {
        let point = pair.public_key().as_ref().to_vec();
        Self {
            public: PublicKey::new(KeyData::Ecdsa { curve, point }, String::new()),
            secret: Arc::new(Secret::Ecdsa { pair, scalar }),
        }
    }

    /// Parses an unencrypted OpenSSH private key (`openssh-key-v1`,
    /// OpenSSH's `PROTOCOL.key`). [`super::decode_secret_key`] also reads
    /// encrypted ones.
    ///
    /// # Errors
    ///
    /// [`Error::KeyIsEncrypted`] for encrypted keys;
    /// [`Error::CouldNotReadKey`] or [`Error::KeyIsCorrupt`] for malformed
    /// ones.
    pub fn from_openssh(pem: impl AsRef<[u8]>) -> Result<Self, Error> {
        glomar::with_scrubbed_stack(|| {
            let text = core::str::from_utf8(pem.as_ref()).map_err(|_| Error::CouldNotReadKey)?;
            match pem::decode(text, None)? {
                (OPENSSH_LABEL, der, _) => Self::from_openssh_binary(&der, None),
                _ => Err(Error::CouldNotReadKey),
            }
        })
    }

    /// Reads a PKCS#8 v1 or v2 document (RFC 5958) of any supported key
    /// type, or an RFC 5915 `ECPrivateKey`.
    pub(super) fn from_pkcs8_der(der: &[u8]) -> Result<Self, Error> {
        if let Ok(pair) = RsaKeyPair::from_pkcs8(der) {
            return Self::rsa(Box::new(pair));
        }
        if let Ok(pair) = Ed25519KeyPair::from_pkcs8_maybe_unchecked(der) {
            let seed = pair
                .seed()
                .and_then(|seed| seed.as_be_bytes())
                .map_err(|_| Error::KeyIsCorrupt)?;
            let mut stored = Zeroizing::new([0u8; 32]);
            stored.copy_from_slice(seed.as_ref().get(..32).ok_or(Error::KeyIsCorrupt)?);
            return Self::ed25519(stored);
        }
        if let Ok(pair) = Ed448KeyPair::from_pkcs8_maybe_unchecked(der) {
            let seed = pair.seed_bytes().map_err(|_| Error::KeyIsCorrupt)?;
            let mut stored = Zeroizing::new([0u8; 57]);
            stored.copy_from_slice(seed.as_ref().get(..57).ok_or(Error::KeyIsCorrupt)?);
            return Self::ed448(stored);
        }
        for curve in [
            EcdsaCurve::NistP256,
            EcdsaCurve::NistP384,
            EcdsaCurve::NistP521,
        ] {
            if let Ok(pair) = EcdsaKeyPair::from_private_key_der(ecdsa_signing(curve), der) {
                return Self::ecdsa_pair(curve, pair);
            }
        }
        Err(Error::KeyIsCorrupt)
    }

    /// Reads a PKCS#1 `RSAPrivateKey` (RFC 8017 §A.1.2).
    pub(super) fn from_pkcs1_der(der: &[u8]) -> Result<Self, Error> {
        let pair = RsaKeyPair::from_der(der).map_err(|_| Error::KeyIsCorrupt)?;
        Self::rsa(Box::new(pair))
    }

    /// The key as a PKCS#8 v1 document (RFC 5958).
    pub(super) fn to_pkcs8_der(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let failed = |_| Error::KeyIsCorrupt;
        let der = match &*self.secret {
            Secret::Ed25519 { pair, .. } => pair.to_pkcs8v1().map_err(failed)?.as_ref().to_vec(),
            Secret::Ed448 { pair, .. } => pair.to_pkcs8v1().map_err(failed)?.as_ref().to_vec(),
            Secret::Ecdsa { pair, .. } => pair.to_pkcs8v1().map_err(failed)?.as_ref().to_vec(),
            Secret::Rsa { pair, .. } => pair.as_der().map_err(failed)?.as_ref().to_vec(),
            Secret::Composite(_) => {
                return Err(Error::unsupported(self.algorithm().as_str().as_bytes()));
            }
        };
        Ok(Zeroizing::new(der))
    }

    /// Parses the binary `openssh-key-v1` inside the PEM, decrypting it
    /// with `password` if needed.
    pub(crate) fn from_openssh_binary(der: &[u8], password: Option<&[u8]>) -> Result<Self, Error> {
        let mut r = Reader::new(der.strip_prefix(MAGIC).ok_or(Error::CouldNotReadKey)?);
        let (cipher, kdf, kdf_options) = (r.string()?, r.string()?, r.string()?);
        let cipher = Cipher::from_name(cipher)?;
        if r.u32()? != 1 {
            return Err(Error::CouldNotReadKey);
        }
        let public = PublicKey::from_bytes(r.string()?)?;
        let mut private = Zeroizing::new(r.string()?.to_vec());
        let tag = r.bytes(cipher.map_or(0, Cipher::tag_len))?;
        r.finish()?;

        let block_len = match cipher {
            None if kdf == b"none" => encryption::UNENCRYPTED_BLOCK_LEN,
            None => return Err(Error::KeyIsCorrupt),
            Some(cipher) => {
                let kdf = Kdf::parse(kdf, kdf_options)?;
                let password = password.ok_or(Error::KeyIsEncrypted)?;
                cipher.decrypt(password, &kdf, &mut private, tag)?;
                encryption::BLOCK_LEN
            }
        };
        if !private.len().is_multiple_of(block_len) {
            return Err(Error::KeyIsCorrupt);
        }

        let mut r = Reader::new(&private);
        // A wrong passphrase garbles these.
        if r.u32()? != r.u32()? {
            return Err(Error::KeyIsEncrypted);
        }
        let mut key = Self::read_private(&mut r)?;
        // Bytes to OpenSSH, so not always UTF-8.
        key.public.set_comment(String::from_utf8_lossy(r.string()?));
        // Padding is 1, 2, 3, ... up to the cipher block size.
        let padding = r.rest();
        let expected = (1..=u8::MAX).take(padding.len());
        if padding.len() >= block_len || !padding.iter().copied().eq(expected) {
            return Err(Error::KeyIsCorrupt);
        }
        if !key.public.same_key(&public) {
            return Err(Error::KeyIsCorrupt);
        }
        Ok(key)
    }

    /// Reads the type and private fields, as in `openssh-key-v1` and the
    /// agent protocol (draft-ietf-sshm-ssh-agent §3.2.2).
    pub(crate) fn read_private(r: &mut Reader<'_>) -> Result<Self, Error> {
        glomar::with_scrubbed_stack(|| {
            let name = r.string()?;
            match Algorithm::from_bytes(name)? {
                // 1024-bit DSA, which glomar does not sign with.
                Algorithm::Dsa => Err(Error::unsupported(name)),
                Algorithm::Ed25519 => {
                    let (seed, public) = read_eddsa(r)?;
                    let key = Self::ed25519(seed)?;
                    match &key.public.key {
                        KeyData::Ed25519(derived) if derived.as_slice() == public => Ok(key),
                        _ => Err(Error::KeyIsCorrupt),
                    }
                }
                Algorithm::Ed448 => {
                    let (seed, public) = read_eddsa(r)?;
                    let key = Self::ed448(seed)?;
                    match &key.public.key {
                        KeyData::Ed448(derived) if derived.as_slice() == public => Ok(key),
                        _ => Err(Error::KeyIsCorrupt),
                    }
                }
                Algorithm::Ecdsa { curve } => {
                    if EcdsaCurve::from_name(r.string()?)? != curve {
                        return Err(Error::KeyIsCorrupt);
                    }
                    let point = r.string()?;
                    Self::ecdsa_parts(curve, point, r.mpint()?)
                }
                // draft-ietf-sshm-composite-sigs §4.1.4, which OpenSSH's
                // files use too.
                alg @ (Algorithm::MlDsa44Ed25519 | Algorithm::MlDsa87P384) => {
                    let kind = Kind::from_algorithm(alg).ok_or(Error::KeyIsCorrupt)?;
                    let public = composite::PublicKey::read(kind, r.string()?)?;
                    let (secret, derived) = composite::SecretKey::read(kind, r.string()?)?;
                    if derived != public {
                        return Err(Error::KeyIsCorrupt);
                    }
                    Ok(Self::composite(secret, public))
                }
                // n, e, d, iqmp, p, q; arguments evaluate left to right.
                Algorithm::Rsa { .. } => Self::rsa_parts(
                    r.mpint()?,
                    r.mpint()?,
                    [r.mpint()?, r.mpint()?, r.mpint()?, r.mpint()?],
                ),
            }
        })
    }

    /// Reads `PuTTY`'s private blob for `public`: Ed25519's and Ed448's seed
    /// as a `string`, ECDSA's `mpint` scalar, and RSA's `mpint d, p, q,
    /// iqmp`.
    pub(super) fn from_putty(public: &PublicKey, r: &mut Reader<'_>) -> Result<Self, Error> {
        let key = match &public.key {
            KeyData::Ed25519(_) => Self::ed25519(seed(r.string()?)?)?,
            KeyData::Ed448(_) => Self::ed448(seed(r.string()?)?)?,
            KeyData::Ecdsa { curve, point } => Self::ecdsa_parts(*curve, point, r.mpint()?)?,
            KeyData::Rsa { e, n } => {
                let (d, p, q, iqmp) = (r.mpint()?, r.mpint()?, r.mpint()?, r.mpint()?);
                Self::rsa_parts(n, e, [d, iqmp, p, q])?
            }
            KeyData::Dsa { .. } | KeyData::Composite(_) => {
                return Err(Error::unsupported(public.algorithm().as_str().as_bytes()));
            }
        };
        if !key.public.same_key(public) {
            return Err(Error::KeyIsCorrupt);
        }
        Ok(key)
    }

    fn ecdsa_parts(curve: EcdsaCurve, point: &[u8], value: &[u8]) -> Result<Self, Error> {
        let size = curve.field_size();
        let mut scalar = Zeroizing::new(vec![0; size]);
        let start = size.checked_sub(value.len()).ok_or(Error::KeyIsCorrupt)?;
        scalar
            .get_mut(start..)
            .ok_or(Error::KeyIsCorrupt)?
            .copy_from_slice(value);
        let pair = EcdsaKeyPair::from_private_key_and_public_key(
            ecdsa_signing(curve),
            &scalar,
            point,
            &SystemRandom::new(),
        )
        .map_err(|_| Error::KeyIsCorrupt)?;
        Ok(Self::ecdsa(curve, pair, scalar))
    }

    #[allow(clippy::many_single_char_names, reason = "RFC 8017's names")]
    fn rsa_parts(n: &[u8], e: &[u8], [d, iqmp, p, q]: [&[u8]; 4]) -> Result<Self, Error> {
        if e != [1, 0, 1] {
            return Err(Error::unsupported(
                b"ssh-rsa with a public exponent other than 65537",
            ));
        }
        // They're kept as given, and written back within `private_len`.
        if d.len() > n.len() || iqmp.len() > n.len() {
            return Err(Error::KeyIsCorrupt);
        }
        let secret = |v: &[u8]| Zeroizing::new(v.to_vec());
        let (d, iqmp, p, q) = (secret(d), secret(iqmp), secret(p), secret(q));
        let pair = Box::new(RsaKeyPair::from_primes(&p, &q).map_err(|_| Error::KeyIsCorrupt)?);
        let derived = pair.public();
        if derived.modulus().big_endian_without_leading_zero() != n
            || derived.exponent().big_endian_without_leading_zero() != e
        {
            return Err(Error::KeyIsCorrupt);
        }
        let key = KeyData::Rsa {
            e: e.to_vec(),
            n: n.to_vec(),
        };
        Ok(Self {
            public: PublicKey::new(key, String::new()),
            secret: Arc::new(Secret::Rsa {
                pair,
                d,
                iqmp,
                p,
                q,
            }),
        })
    }

    /// The key in OpenSSH's format, unencrypted.
    ///
    /// # Errors
    ///
    /// [`Error::CouldNotReadKey`] if the RNG fails.
    pub fn to_openssh(&self, line_ending: LineEnding) -> Result<Zeroizing<String>, Error> {
        self.encode_openssh(None, line_ending)
    }

    /// The key in OpenSSH's format, encrypted under `password` as
    /// `ssh-keygen` does by default: `aes256-ctr` keyed by 16 rounds of
    /// `bcrypt_pbkdf`. [`super::decode_secret_key`] reads it back. Not in
    /// `ssh-key`, whose `encrypt` returns an encrypted key instead.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameters`] for an empty `password`, or
    /// [`Error::CouldNotReadKey`] if the RNG fails.
    pub fn to_openssh_encrypted(
        &self,
        password: impl AsRef<[u8]>,
        line_ending: LineEnding,
    ) -> Result<Zeroizing<String>, Error> {
        self.encode_openssh(Some(password.as_ref()), line_ending)
    }

    fn encode_openssh(
        &self,
        password: Option<&[u8]>,
        line_ending: LineEnding,
    ) -> Result<Zeroizing<String>, Error> {
        glomar::with_scrubbed_stack(|| {
            let rng_failed = |_| Error::CouldNotReadKey;
            let mut check = [0u8; 4];
            glomar::rand::fill(&mut check).map_err(rng_failed)?;
            let mut private = Zeroizing::new(Vec::with_capacity(self.private_len()));
            private.put_bytes(&check);
            private.put_bytes(&check);
            self.put_private(&mut private)?;
            private.put_string(self.comment());
            let block_len = match password {
                Some(_) => encryption::BLOCK_LEN,
                None => encryption::UNENCRYPTED_BLOCK_LEN,
            };
            let mut pad = 1u8;
            while !private.len().is_multiple_of(block_len) {
                private.push(pad);
                pad = pad.wrapping_add(1);
            }

            let public = self.public.blob();
            let len = public.len().saturating_add(private.len());
            let mut der = Zeroizing::new(Vec::with_capacity(len.saturating_add(128)));
            der.put_bytes(MAGIC);
            if let Some(password) = password {
                let mut salt = [0; encryption::SALT_LEN];
                glomar::rand::fill(&mut salt).map_err(rng_failed)?;
                let kdf = Kdf::new(&salt, encryption::ROUNDS);
                Cipher::encrypt(password, &kdf, &mut private)?;
                der.put_string(encryption::WRITTEN.0);
                der.put_string("bcrypt");
                der.put_string(kdf.encode());
            } else {
                der.put_string("none");
                der.put_string("none");
                der.put_string("");
            }
            der.put_u32(1);
            der.put_string(public);
            der.put_string(&*private);

            pem::encode(OPENSSH_LABEL, &der, 70, line_ending)
        })
    }

    /// At least what [`Self::put_private`], the comment and
    /// `openssh-key-v1`'s framing take. A buffer of secrets mustn't grow: it
    /// leaves copies behind.
    pub(crate) fn private_len(&self) -> usize {
        // RSA's d, p, q and iqmp are no longer than three moduli.
        self.public
            .blob()
            .len()
            .saturating_mul(4)
            .saturating_add(self.comment().len())
            .saturating_add(256)
    }

    /// Writes what [`Self::read_private`] reads.
    pub(crate) fn put_private(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        glomar::with_scrubbed_stack(|| {
            out.put_string(self.algorithm().as_str());
            match (&self.public.key, &*self.secret) {
                (KeyData::Ed25519(public), Secret::Ed25519 { seed, .. }) => {
                    out.put_string(public);
                    let pair = Zeroizing::new([seed.as_slice(), public].concat());
                    out.put_string(&*pair);
                }
                (KeyData::Ed448(public), Secret::Ed448 { seed, .. }) => {
                    out.put_string(public);
                    let pair = Zeroizing::new([seed.as_slice(), public].concat());
                    out.put_string(&*pair);
                }
                (KeyData::Ecdsa { curve, point }, Secret::Ecdsa { scalar, .. }) => {
                    out.put_string(curve.as_str());
                    out.put_string(point);
                    out.put_mpint(scalar);
                }
                (KeyData::Rsa { e, n }, Secret::Rsa { d, iqmp, p, q, .. }) => {
                    for value in [n.as_slice(), e, d, iqmp, p, q] {
                        out.put_mpint(value);
                    }
                }
                (KeyData::Composite(public), Secret::Composite(secret)) => {
                    out.put_string(public.encode());
                    secret.put(out);
                }
                _ => return Err(Error::KeyIsCorrupt),
            }
            Ok(())
        })
    }

    /// The public key.
    #[must_use]
    pub const fn public_key(&self) -> &PublicKey {
        &self.public
    }

    /// The key type.
    #[must_use]
    pub const fn algorithm(&self) -> Algorithm {
        self.public.algorithm()
    }

    /// The comment.
    #[must_use]
    pub fn comment(&self) -> &str {
        self.public.comment()
    }

    /// Replaces the comment.
    pub fn set_comment(&mut self, comment: impl Into<String>) {
        self.public.set_comment(comment);
    }

    /// The public key's fingerprint.
    #[must_use]
    pub fn fingerprint(&self, hash_alg: HashAlg) -> Fingerprint {
        self.public.fingerprint(hash_alg)
    }

    /// Always `false`: keys are decrypted when parsed.
    #[must_use]
    pub const fn is_encrypted(&self) -> bool {
        false
    }

    /// Signs `msg` into an SSH signature blob. `hash` picks RSA's
    /// `rsa-sha2-256` or `rsa-sha2-512` (`None` is SHA-256); other keys
    /// ignore it.
    pub(crate) fn sign(&self, hash: Option<HashAlg>, msg: &[u8]) -> Result<Vec<u8>, Error> {
        let rng = SystemRandom::new();
        let failed = |_| Error::InvalidSignature;
        let (alg, sig) = match &*self.secret {
            Secret::Ed25519 { pair, .. } => (Algorithm::Ed25519, pair.sign(msg).as_ref().to_vec()),
            Secret::Ed448 { pair, .. } => (Algorithm::Ed448, pair.sign(msg).as_ref().to_vec()),
            Secret::Ecdsa { pair, .. } => {
                let fixed = pair.sign(&rng, msg).map_err(failed)?;
                let (r, s) = fixed.as_ref().split_at(fixed.as_ref().len() >> 1);
                let mut sig = Vec::new();
                sig.put_mpint(r);
                sig.put_mpint(s);
                (self.algorithm(), sig)
            }
            Secret::Rsa { pair, .. } => {
                let hash = hash.unwrap_or_default();
                let padding = match hash {
                    HashAlg::Sha256 => &signature::RSA_PKCS1_SHA256,
                    HashAlg::Sha512 => &signature::RSA_PKCS1_SHA512,
                };
                let mut sig = vec![0; pair.public_modulus_len()];
                pair.sign(padding, &rng, msg, &mut sig).map_err(failed)?;
                (Algorithm::Rsa { hash: Some(hash) }, sig)
            }
            Secret::Composite(secret) => (self.algorithm(), secret.sign(msg)?),
        };
        let mut out = Vec::new();
        out.put_string(alg.as_str());
        out.put_string(sig);
        Ok(out)
    }
}

/// `string A`, `string k || A`: OpenSSH's Ed25519 private key, and Ed448's
/// in draft-ietf-sshm-ssh-agent §3.2.2.
fn read_eddsa<'a, const N: usize>(
    r: &mut Reader<'a>,
) -> Result<(Zeroizing<[u8; N]>, &'a [u8]), Error> {
    let public = r.string()?;
    let pair = r.string()?;
    let (seed, rest) = pair.split_at_checked(N).ok_or(Error::KeyIsCorrupt)?;
    if rest != public {
        return Err(Error::KeyIsCorrupt);
    }
    Ok((self::seed(seed)?, public))
}

fn seed<const N: usize>(bytes: &[u8]) -> Result<Zeroizing<[u8; N]>, Error> {
    let mut seed = Zeroizing::new([0u8; N]);
    if bytes.len() != N {
        return Err(Error::KeyIsCorrupt);
    }
    seed.copy_from_slice(bytes);
    Ok(seed)
}

fn ecdsa_signing(curve: EcdsaCurve) -> &'static signature::EcdsaSigningAlgorithm {
    match curve {
        EcdsaCurve::NistP256 => &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
        EcdsaCurve::NistP384 => &signature::ECDSA_P384_SHA384_FIXED_SIGNING,
        EcdsaCurve::NistP521 => &signature::ECDSA_P521_SHA512_FIXED_SIGNING,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::decode_secret_key;

    #[test]
    fn encrypted_round_trip() {
        let algorithm = [
            Algorithm::Ed25519,
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP521,
            },
        ][rand::random_range(0..2)];
        let mut key = PrivateKey::random(&mut OsRng, algorithm).unwrap();
        key.set_comment("comment");
        let password: String = (0..rand::random_range(1..40))
            .map(|_| rand::random_range('!'..='~'))
            .collect();
        let pem = key.to_openssh_encrypted(&password, LineEnding::LF).unwrap();

        let read = decode_secret_key(&pem, Some(&password)).unwrap();
        assert_eq!(read.public_key(), key.public_key());
        assert_eq!(read.comment(), "comment");
        for wrong in [None, Some(format!("{password}x").as_str())] {
            assert!(matches!(
                decode_secret_key(&pem, wrong),
                Err(Error::KeyIsEncrypted)
            ));
        }
    }

    /// A comment that isn't UTF-8 doesn't make the key unreadable.
    #[test]
    fn byte_comment() {
        let mut key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
        let marker: String = (0..16).map(|_| rand::random_range('a'..='z')).collect();
        key.set_comment(marker.as_str());
        let pem = key.to_openssh(LineEnding::LF).unwrap();
        let (_, mut der, _) = pem::decode(&pem, None).unwrap();
        let at = der
            .windows(marker.len())
            .position(|w| w == marker.as_bytes())
            .unwrap();
        der[at..at + marker.len()].fill(0xff);
        let read = PrivateKey::from_openssh_binary(&der, None).unwrap();
        assert_eq!(read.public_key().blob(), key.public_key().blob());
        assert_eq!(read.comment(), "\u{fffd}".repeat(marker.len()));
    }
}
