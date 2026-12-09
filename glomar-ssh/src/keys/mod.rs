//! SSH keys: OpenSSH's public and private key formats, signing and
//! verification, shaped like `russh::keys` and the `ssh-key` types it
//! re-exports.
//!
//! Supported: `ssh-ed25519`, `ssh-ed448`, `ecdsa-sha2-nistp256`,
//! `ecdsa-sha2-nistp384`, `ecdsa-sha2-nistp521`, RSA of 2048 to 8192
//! bits signing with `rsa-sha2-256` and `rsa-sha2-512`, and the
//! post-quantum composites `ssh-mldsa44-ed25519` and `ssh-mldsa87-p384`
//! (draft-ietf-sshm-composite-sigs). SHA-1 RSA
//! (`ssh-rsa`) and `ssh-dss` signatures verify where
//! [`Preferred::key`](crate::Preferred) lists them, and only there; SSH's
//! DSA is 1024 bits, which glomar does not sign with (SP 800-131A), so DSA
//! private keys are refused.
//!
//! Private keys are read from OpenSSH, PKCS#8, PKCS#1 and RFC 5915 files,
//! the last two also under OpenSSL's legacy `Proc-Type: 4,ENCRYPTED`
//! headers, and from `PuTTY`'s `.ppk` versions 2 and 3. Composite keys
//! are OpenSSH files only: neither PKCS#8 nor `.ppk` defines them.

use std::fmt;
use std::path::Path;
use std::sync::Arc;

pub mod agent;
mod bcrypt;
pub(crate) mod certificate;
mod composite;
mod der;
mod encryption;
pub mod known_hosts;
mod pem;
pub mod pkcs8;
mod ppk;
mod private;
mod public;

pub use certificate::{CertType, Certificate};
pub use known_hosts::{check_known_hosts, check_known_hosts_path};
pub use private::PrivateKey;
pub use public::{Fingerprint, PublicKey};

/// `ssh-key`'s paths, for code written against `russh::keys::ssh_key`.
pub mod ssh_key {
    pub use super::{
        Algorithm, Certificate, EcdsaCurve, Fingerprint, HashAlg, LineEnding, PrivateKey,
        PublicKey, Signature,
    };

    /// `ssh-key`'s certificate paths.
    pub mod certificate {
        pub use super::super::CertType;
    }

    /// `ssh-key`'s RNG re-export. Keys are always generated from glomar's
    /// system RNG, so this only marks the call site.
    pub mod rand_core {
        /// The only RNG [`PrivateKey::random`] takes. It stands for
        /// glomar's system RNG, which the key is drawn from.
        ///
        /// [`PrivateKey::random`]: super::PrivateKey::random
        #[derive(Clone, Copy, Debug, Default)]
        pub struct OsRng;
    }
}

/// russh's `keys::key` paths.
pub mod key {
    pub use super::PrivateKeyWithHashAlg;
    use super::{Algorithm, Error, PublicKey};

    /// The key and signature algorithms [`Preferred::DEFAULT`] offers.
    /// `ssh-rsa` and `ssh-dss`, for verifying only, aren't among them.
    ///
    /// [`Preferred::DEFAULT`]: crate::Preferred::DEFAULT
    pub const ALL_KEY_TYPES: &[Algorithm] = crate::negotiation::DEFAULT_KEYS;

    /// Decoding of the SSH wire format (RFC 4253 §6.6).
    pub trait PublicKeyExt {
        /// Reads a public key.
        ///
        /// # Errors
        ///
        /// If `bytes` isn't a supported key.
        fn decode(bytes: &[u8]) -> Result<PublicKey, Error>;
    }

    impl PublicKeyExt for PublicKey {
        fn decode(bytes: &[u8]) -> Result<Self, Error> {
            Self::from_bytes(bytes)
        }
    }

    /// Reads a public key in the SSH wire format (RFC 4253 §6.6).
    ///
    /// # Errors
    ///
    /// If `p` isn't a supported key.
    pub fn parse_public_key(p: &[u8]) -> Result<PublicKey, Error> {
        PublicKey::from_bytes(p)
    }
}

/// A key error.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The key couldn't be read.
    CouldNotReadKey,
    /// The key type isn't supported.
    UnsupportedKeyType {
        /// The key type's name.
        key_type_string: String,
        /// The key type's name as sent.
        key_type_raw: Vec<u8>,
    },
    /// The key is encrypted and no (or a wrong) password was given.
    KeyIsEncrypted,
    /// The key is malformed or inconsistent.
    KeyIsCorrupt,
    /// No home directory was found.
    NoHomeDir,
    /// A host's key differs from the `known_hosts` entry on `line`.
    KeyChanged {
        /// The 1-based line of the entry.
        line: usize,
    },
    /// An index was out of bounds.
    IndexOutOfBounds,
    /// The signature type isn't supported.
    UnknownSignatureType {
        /// The signature type's name.
        sig_type: String,
    },
    /// The signature is invalid.
    InvalidSignature,
    /// The parameters are invalid.
    InvalidParameters,
    /// The agent refused.
    AgentFailure,
    /// The agent broke its protocol.
    AgentProtocolError,
    /// `$SSH_AUTH_SOCK` names no socket.
    BadAuthSock,
    /// An environment variable isn't set.
    EnvVar(&'static str),
    /// An I/O error.
    IO(std::io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CouldNotReadKey => f.write_str("could not read key"),
            Self::UnsupportedKeyType {
                key_type_string, ..
            } => write!(f, "unsupported key type {key_type_string}"),
            Self::KeyIsEncrypted => f.write_str("the key is encrypted"),
            Self::KeyIsCorrupt => f.write_str("the key is corrupt"),
            Self::NoHomeDir => f.write_str("no home directory found"),
            Self::KeyChanged { line } => write!(f, "the server key changed at line {line}"),
            Self::IndexOutOfBounds => f.write_str("index out of bounds"),
            Self::UnknownSignatureType { sig_type } => {
                write!(f, "unknown signature type: {sig_type}")
            }
            Self::InvalidSignature => f.write_str("invalid signature"),
            Self::InvalidParameters => f.write_str("invalid parameters"),
            Self::AgentFailure => f.write_str("agent failure"),
            Self::AgentProtocolError => f.write_str("agent protocol error"),
            Self::BadAuthSock => f.write_str("SSH_AUTH_SOCK names no socket"),
            Self::EnvVar(name) => write!(f, "environment variable `{name}` not found"),
            Self::IO(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::IO(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::IO(e)
    }
}

impl From<crate::Error> for Error {
    fn from(_: crate::Error) -> Self {
        Self::KeyIsCorrupt
    }
}

impl Error {
    pub(crate) fn unsupported(name: &[u8]) -> Self {
        Self::UnsupportedKeyType {
            key_type_string: String::from_utf8_lossy(name).into_owned(),
            key_type_raw: name.to_vec(),
        }
    }
}

/// An OpenSSH key line's type, base64 and comment.
fn split_line(line: &str) -> Result<(&str, &str, &str), Error> {
    let line = line.trim();
    if line.contains(['\n', '\r']) {
        return Err(Error::CouldNotReadKey);
    }
    let (kind, rest) = line
        .split_once(char::is_whitespace)
        .ok_or(Error::CouldNotReadKey)?;
    let rest = rest.trim_start();
    let (encoded, comment) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
    Ok((kind, encoded, comment.trim_start()))
}

/// [`split_line`]'s inverse. A line break in the comment would start
/// another line, in `authorized_keys` another key, so it becomes a space.
fn join_line(kind: &str, blob: &[u8], comment: &str) -> String {
    let mut line = format!("{kind} {}", crate::base64::encode(blob));
    if !comment.is_empty() {
        line.push(' ');
        line.push_str(&comment.replace(['\n', '\r'], " "));
    }
    line
}

/// A hash for RSA signatures and key fingerprints.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum HashAlg {
    /// SHA-256.
    #[default]
    Sha256,
    /// SHA-512.
    Sha512,
}

impl HashAlg {
    /// The name, as in `rsa-sha2-<name>` without `sha2-`: `sha256` or `sha512`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Sha512 => "sha512",
        }
    }

    /// The digest length in bytes.
    #[must_use]
    pub const fn digest_size(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha512 => 64,
        }
    }

    /// The SHA-2 digest of `msg`.
    #[must_use]
    pub fn digest(self, msg: &[u8]) -> Vec<u8> {
        let alg = match self {
            Self::Sha256 => &glomar::digest::SHA256,
            Self::Sha512 => &glomar::digest::SHA512,
        };
        glomar::digest::digest(alg, msg).as_ref().to_vec()
    }
}

/// A NIST curve for ECDSA keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum EcdsaCurve {
    /// P-256, signing with SHA-256.
    NistP256,
    /// P-384, signing with SHA-384.
    NistP384,
    /// P-521, signing with SHA-512.
    NistP521,
}

impl EcdsaCurve {
    /// The curve's SSH name, such as `nistp256`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NistP256 => "nistp256",
            Self::NistP384 => "nistp384",
            Self::NistP521 => "nistp521",
        }
    }

    /// The length of a field element (and scalar) in bytes.
    #[must_use]
    pub const fn field_size(self) -> usize {
        match self {
            Self::NistP256 => 32,
            Self::NistP384 => 48,
            Self::NistP521 => 66,
        }
    }

    fn from_name(name: &[u8]) -> Result<Self, Error> {
        match name {
            b"nistp256" => Ok(Self::NistP256),
            b"nistp384" => Ok(Self::NistP384),
            b"nistp521" => Ok(Self::NistP521),
            _ => Err(Error::unsupported(name)),
        }
    }
}

/// A key or signature algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Algorithm {
    /// DSA (`ssh-dss`, RFC 4253 §6.6): 1024-bit keys with SHA-1. Verification
    /// only, and only where [`Preferred::key`](crate::Preferred) lists it.
    Dsa,
    /// ECDSA on a NIST curve.
    Ecdsa {
        /// The curve.
        curve: EcdsaCurve,
    },
    /// Ed25519.
    Ed25519,
    /// Ed448 (`ssh-ed448`, RFC 8709). Not in `ssh-key`, nor in OpenSSH.
    Ed448,
    /// ML-DSA-44 and Ed25519 (`ssh-mldsa44-ed25519`,
    /// draft-ietf-sshm-composite-sigs, over RFC 10073): a post-quantum
    /// signature valid only if both halves are. OpenSSH 10.6 and later.
    /// Not in `ssh-key`.
    MlDsa44Ed25519,
    /// ML-DSA-87 and ECDSA P-384 with SHA-384 (`ssh-mldsa87-p384`,
    /// draft-ietf-sshm-composite-sigs, over RFC 10073), as
    /// [`Self::MlDsa44Ed25519`]. Not yet in OpenSSH, nor in `ssh-key`.
    MlDsa87P384,
    /// RSA. As a key type `hash` is `None` (`ssh-rsa`); as a signature
    /// algorithm it selects `rsa-sha2-256` or `rsa-sha2-512`.
    Rsa {
        /// The signature hash.
        hash: Option<HashAlg>,
    },
}

impl Algorithm {
    /// Parses an SSH key type or signature algorithm name.
    ///
    /// # Errors
    ///
    /// [`Error::UnsupportedKeyType`] for unsupported names.
    pub fn new(name: &str) -> Result<Self, Error> {
        Self::from_bytes(name.as_bytes())
    }

    pub(crate) fn from_bytes(name: &[u8]) -> Result<Self, Error> {
        Ok(match name {
            b"ssh-dss" => Self::Dsa,
            b"ssh-ed25519" => Self::Ed25519,
            b"ssh-ed448" => Self::Ed448,
            b"ssh-mldsa44-ed25519" => Self::MlDsa44Ed25519,
            b"ssh-mldsa87-p384" => Self::MlDsa87P384,
            b"ssh-rsa" => Self::Rsa { hash: None },
            b"rsa-sha2-256" => Self::Rsa {
                hash: Some(HashAlg::Sha256),
            },
            b"rsa-sha2-512" => Self::Rsa {
                hash: Some(HashAlg::Sha512),
            },
            _ => {
                let curve = name
                    .strip_prefix(b"ecdsa-sha2-")
                    .ok_or_else(|| Error::unsupported(name))?;
                Self::Ecdsa {
                    curve: EcdsaCurve::from_name(curve)?,
                }
            }
        })
    }

    /// The SSH name, such as `ssh-ed25519` or `rsa-sha2-256`.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Dsa => "ssh-dss",
            Self::Ecdsa {
                curve: EcdsaCurve::NistP256,
            } => "ecdsa-sha2-nistp256",
            Self::Ecdsa {
                curve: EcdsaCurve::NistP384,
            } => "ecdsa-sha2-nistp384",
            Self::Ecdsa {
                curve: EcdsaCurve::NistP521,
            } => "ecdsa-sha2-nistp521",
            Self::Ed25519 => "ssh-ed25519",
            Self::Ed448 => "ssh-ed448",
            Self::MlDsa44Ed25519 => "ssh-mldsa44-ed25519",
            Self::MlDsa87P384 => "ssh-mldsa87-p384",
            Self::Rsa { hash: None } => "ssh-rsa",
            Self::Rsa {
                hash: Some(HashAlg::Sha256),
            } => "rsa-sha2-256",
            Self::Rsa {
                hash: Some(HashAlg::Sha512),
            } => "rsa-sha2-512",
        }
    }

    /// Whether this is an RSA algorithm.
    #[must_use]
    pub const fn is_rsa(&self) -> bool {
        matches!(self, Self::Rsa { .. })
    }

    /// Whether this is an ECDSA algorithm.
    #[must_use]
    pub const fn is_ecdsa(&self) -> bool {
        matches!(self, Self::Ecdsa { .. })
    }

    /// Whether this is Ed25519.
    #[must_use]
    pub const fn is_ed25519(&self) -> bool {
        matches!(self, Self::Ed25519)
    }

    /// The algorithm with RSA's signature hash set to `hash`; others are
    /// unchanged.
    #[must_use]
    pub const fn with_hash_alg(self, hash: Option<HashAlg>) -> Self {
        match self {
            Self::Rsa { .. } => Self::Rsa { hash },
            other => other,
        }
    }

    /// The key type: RSA without its signature hash.
    pub(crate) const fn key_type(self) -> Self {
        self.with_hash_alg(None)
    }

    /// Whether this is a composite ML-DSA algorithm.
    pub(crate) const fn is_composite(self) -> bool {
        matches!(self, Self::MlDsa44Ed25519 | Self::MlDsa87P384)
    }

    /// The name of its certificate type, such as
    /// `ssh-ed25519-cert-v01@openssh.com`,
    /// `rsa-sha2-512-cert-v01@openssh.com`, or for the composites, which
    /// OpenSSH names after draft-ietf-sshm-cert, `ssh-mldsa44-ed25519-cert`.
    #[must_use]
    pub fn to_certificate_type(&self) -> String {
        [self.as_str(), certificate::suffix(*self)].concat()
    }

    /// Parses a certificate type or certificate signature algorithm name:
    /// [`Self::to_certificate_type`]'s inverse.
    ///
    /// # Errors
    ///
    /// [`Error::UnsupportedKeyType`] for other names.
    pub fn new_certificate(name: &str) -> Result<Self, Error> {
        certificate::certified(name.as_bytes()).ok_or_else(|| Error::unsupported(name.as_bytes()))
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl core::str::FromStr for Algorithm {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Error> {
        Self::new(s)
    }
}

/// Line endings for [`PrivateKey::to_openssh`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LineEnding {
    /// `\r`.
    CR,
    /// `\r\n`.
    CRLF,
    /// `\n`.
    #[default]
    LF,
}

impl LineEnding {
    const fn as_str(self) -> &'static str {
        match self {
            Self::CR => "\r",
            Self::CRLF => "\r\n",
            Self::LF => "\n",
        }
    }
}

/// An SSH signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    algorithm: Algorithm,
    data: Vec<u8>,
}

impl Signature {
    /// A signature by `algorithm`: RSA's names its hash.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownSignatureType`] for RSA without a hash, which is
    /// SHA-1.
    pub fn new(algorithm: Algorithm, data: Vec<u8>) -> Result<Self, Error> {
        if algorithm == (Algorithm::Rsa { hash: None }) {
            return Err(Error::UnknownSignatureType {
                sig_type: algorithm.as_str().to_owned(),
            });
        }
        Ok(Self { algorithm, data })
    }

    pub(crate) fn from_blob(blob: &[u8]) -> Result<Self, Error> {
        let mut r = crate::wire::Reader::new(blob);
        let name = r.string()?;
        let data = r.string()?.to_vec();
        r.finish()?;
        let algorithm = Algorithm::from_bytes(name).map_err(|_| Error::UnknownSignatureType {
            sig_type: String::from_utf8_lossy(name).into_owned(),
        })?;
        Self::new(algorithm, data)
    }

    /// The algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// The algorithm-specific signature, as in the blob.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.data
    }
}

/// A server's host key, as given to `check_server_key`.
#[derive(Debug, Clone)]
pub enum PublicKeyOrCertificate {
    /// A plain key.
    PublicKey {
        /// The key.
        key: PublicKey,
        /// The RSA signature hash, if any.
        hash_alg: Option<HashAlg>,
    },
    /// A host certificate, when the client offered certificate algorithms
    /// ([`Preferred::host_key_certificates`](crate::Preferred)). Its type is
    /// `Host`, it's valid now, and its key signed the exchange; whether its
    /// authority is trusted and its principals name the host is
    /// `check_server_key`'s to decide.
    Certificate(Certificate),
}

impl PublicKeyOrCertificate {
    /// The key, or the certificate's key.
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        match self {
            Self::PublicKey { key, .. } => key.clone(),
            Self::Certificate(cert) => cert.public_key().clone(),
        }
    }

    /// The certificate, if it is one.
    #[must_use]
    pub const fn certificate(&self) -> Option<&Certificate> {
        match self {
            Self::PublicKey { .. } => None,
            Self::Certificate(cert) => Some(cert),
        }
    }
}

impl From<PublicKey> for PublicKeyOrCertificate {
    fn from(key: PublicKey) -> Self {
        Self::PublicKey {
            key,
            hash_alg: None,
        }
    }
}

impl From<Certificate> for PublicKeyOrCertificate {
    fn from(cert: Certificate) -> Self {
        Self::Certificate(cert)
    }
}

impl From<&PrivateKeyWithHashAlg> for PublicKeyOrCertificate {
    fn from(key: &PrivateKeyWithHashAlg) -> Self {
        Self::PublicKey {
            key: key.public_key().clone(),
            hash_alg: key.hash_alg(),
        }
    }
}

/// A private key with the hash for RSA signatures.
#[derive(Clone, Debug)]
pub struct PrivateKeyWithHashAlg {
    key: Arc<PrivateKey>,
    hash_alg: Option<HashAlg>,
}

impl PrivateKeyWithHashAlg {
    /// Pairs `key` with `hash_alg`, which only RSA keys use.
    ///
    /// Unlike russh, RSA with `None` signs with `rsa-sha2-256`: SHA-1
    /// (`ssh-rsa`) signatures are never made.
    #[must_use]
    pub fn new(key: Arc<PrivateKey>, hash_alg: Option<HashAlg>) -> Self {
        let hash_alg = if key.algorithm().is_rsa() {
            Some(hash_alg.unwrap_or_default())
        } else {
            None
        };
        Self { key, hash_alg }
    }

    /// The signature algorithm.
    #[must_use]
    pub fn algorithm(&self) -> Algorithm {
        self.key.algorithm().with_hash_alg(self.hash_alg)
    }

    /// The hash for RSA signatures.
    #[must_use]
    pub const fn hash_alg(&self) -> Option<HashAlg> {
        self.hash_alg
    }
}

impl core::ops::Deref for PrivateKeyWithHashAlg {
    type Target = PrivateKey;

    fn deref(&self) -> &PrivateKey {
        &self.key
    }
}

/// Reads an OpenSSH public key file (`id_ed25519.pub` and the like).
///
/// # Errors
///
/// [`Error::IO`] if the file can't be read, or a parse error.
pub fn load_public_key<P: AsRef<Path>>(path: P) -> Result<PublicKey, Error> {
    PublicKey::from_openssh(&std::fs::read_to_string(path)?)
}

/// Parses the base64 part of an OpenSSH public key line.
///
/// # Errors
///
/// [`Error::CouldNotReadKey`] for invalid base64, or a parse error.
pub fn parse_public_key_base64(key: &str) -> Result<PublicKey, Error> {
    let blob = crate::base64::decode(key.as_bytes()).ok_or(Error::CouldNotReadKey)?;
    PublicKey::from_bytes(&blob)
}

/// Reads an OpenSSH private key file.
///
/// # Errors
///
/// [`Error::IO`] if the file can't be read, or as [`decode_secret_key`].
pub fn load_secret_key<P: AsRef<Path>>(
    secret_: P,
    password: Option<&str>,
) -> Result<PrivateKey, Error> {
    let text = glomar::zeroize::Zeroizing::new(std::fs::read_to_string(secret_)?);
    decode_secret_key(&text, password)
}

/// Parses a PEM private key, decrypting it with `password` if it's
/// encrypted; the password is ignored for unencrypted keys. Read are:
///
/// - OpenSSH's (`OPENSSH PRIVATE KEY`), encrypted as `ssh-keygen` does:
///   AES in CTR, CBC or GCM under `bcrypt_pbkdf`;
/// - PKCS#8 (`PRIVATE KEY`), or encrypted as [`pkcs8::decode_pkcs8`]
///   reads (`ENCRYPTED PRIVATE KEY`);
/// - PKCS#1 (`RSA PRIVATE KEY`) and RFC 5915 (`EC PRIVATE KEY`), or
///   encrypted with OpenSSL's legacy `Proc-Type` headers: AES-CBC or
///   3DES-CBC under `EVP_BytesToKey`'s single MD5, which only a strong
///   password protects.
///
/// # Errors
///
/// [`Error::KeyIsEncrypted`] for an encrypted key without `password` or
/// with a wrong one, [`Error::UnsupportedKeyType`] for an unsupported
/// encryption (such as `chacha20-poly1305@openssh.com`), and a parse error
/// for malformed or unsupported keys.
pub fn decode_secret_key(secret: &str, password: Option<&str>) -> Result<PrivateKey, Error> {
    glomar::with_scrubbed_stack(|| {
        let password = password.map(str::as_bytes);
        let trimmed = secret.trim_start();
        if trimmed.starts_with(ppk::MAGIC) {
            return ppk::decode(trimmed, password);
        }
        let (label, der, encrypted) = pem::decode(secret, password)?;
        let key = match label {
            private::OPENSSH_LABEL => PrivateKey::from_openssh_binary(&der, password),
            "PRIVATE KEY" | "EC PRIVATE KEY" => PrivateKey::from_pkcs8_der(&der),
            "ENCRYPTED PRIVATE KEY" => pkcs8::decode_pkcs8(&der, password),
            "RSA PRIVATE KEY" => PrivateKey::from_pkcs1_der(&der),
            _ => Err(Error::CouldNotReadKey),
        };
        // A wrong password garbles the key.
        key.map_err(|e| if encrypted { Error::KeyIsEncrypted } else { e })
    })
}

/// Writes `key` as a PEM PKCS#8 document (`-----BEGIN PRIVATE KEY-----`).
///
/// # Errors
///
/// [`Error::IO`] if writing fails, or as [`pkcs8::encode_pkcs8`].
pub fn encode_pkcs8_pem<W: std::io::Write>(key: &PrivateKey, mut w: W) -> Result<(), Error> {
    let der = glomar::zeroize::Zeroizing::new(pkcs8::encode_pkcs8(key)?);
    w.write_all(pem::encode("PRIVATE KEY", &der, 64, LineEnding::LF)?.as_bytes())?;
    Ok(())
}

/// Writes `key` as a PEM encrypted PKCS#8 document
/// (`-----BEGIN ENCRYPTED PRIVATE KEY-----`), as
/// [`pkcs8::encode_pkcs8_encrypted`].
///
/// # Errors
///
/// [`Error::IO`] if writing fails, or as
/// [`pkcs8::encode_pkcs8_encrypted`].
pub fn encode_pkcs8_pem_encrypted<W: std::io::Write>(
    key: &PrivateKey,
    pass: &[u8],
    rounds: u32,
    mut w: W,
) -> Result<(), Error> {
    let der = pkcs8::encode_pkcs8_encrypted(pass, rounds, key)?;
    w.write_all(pem::encode("ENCRYPTED PRIVATE KEY", &der, 64, LineEnding::LF)?.as_bytes())?;
    Ok(())
}

/// Parses a binary `openssh-key-v1` private key, as inside the PEM
/// [`decode_secret_key`] reads.
///
/// # Errors
///
/// As [`decode_secret_key`].
pub fn decode_openssh(secret: &[u8], password: Option<&str>) -> Result<PrivateKey, Error> {
    glomar::with_scrubbed_stack(|| {
        PrivateKey::from_openssh_binary(secret, password.map(str::as_bytes))
    })
}

/// russh's `keys::openssh` path.
pub mod openssh {
    pub use super::decode_openssh;
}

/// Reads an OpenSSH certificate file (`id_ed25519-cert.pub` and the like).
///
/// # Errors
///
/// [`Error::IO`] if the file can't be read, or as
/// [`Certificate::from_openssh`].
pub fn load_openssh_certificate<P: AsRef<Path>>(cert_: P) -> Result<Certificate, Error> {
    Certificate::from_openssh(&std::fs::read_to_string(cert_)?)
}

/// The base64 public key blob, as in `authorized_keys`.
pub trait PublicKeyBase64 {
    /// The public key blob.
    fn public_key_bytes(&self) -> Vec<u8>;

    /// The public key blob in base64.
    fn public_key_base64(&self) -> String {
        crate::base64::encode(&self.public_key_bytes())
    }
}

impl PublicKeyBase64 for PublicKey {
    fn public_key_bytes(&self) -> Vec<u8> {
        self.blob()
    }
}

impl PublicKeyBase64 for PrivateKey {
    fn public_key_bytes(&self) -> Vec<u8> {
        self.public_key().blob()
    }
}
