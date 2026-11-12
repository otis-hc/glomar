//! Hash algorithms (RFC 9580 §9.5).

use std::fmt;
use std::str::FromStr;

use glomar::digest;

use crate::crypto::checksum::Sha1HashCollision;
use crate::util::code_enum;

code_enum! {
    /// A hash algorithm.
    #[non_exhaustive]
    #[derive(Default)]
    pub enum HashAlgorithm {
        /// No hash: 0.
        None = 0,
        /// MD5. Verification of old signatures, and old secret keys' S2K,
        /// only.
        Md5 = 1,
        /// SHA-1, with collision detection. Verification only.
        Sha1 = 2,
        /// RIPEMD-160. Verification of old signatures, and old secret keys'
        /// S2K, only.
        Ripemd160 = 3,
        /// SHA-256.
        #[default]
        Sha256 = 8,
        /// SHA-384.
        Sha384 = 9,
        /// SHA-512.
        Sha512 = 10,
        /// SHA-224.
        Sha224 = 11,
        /// SHA3-256.
        Sha3_256 = 12,
        /// SHA3-512.
        Sha3_512 = 14,
        /// GnuPG's private code point 110.
        Private10 = 110,
        ;
        /// Any other algorithm.
        Other(u8),
    }
}

impl fmt::Display for HashAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("none"),
            Self::Md5 => f.write_str("md5"),
            Self::Sha1 => f.write_str("sha1"),
            Self::Ripemd160 => f.write_str("ripemd160"),
            Self::Sha256 => f.write_str("sha256"),
            Self::Sha384 => f.write_str("sha384"),
            Self::Sha512 => f.write_str("sha512"),
            Self::Sha224 => f.write_str("sha224"),
            Self::Sha3_256 => f.write_str("sha3-256"),
            Self::Sha3_512 => f.write_str("sha3-512"),
            Self::Private10 => f.write_str("private10"),
            Self::Other(id) => write!(f, "unknown-{id}"),
        }
    }
}

impl FromStr for HashAlgorithm {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Error> {
        Ok(match s.to_ascii_lowercase().as_str() {
            "none" => Self::None,
            "md5" => Self::Md5,
            "sha1" => Self::Sha1,
            "ripemd160" => Self::Ripemd160,
            "sha256" => Self::Sha256,
            "sha384" => Self::Sha384,
            "sha512" => Self::Sha512,
            "sha224" => Self::Sha224,
            "sha3-256" => Self::Sha3_256,
            "sha3-512" => Self::Sha3_512,
            "private10" => Self::Private10,
            _ => {
                return Err(Error::Unsupported {
                    alg: Self::Other(0),
                });
            }
        })
    }
}

/// Why hashing failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The SHA-1 input is a collision attack.
    #[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
    Sha1HashCollision { source: Sha1HashCollision },
    /// The algorithm is not supported.
    #[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
    Unsupported { alg: HashAlgorithm },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sha1HashCollision { source } => write!(f, "{source}"),
            Self::Unsupported { alg } => write!(f, "unsupported hash algorithm {alg}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<Sha1HashCollision> for Error {
    fn from(source: Sha1HashCollision) -> Self {
        Self::Sha1HashCollision { source }
    }
}

impl HashAlgorithm {
    fn glomar(self) -> Option<&'static digest::Algorithm> {
        Some(match self {
            Self::Md5 => &digest::MD5_FOR_LEGACY_USE_ONLY,
            Self::Ripemd160 => &digest::RIPEMD160,
            Self::Sha224 => &digest::SHA224,
            Self::Sha256 => &digest::SHA256,
            Self::Sha384 => &digest::SHA384,
            Self::Sha512 => &digest::SHA512,
            Self::Sha3_256 => &digest::SHA3_256,
            Self::Sha3_512 => &digest::SHA3_512,
            _ => return None,
        })
    }

    /// The digest of `data`.
    ///
    /// # Errors
    ///
    /// For an unsupported algorithm, or SHA-1 input that is a collision
    /// attack.
    pub fn digest(self, data: &[u8]) -> Result<Vec<u8>, Error> {
        let mut hasher = self.new_hasher()?;
        hasher.update(data);
        hasher.finish()
    }

    /// The digest length in octets, for a supported algorithm.
    #[must_use]
    pub fn digest_size(self) -> Option<usize> {
        match self {
            Self::Sha1 => Some(20),
            other => other.glomar().map(digest::Algorithm::output_len),
        }
    }

    /// A hasher for this algorithm.
    ///
    /// # Errors
    ///
    /// For an unsupported algorithm.
    pub fn new_hasher(self) -> Result<Hasher, Error> {
        Ok(match self {
            Self::Sha1 => Hasher(Inner::Sha1(digest::Sha1CheckedContext::new()), self),
            other => {
                let alg = other.glomar().ok_or(Error::Unsupported { alg: other })?;
                Hasher(Inner::Other(digest::Context::new(alg)), self)
            }
        })
    }

    /// MD5, SHA-1 or RIPEMD-160, which RFC 9580 §9.5 forbids signing with.
    pub(crate) const fn is_legacy(self) -> bool {
        matches!(self, Self::Md5 | Self::Sha1 | Self::Ripemd160)
    }

    /// The salt length of a v6 signature with this hash (RFC 9580 §9.5).
    #[must_use]
    pub const fn salt_len(&self) -> Option<usize> {
        match self {
            Self::Sha224 | Self::Sha256 | Self::Sha3_256 => Some(16),
            Self::Sha384 => Some(24),
            Self::Sha512 | Self::Sha3_512 => Some(32),
            _ => None,
        }
    }

    /// The glomar digest of `data`, for the signature primitives.
    pub(crate) fn glomar_digest(self, data: &[u8]) -> Result<digest::Digest, Error> {
        let alg = match self {
            Self::Sha1 => &digest::SHA1_FOR_LEGACY_USE_ONLY,
            other => other.glomar().ok_or(Error::Unsupported { alg: self })?,
        };
        digest::Digest::import_less_safe(data, alg).map_err(|_| Error::Unsupported { alg: self })
    }
}

#[allow(
    clippy::large_enum_variant,
    reason = "the large variant is the common one"
)]
#[derive(Clone)]
enum Inner {
    Sha1(digest::Sha1CheckedContext),
    Other(digest::Context),
}

/// A running hash of one [`HashAlgorithm`].
#[derive(Clone)]
pub struct Hasher(Inner, HashAlgorithm);

impl fmt::Debug for Hasher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hasher({})", self.1)
    }
}

impl Hasher {
    /// Hashes `data`.
    pub fn update(&mut self, data: &[u8]) {
        match &mut self.0 {
            Inner::Sha1(c) => c.update(data),
            Inner::Other(c) => c.update(data),
        }
    }

    /// The algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> HashAlgorithm {
        self.1
    }

    /// The digest.
    ///
    /// # Errors
    ///
    /// For SHA-1 input that is a collision attack.
    pub fn finish(self) -> Result<Vec<u8>, Error> {
        match self.0 {
            Inner::Sha1(c) => c
                .finish()
                .map(|d| d.as_ref().to_vec())
                .map_err(|_| Sha1HashCollision.into()),
            Inner::Other(c) => Ok(c.finish().as_ref().to_vec()),
        }
    }
}

impl std::io::Write for Hasher {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
