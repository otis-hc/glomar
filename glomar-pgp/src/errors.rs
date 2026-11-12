//! Errors, as rPGP's `pgp::errors`.

use std::backtrace::{Backtrace, BacktraceStatus};
use std::fmt;

use crate::crypto::{aead, aes_kw, checksum, hash};

/// The longest MPI, in bits, that parsing accepts.
pub const MPI_TOO_LONG: u32 = 1000;

/// The result of most operations.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// A captured backtrace, when `RUST_BACKTRACE` asks for one.
pub(crate) fn backtrace() -> Option<Backtrace> {
    let bt = Backtrace::capture();
    (bt.status() == BacktraceStatus::Captured).then_some(bt)
}

/// Everything that can go wrong.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// An AEAD failure.
    #[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
    Aead { source: aead::Error },
    /// An AES key wrap key was rejected.
    #[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
    AesKek { source: glomar::error::Unspecified },
    /// AES key wrap failed.
    #[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
    AesKw { source: aes_kw::Error },
    /// Argon2 failed.
    #[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
    Argon2 {
        source: glomar::error::Unspecified,
        backtrace: Option<Backtrace>,
    },
    /// Invalid base64.
    #[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
    Base64Decode {
        source: crate::base64::DecodeError,
        backtrace: Option<Backtrace>,
    },
    /// A block cipher mode failed.
    BlockMode,
    /// A CFB key or IV of the wrong length.
    CfbInvalidKeyIvLength,
    /// A checksum did not match.
    #[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
    ChecksumMissmatch { source: checksum::ChecksumMismatch },
    /// An invalid elliptic curve key or point.
    #[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
    EllipticCurve {
        source: glomar::error::Unspecified,
        backtrace: Option<Backtrace>,
    },
    /// An I/O error.
    #[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
    IO {
        source: std::io::Error,
        backtrace: Option<Backtrace>,
    },
    /// Armor whose header and footer do not match.
    InvalidArmorWrappers,
    /// An invalid armor checksum.
    InvalidChecksum,
    /// Invalid input.
    #[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
    InvalidInput { backtrace: Option<Backtrace> },
    /// A key of the wrong length.
    InvalidKeyLength,
    /// A packet that parsed but whose contents are invalid.
    #[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
    InvalidPacketContent { source: Box<Self> },
    /// The modification detection code did not match.
    MdcError,
    /// Any other error.
    #[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
    Message {
        message: String,
        backtrace: Option<Backtrace>,
    },
    /// No key matches.
    MissingKey,
    /// No packet matches.
    #[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
    NoMatchingPacket { backtrace: Option<Backtrace> },
    /// A packet that ends early.
    #[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
    PacketIncomplete { source: Box<ParsingError> },
    /// A packet that does not parse.
    #[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
    PacketParsing { source: Box<ParsingError> },
    /// A packet longer than allowed.
    #[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
    PacketTooLarge { size: u64 },
    /// Padding failed.
    PadError,
    /// An invalid integer.
    #[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
    ParseIntError {
        source: std::num::ParseIntError,
        backtrace: Option<Backtrace>,
    },
    /// An RSA failure.
    #[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
    RSAError {
        source: Box<dyn std::error::Error + Send + Sync>,
        backtrace: Option<Backtrace>,
    },
    /// A size larger than allowed.
    RequestedSizeTooLarge,
    /// SHA-1 input that is a collision attack.
    #[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
    Sha1HashCollision { source: checksum::Sha1HashCollision },
    /// A signature did not verify.
    #[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
    SignatureError { source: glomar::error::Unspecified },
    /// Signing failed.
    #[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
    SigningError { source: glomar::error::Unspecified },
    /// More packets than allowed.
    TooManyPackets,
    /// An integer conversion failed.
    #[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
    TryFromInt {
        source: std::num::TryFromIntError,
        backtrace: Option<Backtrace>,
    },
    /// Something not implemented.
    #[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
    Unimplemented {
        message: String,
        backtrace: Option<Backtrace>,
    },
    /// Unpadding failed.
    UnpadError,
    /// An algorithm or format that is not supported.
    #[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
    Unsupported {
        message: String,
        backtrace: Option<Backtrace>,
    },
    /// Invalid UTF-8.
    #[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
    Utf8Error {
        source: std::str::Utf8Error,
        backtrace: Option<Backtrace>,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Aead { source } => write!(f, "AEAD: {source}"),
            Self::AesKek { .. } => f.write_str("invalid AES key wrap key"),
            Self::AesKw { source } => write!(f, "AES key wrap: {source}"),
            Self::Argon2 { .. } => f.write_str("Argon2 failed"),
            Self::Base64Decode { source, .. } => write!(f, "base64: {source}"),
            Self::BlockMode => f.write_str("block mode error"),
            Self::CfbInvalidKeyIvLength => f.write_str("CFB: invalid key or IV length"),
            Self::ChecksumMissmatch { source } => write!(f, "{source}"),
            Self::EllipticCurve { .. } => f.write_str("invalid elliptic curve key or point"),
            Self::IO { source, .. } => write!(f, "I/O: {source}"),
            Self::InvalidArmorWrappers => f.write_str("invalid armor wrappers"),
            Self::InvalidChecksum => f.write_str("invalid checksum"),
            Self::InvalidInput { .. } => f.write_str("invalid input"),
            Self::InvalidKeyLength => f.write_str("invalid key length"),
            Self::InvalidPacketContent { source } => write!(f, "invalid packet content: {source}"),
            Self::MdcError => f.write_str("modification detection code mismatch"),
            Self::Message { message, .. }
            | Self::Unimplemented { message, .. }
            | Self::Unsupported { message, .. } => f.write_str(message),
            Self::MissingKey => f.write_str("missing key"),
            Self::NoMatchingPacket { .. } => f.write_str("no matching packet"),
            Self::PacketIncomplete { source } => write!(f, "incomplete packet: {source}"),
            Self::PacketParsing { source } => write!(f, "packet parsing: {source}"),
            Self::PacketTooLarge { size } => write!(f, "packet too large: {size} bytes"),
            Self::PadError => f.write_str("padding failed"),
            Self::ParseIntError { source, .. } => write!(f, "{source}"),
            Self::RSAError { source, .. } => write!(f, "RSA: {source}"),
            Self::RequestedSizeTooLarge => f.write_str("requested size too large"),
            Self::Sha1HashCollision { source } => write!(f, "{source}"),
            Self::SignatureError { .. } => f.write_str("signature verification failed"),
            Self::SigningError { .. } => f.write_str("signing failed"),
            Self::TooManyPackets => f.write_str("too many packets"),
            Self::TryFromInt { source, .. } => write!(f, "{source}"),
            Self::UnpadError => f.write_str("unpadding failed"),
            Self::Utf8Error { source, .. } => write!(f, "{source}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Aead { source } => Some(source),
            Self::AesKw { source } => Some(source),
            Self::ChecksumMissmatch { source } => Some(source),
            Self::IO { source, .. } => Some(source),
            Self::InvalidPacketContent { source } => Some(source.as_ref()),
            Self::PacketIncomplete { source } | Self::PacketParsing { source } => {
                Some(source.as_ref())
            }
            Self::Sha1HashCollision { source } => Some(source),
            Self::Utf8Error { source, .. } => Some(source),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(source: std::io::Error) -> Self {
        // An `Error` that crossed a `Read` impl comes back as itself.
        source.downcast::<Self>().unwrap_or_else(|source| Self::IO {
            source,
            backtrace: backtrace(),
        })
    }
}

impl From<Error> for std::io::Error {
    fn from(e: Error) -> Self {
        match e {
            Error::IO { source, .. } => source,
            e => Self::other(e),
        }
    }
}

impl From<ParsingError> for Error {
    fn from(e: ParsingError) -> Self {
        if e.is_incomplete() {
            Self::PacketIncomplete {
                source: Box::new(e),
            }
        } else {
            Self::PacketParsing {
                source: Box::new(e),
            }
        }
    }
}

macro_rules! from_source {
    ($($ty:ty => $variant:ident),+ $(,)?) => {$(
        impl From<$ty> for Error {
            fn from(source: $ty) -> Self {
                Self::$variant { source }
            }
        }
    )+};
}

from_source! {
    aead::Error => Aead,
    aes_kw::Error => AesKw,
    checksum::ChecksumMismatch => ChecksumMissmatch,
    checksum::Sha1HashCollision => Sha1HashCollision,
}

macro_rules! from_source_backtrace {
    ($($ty:ty => $variant:ident),+ $(,)?) => {$(
        impl From<$ty> for Error {
            fn from(source: $ty) -> Self {
                Self::$variant { source, backtrace: backtrace() }
            }
        }
    )+};
}

from_source_backtrace! {
    crate::base64::DecodeError => Base64Decode,
    std::num::ParseIntError => ParseIntError,
    std::num::TryFromIntError => TryFromInt,
    std::str::Utf8Error => Utf8Error,
}

impl From<String> for Error {
    fn from(message: String) -> Self {
        Self::Message {
            message,
            backtrace: backtrace(),
        }
    }
}

impl From<std::string::FromUtf8Error> for Error {
    fn from(e: std::string::FromUtf8Error) -> Self {
        e.utf8_error().into()
    }
}

impl From<hash::Error> for Error {
    fn from(e: hash::Error) -> Self {
        match e {
            hash::Error::Sha1HashCollision { source } => source.into(),
            hash::Error::Unsupported { alg } => unsupported_err!("hash algorithm {alg:?}"),
        }
    }
}

impl From<crate::types::TimestampError> for Error {
    fn from(e: crate::types::TimestampError) -> Self {
        format_err!("{e}")
    }
}

impl From<crate::types::DurationError> for Error {
    fn from(e: crate::types::DurationError) -> Self {
        format_err!("{e}")
    }
}

/// Why a packet does not parse.
#[derive(Debug)]
#[non_exhaustive]
pub enum ParsingError {
    /// A fixed value was not found.
    #[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
    TagMismatch {
        expected: Vec<u8>,
        found: bytes::Bytes,
        context: &'static str,
        backtrace: Option<Backtrace>,
    },
    /// The input ended before a field.
    #[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
    TooShort {
        typ: Typ,
        context: &'static str,
        source: RemainingError,
    },
    /// The reader ended early.
    #[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
    UnexpectedEof {
        source: std::io::Error,
        backtrace: Option<Backtrace>,
    },
}

impl ParsingError {
    /// Whether more input could have made it parse.
    #[must_use]
    pub const fn is_incomplete(&self) -> bool {
        matches!(self, Self::TooShort { .. } | Self::UnexpectedEof { .. })
    }
}

impl fmt::Display for ParsingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TagMismatch {
                expected,
                found,
                context,
                ..
            } => {
                write!(f, "{context}: expected {expected:02x?}, found {found:02x?}")
            }
            Self::TooShort {
                typ,
                context,
                source,
            } => write!(f, "{context}: {typ:?}: {source}"),
            Self::UnexpectedEof { source, .. } => write!(f, "unexpected end of input: {source}"),
        }
    }
}

impl std::error::Error for ParsingError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::TooShort { source, .. } => Some(source),
            Self::UnexpectedEof { source, .. } => Some(source),
            Self::TagMismatch { .. } => None,
        }
    }
}

impl From<std::io::Error> for ParsingError {
    fn from(source: std::io::Error) -> Self {
        Self::UnexpectedEof {
            source,
            backtrace: backtrace(),
        }
    }
}

/// What a [`ParsingError::TooShort`] was reading.
pub use crate::parsing::Typ;

/// How much input was missing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RemainingError {
    /// Bytes needed.
    pub needed: usize,
    /// Bytes left.
    pub remaining: usize,
}

impl fmt::Display for RemainingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "needed {} bytes, {} left", self.needed, self.remaining)
    }
}

impl std::error::Error for RemainingError {}
