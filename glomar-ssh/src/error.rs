use core::fmt;

use crate::{ChannelOpenFailure, keys};

/// Which list of algorithms failed to negotiate, in [`Error::NoCommonAlgo`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlgorithmKind {
    /// Key exchange.
    Kex,
    /// Host key.
    Key,
    /// Cipher.
    Cipher,
    /// MAC.
    Mac,
    /// Compression.
    Compression,
}

/// An error of the SSH protocol, the transport or the application.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// A private key couldn't be read.
    CouldNotReadKey,
    /// The peer's `KEXINIT` was malformed.
    KexInit,
    /// An unknown algorithm was requested.
    UnknownAlgo,
    /// No algorithm of `kind` is in both lists.
    NoCommonAlgo {
        /// The list that failed.
        kind: AlgorithmKind,
        /// Our algorithms.
        ours: Vec<String>,
        /// The peer's algorithms.
        theirs: Vec<String>,
    },
    /// The peer's version string is invalid or unsupported.
    Version,
    /// The key exchange failed.
    Kex,
    /// A packet failed authentication.
    PacketAuth,
    /// The peer broke the protocol.
    Inconsistent,
    /// The client isn't authenticated.
    NotAuthenticated,
    /// The authentication method isn't supported.
    UnsupportedAuthMethod,
    /// An index was out of bounds.
    IndexOutOfBounds,
    /// The key is unknown.
    UnknownKey,
    /// The server's signature over the exchange hash is invalid.
    WrongServerSig,
    /// A packet was too large.
    PacketSize(usize),
    /// The channel doesn't exist.
    WrongChannel,
    /// The peer refused to open a channel.
    ChannelOpenFailure(ChannelOpenFailure),
    /// The connection is closed.
    Disconnect,
    /// No home directory was found.
    NoHomeDir,
    /// A host's key differs from the `known_hosts` entry on `line`.
    KeyChanged {
        /// The 1-based line of the entry.
        line: usize,
    },
    /// The peer hung up.
    HUP,
    /// Connecting timed out.
    ConnectionTimeout,
    /// The peer didn't answer keepalives.
    KeepaliveTimeout,
    /// The connection was idle for too long.
    InactivityTimeout,
    /// No authentication method is left.
    NoAuthMethod,
    /// A message couldn't be sent to the session.
    SendError,
    /// The request is pending.
    Pending,
    /// A packet failed to decrypt.
    DecryptionError,
    /// The peer denied the request.
    RequestDenied,
    /// A key error.
    Keys(keys::Error),
    /// An I/O error.
    IO(std::io::Error),
    /// Invalid UTF-8.
    Utf8(core::str::Utf8Error),
    /// A task failed.
    Join(tokio::task::JoinError),
    /// A timeout elapsed.
    Elapsed(tokio::time::error::Elapsed),
    /// A message out of order during the strict key exchange of OpenSSH's
    /// `PROTOCOL` §1.10, which defends against the Terrapin attack.
    StrictKeyExchangeViolation {
        /// The message number.
        message_type: u8,
        /// Its sequence number.
        sequence_number: usize,
    },
    /// The peer lacks strict key exchange and the exchange settled on a
    /// cipher and MAC open to the Terrapin attack (CVE-2023-48795); see
    /// [`crate::Preferred::allow_terrapin_vulnerable`]. Not in russh.
    TerrapinVulnerable,
    /// The configuration is invalid.
    InvalidConfig(String),
    /// A reply channel closed.
    RecvError,
    /// Compressing a packet failed.
    #[cfg(feature = "zlib")]
    #[cfg_attr(docsrs, doc(cfg(feature = "zlib")))]
    Compress,
    /// The peer's compressed data was invalid.
    #[cfg(feature = "zlib")]
    #[cfg_attr(docsrs, doc(cfg(feature = "zlib")))]
    Decompress,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoCommonAlgo { kind, ours, theirs } => write!(
                f,
                "no common {kind:?} algorithm: ours {ours:?}, theirs {theirs:?}"
            ),
            Self::PacketSize(size) => write!(f, "packet of {size} bytes is too large"),
            Self::ChannelOpenFailure(reason) => write!(f, "channel open failed: {reason:?}"),
            Self::KeyChanged { line } => write!(f, "host key changed (known_hosts line {line})"),
            Self::Keys(e) => write!(f, "{e}"),
            Self::IO(e) => write!(f, "{e}"),
            Self::Utf8(e) => write!(f, "{e}"),
            Self::Join(e) => write!(f, "{e}"),
            Self::Elapsed(e) => write!(f, "{e}"),
            Self::StrictKeyExchangeViolation {
                message_type,
                sequence_number,
            } => write!(
                f,
                "strict key exchange violated by message {message_type} at sequence number {sequence_number}"
            ),
            Self::InvalidConfig(reason) => write!(f, "invalid configuration: {reason}"),
            Self::TerrapinVulnerable => f.write_str(
                "the peer lacks strict key exchange and the negotiated cipher is open to the Terrapin attack",
            ),
            other => write!(f, "{other:?}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Keys(e) => Some(e),
            Self::IO(e) => Some(e),
            Self::Utf8(e) => Some(e),
            Self::Join(e) => Some(e),
            Self::Elapsed(e) => Some(e),
            _ => None,
        }
    }
}

macro_rules! from {
    ($($variant:ident($ty:ty)),* $(,)?) => {$(
        impl From<$ty> for Error {
            fn from(e: $ty) -> Self {
                Self::$variant(e)
            }
        }
    )*};
}

from!(
    Keys(keys::Error),
    IO(std::io::Error),
    Utf8(core::str::Utf8Error),
    Join(tokio::task::JoinError),
    Elapsed(tokio::time::error::Elapsed),
);

impl From<glomar::error::Unspecified> for Error {
    fn from(_: glomar::error::Unspecified) -> Self {
        Self::Inconsistent
    }
}

/// A message couldn't be sent to the session task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SendError {}

impl fmt::Display for SendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the session is closed")
    }
}

impl std::error::Error for SendError {}
