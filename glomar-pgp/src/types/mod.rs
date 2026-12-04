//! OpenPGP's data types.

mod compression;
mod key_id;
pub(crate) mod key_traits;
mod mpi;
mod packet;
mod params;
mod password;
mod pkesk;
mod revocation_key;
mod s2k;
mod signature;
mod timestamp;
mod user;

pub use compression::CompressionAlgorithm;
pub use key_id::{Fingerprint, KeyId};
pub use key_traits::{DecryptionKey, EncryptionKey, Imprint, KeyDetails, SigningKey, VerifyingKey};
pub use mpi::Mpi;
pub use packet::{
    ExperimentalTag, InvalidTag, KeyVersion, PacketHeaderVersion, PacketLength, PkeskVersion,
    SkeskVersion, Tag, UnassignedCriticalTag, UnassignedNonCriticalTag,
};
pub use params::*;
pub use password::Password;
pub use pkesk::{EskType, PkeskBytes};
pub use revocation_key::{RevocationKey, RevocationKeyClass};
pub use s2k::{Argon2Limits, S2kParams, S2kUsage, StringToKey};
pub use signature::SignatureBytes;
pub use timestamp::{Duration, DurationError, Timestamp, TimestampError};
pub use user::{SignedUser, SignedUserAttribute};

/// How SEIPDv1 plaintext is released before its MDC is checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Seipdv1ReadMode {
    /// Check the MDC over the whole message, up to `max_message_size`
    /// octets held in memory, before releasing any of it.
    CheckFirst {
        /// The largest message to hold.
        max_message_size: usize,
    },
    /// Release plaintext as it is decrypted; a bad MDC errors at the end.
    Streaming,
}

impl Default for Seipdv1ReadMode {
    fn default() -> Self {
        Self::CheckFirst {
            max_message_size: 1 << 30,
        }
    }
}

/// The proxy's transformation factor of draft-wussler-openpgp-forwarding
/// §5.2, little-endian.
#[derive(Clone)]
pub struct ForwardingProxyParameter(glomar::zeroize::Zeroizing<[u8; 32]>);

impl std::fmt::Debug for ForwardingProxyParameter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ForwardingProxyParameter(***)")
    }
}

impl From<[u8; 32]> for ForwardingProxyParameter {
    fn from(k: [u8; 32]) -> Self {
        Self(glomar::zeroize::Zeroizing::new(k))
    }
}

impl AsRef<[u8; 32]> for ForwardingProxyParameter {
    fn as_ref(&self) -> &[u8; 32] {
        &self.0
    }
}
