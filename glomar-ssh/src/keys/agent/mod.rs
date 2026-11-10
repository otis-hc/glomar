//! The SSH agent protocol (draft-ietf-sshm-ssh-agent): a [`client`] for
//! `ssh-agent` and a [`server`] to be one.

use std::borrow::Cow;

use super::{Certificate, PublicKey};
use crate::CryptoVec;

pub mod client;
pub mod server;

/// Message numbers (draft-ietf-sshm-ssh-agent §6.1).
mod msg {
    pub(super) const FAILURE: u8 = 5;
    pub(super) const SUCCESS: u8 = 6;
    pub(super) const REQUEST_IDENTITIES: u8 = 11;
    pub(super) const IDENTITIES_ANSWER: u8 = 12;
    pub(super) const SIGN_REQUEST: u8 = 13;
    pub(super) const SIGN_RESPONSE: u8 = 14;
    pub(super) const ADD_IDENTITY: u8 = 17;
    pub(super) const REMOVE_IDENTITY: u8 = 18;
    pub(super) const REMOVE_ALL_IDENTITIES: u8 = 19;
    pub(super) const ADD_SMARTCARD_KEY: u8 = 20;
    pub(super) const REMOVE_SMARTCARD_KEY: u8 = 21;
    pub(super) const LOCK: u8 = 22;
    pub(super) const UNLOCK: u8 = 23;
    pub(super) const ADD_ID_CONSTRAINED: u8 = 25;
    pub(super) const ADD_SMARTCARD_KEY_CONSTRAINED: u8 = 26;
    pub(super) const EXTENSION: u8 = 27;
    pub(super) const EXTENSION_RESPONSE: u8 = 29;

    pub(super) const CONSTRAIN_LIFETIME: u8 = 1;
    pub(super) const CONSTRAIN_CONFIRM: u8 = 2;
    pub(super) const CONSTRAIN_EXTENSION: u8 = 255;

    pub(super) const RSA_SHA2_256: u32 = 2;
    pub(super) const RSA_SHA2_512: u32 = 4;
}

/// The largest message either side accepts, as OpenSSH's.
const MAX_FRAME_LEN: usize = 256 * 1024;

/// What binds an agent to one server connection (OpenSSH's
/// `session-bind@openssh.com`, `PROTOCOL.agent` §1): the server's host key,
/// the session identifier, and the server's signature over it.
#[derive(Debug, Clone)]
pub struct AgentSessionBinding {
    pub(crate) host_key: Vec<u8>,
    pub(crate) session_id: CryptoVec,
    pub(crate) signature: Vec<u8>,
}

impl AgentSessionBinding {
    /// The host key blob, or the host certificate's.
    #[must_use]
    pub fn host_key(&self) -> &[u8] {
        &self.host_key
    }

    /// The session identifier.
    #[must_use]
    pub const fn session_id(&self) -> &CryptoVec {
        &self.session_id
    }

    /// The server's signature over the first key exchange.
    #[must_use]
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }
}

/// A limit on how an agent may use a key (draft-ietf-sshm-ssh-agent
/// §3.2.7).
#[derive(Debug, PartialEq, Eq)]
pub enum Constraint {
    /// Forget the key after this many seconds.
    KeyLifetime {
        /// The lifetime.
        seconds: u32,
    },
    /// Confirm each use, such as with a dialog.
    Confirm,
    /// An extension constraint: `details` follow `name` as the extension
    /// defines them.
    Extensions {
        /// The extension name.
        name: Vec<u8>,
        /// Its encoded details.
        details: Vec<u8>,
    },
}

/// A key an agent holds, plain or certified.
#[derive(Debug, Clone)]
pub enum AgentIdentity {
    /// A plain key.
    PublicKey {
        /// The key.
        key: PublicKey,
        /// The agent's comment for it.
        comment: String,
    },
    /// An OpenSSH certificate.
    Certificate {
        /// The certificate.
        certificate: Certificate,
        /// The agent's comment for it.
        comment: String,
    },
}

impl From<PublicKey> for AgentIdentity {
    fn from(key: PublicKey) -> Self {
        Self::PublicKey {
            key,
            comment: String::new(),
        }
    }
}

impl From<Certificate> for AgentIdentity {
    fn from(certificate: Certificate) -> Self {
        Self::Certificate {
            certificate,
            comment: String::new(),
        }
    }
}

impl AgentIdentity {
    /// The key, or the certificate's key.
    #[must_use]
    pub const fn public_key(&self) -> Cow<'_, PublicKey> {
        match self {
            Self::PublicKey { key, .. } => Cow::Borrowed(key),
            Self::Certificate { certificate, .. } => Cow::Borrowed(certificate.public_key()),
        }
    }

    /// The agent's comment.
    #[must_use]
    pub fn comment(&self) -> &str {
        match self {
            Self::PublicKey { comment, .. } | Self::Certificate { comment, .. } => comment,
        }
    }

    /// The blob the agent knows the identity by.
    fn blob(&self) -> Vec<u8> {
        match self {
            Self::PublicKey { key, .. } => key.blob(),
            Self::Certificate { certificate, .. } => certificate.blob().to_vec(),
        }
    }
}
