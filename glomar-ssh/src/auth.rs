//! User authentication methods (RFC 4252).

use std::fmt;
use std::future::Future;
use std::str::FromStr;

use crate::SendError;
use crate::keys::HashAlg;
use crate::keys::agent::AgentIdentity;

/// An authentication method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MethodKind {
    /// `none`.
    None,
    /// `password`.
    Password,
    /// `publickey`.
    PublicKey,
    /// `hostbased`: not supported.
    HostBased,
    /// `keyboard-interactive` (RFC 4256).
    KeyboardInteractive,
    /// `gssapi-with-mic` (RFC 4462): clients only.
    GssapiWithMic,
}

impl MethodKind {
    /// The method's name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Password => "password",
            Self::PublicKey => "publickey",
            Self::HostBased => "hostbased",
            Self::KeyboardInteractive => "keyboard-interactive",
            Self::GssapiWithMic => "gssapi-with-mic",
        }
    }
}

impl From<&MethodKind> for &'static str {
    fn from(value: &MethodKind) -> Self {
        value.as_str()
    }
}

impl From<&MethodKind> for String {
    fn from(value: &MethodKind) -> Self {
        value.as_str().to_owned()
    }
}

impl fmt::Display for MethodKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for MethodKind {
    type Err = ();

    fn from_str(b: &str) -> Result<Self, ()> {
        Ok(match b {
            "none" => Self::None,
            "password" => Self::Password,
            "publickey" => Self::PublicKey,
            "hostbased" => Self::HostBased,
            "keyboard-interactive" => Self::KeyboardInteractive,
            "gssapi-with-mic" => Self::GssapiWithMic,
            _ => return Err(()),
        })
    }
}

/// An ordered set of authentication methods.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MethodSet(Vec<MethodKind>);

impl core::ops::Deref for MethodSet {
    type Target = [MethodKind];

    fn deref(&self) -> &[MethodKind] {
        &self.0
    }
}

impl From<&[MethodKind]> for MethodSet {
    fn from(value: &[MethodKind]) -> Self {
        let mut set = Self::empty();
        for &m in value {
            set.push(m);
        }
        set
    }
}

impl MethodSet {
    /// No methods.
    #[must_use]
    pub const fn empty() -> Self {
        Self(Vec::new())
    }

    /// Every method a client here can use.
    #[must_use]
    pub fn client_supported() -> Self {
        Self::from(
            &[
                MethodKind::None,
                MethodKind::Password,
                MethodKind::PublicKey,
                MethodKind::KeyboardInteractive,
                MethodKind::GssapiWithMic,
            ][..],
        )
    }

    /// Every method a server here can check.
    #[must_use]
    pub fn server_supported() -> Self {
        Self::from(
            &[
                MethodKind::None,
                MethodKind::Password,
                MethodKind::PublicKey,
                MethodKind::KeyboardInteractive,
            ][..],
        )
    }

    /// Removes `method`.
    pub fn remove(&mut self, method: MethodKind) {
        self.0.retain(|&m| m != method);
    }

    /// Adds `method` at the end, unless present.
    pub fn push(&mut self, method: MethodKind) {
        if !self.0.contains(&method) {
            self.0.push(method);
        }
    }

    pub(crate) fn from_names(names: &[&str]) -> Self {
        let mut set = Self::empty();
        names
            .iter()
            .filter_map(|n| n.parse().ok())
            .for_each(|m| set.push(m));
        set
    }

    pub(crate) fn names(&self) -> Vec<&'static str> {
        self.0.iter().map(|m| m.as_str()).collect()
    }
}

/// The outcome of an authentication attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthResult {
    /// Authenticated.
    Success,
    /// Refused.
    Failure {
        /// The methods that can continue.
        remaining_methods: MethodSet,
        /// Whether this method succeeded but more are required.
        partial_success: bool,
    },
}

impl AuthResult {
    /// Whether authentication succeeded.
    #[must_use]
    pub const fn success(&self) -> bool {
        matches!(self, Self::Success)
    }
}

/// Signs public key authentication requests for a key held elsewhere, such
/// as by an agent; see `client::Handle::authenticate_publickey_with`.
pub trait Signer: Sized {
    /// The signer's error.
    type Error: From<SendError>;

    /// Signs `to_sign` (RFC 4252 §7's session identifier and request) with
    /// `key`, returning `to_sign` followed by the SSH signature blob as a
    /// `string`, as an agent's [`sign_request`] does. RSA keys sign with
    /// `hash_alg`.
    ///
    /// [`sign_request`]: crate::keys::agent::client::AgentClient::sign_request
    fn auth_sign(
        &mut self,
        key: &AgentIdentity,
        hash_alg: Option<HashAlg>,
        to_sign: Vec<u8>,
    ) -> impl Future<Output = Result<Vec<u8>, Self::Error>> + Send;
}

/// One step of a GSS-API security context, from a [`GssapiAuthenticator`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GssapiStep {
    /// The context isn't established yet: `token` goes to the server, which
    /// answers with its next token.
    Continue {
        /// The output token.
        token: Vec<u8>,
    },
    /// The context is established. `token` is the last output token, if
    /// any, and `mic` the MIC over the step's `mic_data`, which every
    /// context with integrity protection must give (RFC 4462 §3.5); `None`
    /// sends `SSH_MSG_USERAUTH_GSSAPI_EXCHANGE_COMPLETE` instead.
    Complete {
        /// The last output token.
        token: Option<Vec<u8>>,
        /// The MIC.
        mic: Option<Vec<u8>>,
    },
}

/// A GSS-API error the server reported. The server follows it with a
/// failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GssapiError {
    /// `SSH_MSG_USERAUTH_GSSAPI_ERROR` (RFC 4462 §3.8).
    Status {
        /// The major status.
        major_status: u32,
        /// The minor status.
        minor_status: u32,
        /// The message.
        message: String,
    },
    /// `SSH_MSG_USERAUTH_GSSAPI_ERRTOK` (RFC 4462 §3.10), for
    /// `GSS_Init_sec_context()`.
    ErrorToken(Vec<u8>),
}

/// The GSS-API mechanism behind `gssapi-with-mic` authentication (RFC
/// 4462 §3), such as a Kerberos library: glomar-ssh carries its tokens.
pub trait GssapiAuthenticator: Sized {
    /// The authenticator's error.
    type Error: From<SendError>;

    /// Advances the security context. `selected_mechanism` is the DER OID
    /// the server picked, on the first step only: it must be one offered
    /// (RFC 4462 §3.3). `input_token` is the server's token, if any, and
    /// `mic_data` what the MIC covers once the context is established.
    fn gssapi_step(
        &mut self,
        selected_mechanism: Option<Vec<u8>>,
        input_token: Option<Vec<u8>>,
        mic_data: Vec<u8>,
    ) -> impl Future<Output = Result<GssapiStep, Self::Error>> + Send;

    /// The server reported an error. Ignored by default.
    fn gssapi_error(&mut self, error: GssapiError) -> impl Future<Output = ()> + Send {
        drop(error);
        async {}
    }
}

/// Why signing through an agent failed.
#[derive(Debug)]
pub enum AgentAuthError {
    /// The session ended.
    Send(SendError),
    /// The agent failed.
    Key(crate::keys::Error),
}

impl fmt::Display for AgentAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Send(e) => e.fmt(f),
            Self::Key(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for AgentAuthError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Send(e) => Some(e),
            Self::Key(e) => Some(e),
        }
    }
}

impl From<SendError> for AgentAuthError {
    fn from(e: SendError) -> Self {
        Self::Send(e)
    }
}

impl From<crate::keys::Error> for AgentAuthError {
    fn from(e: crate::keys::Error) -> Self {
        Self::Key(e)
    }
}

impl<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Signer
    for crate::keys::agent::client::AgentClient<S>
{
    type Error = AgentAuthError;

    async fn auth_sign(
        &mut self,
        key: &AgentIdentity,
        hash_alg: Option<HashAlg>,
        to_sign: Vec<u8>,
    ) -> Result<Vec<u8>, Self::Error> {
        Ok(self.sign_request(key, hash_alg, to_sign).await?)
    }
}
