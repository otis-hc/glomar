//! The SSH client: [`connect`] returns a [`Handle`] to authenticate and
//! open channels, while a [`Handler`] receives the server's events.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use crate::auth::{GssapiAuthenticator, GssapiStep, MethodSet, Signer};
use crate::keys::agent::{AgentIdentity, AgentSessionBinding};
use crate::keys::{Certificate, HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKey};
use crate::session::{GlobalReply, OpenKind};
use crate::wire::Reader;
use crate::{
    Channel, ChannelId, ChannelMsg, CryptoVec, Disconnect, Error, Limits, Preferred, SendError,
    SshId, hostkeys,
};
use auth::{AuthEvent, AuthRequest, AuthStep};

mod auth;
mod handler;
mod run;
mod session;

pub use crate::auth::AuthResult;
pub use crate::open::ChannelOpenHandle;
pub use handler::Handler;
pub use session::Session;

/// How long [`Handle::best_supported_rsa_hash`] waits for the server's
/// `server-sig-algs`.
const EXT_INFO_WAIT: Duration = Duration::from_secs(1);

/// Client configuration.
#[derive(Debug, Clone)]
pub struct Config {
    /// Our version string.
    pub client_id: SshId,
    /// When to rekey.
    pub limits: Limits,
    /// Our initial receive window per channel.
    pub window_size: u32,
    /// The largest channel packet we accept, at most 255 KiB.
    pub maximum_packet_size: u32,
    /// Messages buffered per channel for its reader.
    pub channel_buffer_size: usize,
    /// Algorithms in order of preference.
    pub preferred: Preferred,
    /// Disconnect after this long without traffic from the server.
    pub inactivity_timeout: Option<Duration>,
    /// Send a keepalive after this long without traffic from the server,
    /// once authenticated.
    pub keepalive_interval: Option<Duration>,
    /// Disconnect after this many unanswered keepalives; 0 for never.
    pub keepalive_max: usize,
    /// Set `TCP_NODELAY` on connections from [`connect`].
    pub nodelay: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            client_id: SshId::Standard(crate::DEFAULT_ID.into()),
            limits: Limits::default(),
            window_size: 2 * 1024 * 1024,
            maximum_packet_size: 32768,
            channel_buffer_size: 100,
            preferred: Preferred::default(),
            inactivity_timeout: None,
            keepalive_interval: None,
            keepalive_max: 3,
            nodelay: false,
        }
    }
}

/// A keyboard-interactive prompt (RFC 4256 §3.2).
#[derive(Debug, Clone)]
pub struct Prompt {
    /// The prompt.
    pub prompt: String,
    /// Whether the response may be shown as it's typed.
    pub echo: bool,
}

/// The server's answer to a keyboard-interactive step.
#[derive(Debug)]
pub enum KeyboardInteractiveAuthResponse {
    /// Authenticated.
    Success,
    /// Refused.
    Failure {
        /// The methods that can continue.
        remaining_methods: MethodSet,
        /// Whether this method succeeded but more are required.
        partial_success: bool,
    },
    /// Prompts to answer with
    /// [`Handle::authenticate_keyboard_interactive_respond`].
    InfoRequest {
        /// The name.
        name: String,
        /// The instructions.
        instructions: String,
        /// The prompts, possibly none.
        prompts: Vec<Prompt>,
    },
}

/// The server's `SSH_MSG_DISCONNECT`.
#[derive(Debug, Clone)]
pub struct RemoteDisconnectInfo {
    /// The reason.
    pub reason_code: Disconnect,
    /// The description.
    pub message: String,
    /// Its language tag.
    pub lang_tag: String,
}

/// Why the session ended.
#[derive(Debug)]
pub enum DisconnectReason<E: From<Error> + Send> {
    /// The server disconnected.
    ReceivedDisconnect(RemoteDisconnectInfo),
    /// An error ended the session.
    Error(E),
}

/// A message to the session task. Opaque: [`Channel`]s send them.
#[derive(Debug)]
pub struct Msg(pub(crate) run::Command);

impl From<(ChannelId, ChannelMsg)> for Msg {
    fn from((id, msg): (ChannelId, ChannelMsg)) -> Self {
        Self(run::Command::Channel(id, msg))
    }
}

/// A connected client session. Awaiting it waits for the session to end.
pub struct Handle<H: Handler> {
    sender: mpsc::Sender<Msg>,
    join: JoinHandle<Result<(), H::Error>>,
    binding: Option<AgentSessionBinding>,
}

impl<H: Handler> core::fmt::Debug for Handle<H> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Handle").finish_non_exhaustive()
    }
}

/// Connects to `addrs` over TCP and runs the key exchange.
///
/// # Errors
///
/// An I/O error, a key exchange failure, or the handler's rejection of the
/// host key.
pub async fn connect<H: Handler + Send + 'static, A: tokio::net::ToSocketAddrs>(
    config: Arc<Config>,
    addrs: A,
    handler: H,
) -> Result<Handle<H>, H::Error> {
    let socket = tokio::net::TcpStream::connect(addrs)
        .await
        .map_err(Error::from)?;
    if config.nodelay {
        socket.set_nodelay(true).map_err(Error::from)?;
    }
    connect_stream(config, socket, handler).await
}

/// Runs the key exchange over `stream` and starts the session.
///
/// # Errors
///
/// As [`connect`].
pub async fn connect_stream<H, R>(
    config: Arc<Config>,
    stream: R,
    handler: H,
) -> Result<Handle<H>, H::Error>
where
    H: Handler + Send + 'static,
    R: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (sender, receiver) = mpsc::channel(config.channel_buffer_size.max(1));
    let (ready_tx, ready_rx) = oneshot::channel();
    let join = tokio::spawn(run::run(
        config,
        stream,
        handler,
        sender.clone(),
        receiver,
        ready_tx,
    ));
    match ready_rx.await {
        Ok(binding) => Ok(Handle {
            sender,
            join,
            binding,
        }),
        Err(_) => match join.await {
            Ok(Err(e)) => Err(e),
            Ok(Ok(())) => Err(Error::Disconnect.into()),
            Err(e) => Err(Error::from(e).into()),
        },
    }
}

impl<H: Handler> Handle<H> {
    async fn call<T>(
        &self,
        make: impl FnOnce(oneshot::Sender<T>) -> run::Command,
    ) -> Result<T, Error> {
        let (tx, rx) = oneshot::channel();
        self.sender
            .send(Msg(make(tx)))
            .await
            .map_err(|_| Error::SendError)?;
        rx.await.map_err(|_| Error::RecvError)
    }

    /// Whether the session ended.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.sender.is_closed()
    }

    async fn send(&self, command: run::Command) -> Result<(), Error> {
        self.sender
            .send(Msg(command))
            .await
            .map_err(|_| Error::SendError)
    }

    async fn auth(&self, request: AuthRequest) -> Result<AuthEvent, Error> {
        self.call(|reply| run::Command::Auth(request, reply))
            .await?
    }

    async fn auth_step(&self, step: AuthStep) -> Result<AuthEvent, Error> {
        self.call(|reply| run::Command::AuthStep(step, reply))
            .await?
    }

    async fn global<T>(
        &self,
        name: &str,
        body: Vec<u8>,
        reply: impl FnOnce(oneshot::Sender<T>) -> GlobalReply,
    ) -> Result<T, Error> {
        let name = name.to_owned();
        self.call(|tx| run::Command::Global {
            name,
            body,
            reply: Some(reply(tx)),
        })
        .await
    }

    async fn open(&self, kind: OpenKind) -> Result<Channel<Msg>, Error> {
        self.call(|reply| run::Command::Open(kind, reply)).await?
    }

    /// Tries the `none` method.
    ///
    /// # Errors
    ///
    /// If the session ended.
    pub async fn authenticate_none<U: Into<String>>(
        &mut self,
        user: U,
    ) -> Result<AuthResult, Error> {
        let user = user.into();
        auth_result(self.auth(AuthRequest::None { user }).await?)
    }

    /// Authenticates with a password.
    ///
    /// # Errors
    ///
    /// If the session ended.
    pub async fn authenticate_password<U: Into<String>, P: Into<String>>(
        &mut self,
        user: U,
        password: P,
    ) -> Result<AuthResult, Error> {
        let (user, password) = (
            user.into(),
            glomar::zeroize::Zeroizing::new(password.into()),
        );
        auth_result(self.auth(AuthRequest::Password { user, password }).await?)
    }

    /// Authenticates with a private key.
    ///
    /// # Errors
    ///
    /// If the session ended or signing failed.
    pub async fn authenticate_publickey<U: Into<String>>(
        &mut self,
        user: U,
        key: PrivateKeyWithHashAlg,
    ) -> Result<AuthResult, Error> {
        let user = user.into();
        let request = AuthRequest::PublicKey {
            user,
            key,
            certificate: None,
        };
        auth_result(self.auth(request).await?)
    }

    /// Authenticates with an OpenSSH certificate for `key`. An RSA key
    /// signs with `rsa-sha2-256`.
    ///
    /// # Errors
    ///
    /// If the session ended or signing failed.
    pub async fn authenticate_openssh_cert<U: Into<String>>(
        &mut self,
        user: U,
        key: Arc<PrivateKey>,
        cert: Certificate,
    ) -> Result<AuthResult, Error> {
        let request = AuthRequest::PublicKey {
            user: user.into(),
            key: PrivateKeyWithHashAlg::new(key, None),
            certificate: Some(Box::new(cert)),
        };
        auth_result(self.auth(request).await?)
    }

    /// Authenticates with a key `signer` holds, such as an agent's
    /// ([`AgentClient`](crate::keys::agent::client::AgentClient)). The key
    /// is offered first, and signed for only if the server would accept
    /// it. RSA with `hash_alg` `None` signs with `rsa-sha2-256`, and a
    /// signature of another algorithm (such as SHA-1's `ssh-rsa`) is never
    /// sent: the attempt then fails as one the server never answered.
    ///
    /// # Errors
    ///
    /// The signer's error, which abandons the attempt; the handle stays
    /// usable.
    pub async fn authenticate_publickey_with<U: Into<String>, S: Signer>(
        &mut self,
        user: U,
        key: PublicKey,
        hash_alg: Option<HashAlg>,
        signer: &mut S,
    ) -> Result<AuthResult, S::Error> {
        let hash_alg = rsa_hash(key.algorithm().is_rsa(), hash_alg);
        let algorithm = key.algorithm().with_hash_alg(hash_alg);
        let request = AuthRequest::Probe {
            user: user.into(),
            algorithm: algorithm.as_str().to_owned(),
            blob: key.blob(),
        };
        let identity = AgentIdentity::from(key);
        self.signed(request, &identity, algorithm.as_str(), hash_alg, signer)
            .await
    }

    /// [`Self::authenticate_publickey_with`] for an OpenSSH certificate.
    ///
    /// # Errors
    ///
    /// As [`Self::authenticate_publickey_with`].
    pub async fn authenticate_certificate_with<U: Into<String>, S: Signer>(
        &mut self,
        user: U,
        cert: Certificate,
        hash_alg: Option<HashAlg>,
        signer: &mut S,
    ) -> Result<AuthResult, S::Error> {
        let hash_alg = rsa_hash(cert.algorithm().is_rsa(), hash_alg);
        let algorithm = cert.algorithm().with_hash_alg(hash_alg);
        let request = AuthRequest::Probe {
            user: user.into(),
            algorithm: algorithm.to_certificate_type(),
            blob: cert.blob().to_vec(),
        };
        let identity = AgentIdentity::from(cert);
        self.signed(request, &identity, algorithm.as_str(), hash_alg, signer)
            .await
    }

    async fn signed<S: Signer>(
        &self,
        request: AuthRequest,
        identity: &AgentIdentity,
        algorithm: &str,
        hash_alg: Option<HashAlg>,
        signer: &mut S,
    ) -> Result<AuthResult, S::Error> {
        let mut event = self.auth(request).await;
        loop {
            event = match event {
                Ok(AuthEvent::Done(result)) => return Ok(result),
                Ok(AuthEvent::Sign(to_sign)) => {
                    let output = signer
                        .auth_sign(identity, hash_alg, to_sign.clone())
                        .await?;
                    let Some(blob) = signature_blob(&output, &to_sign, algorithm) else {
                        return Ok(unanswered());
                    };
                    self.auth_step(AuthStep::Signature(blob)).await
                }
                Err(Error::SendError) => return Err(SendError {}.into()),
                _ => return Ok(unanswered()),
            };
        }
    }

    /// Starts keyboard-interactive authentication (RFC 4256), asking for
    /// `submethods` if given.
    ///
    /// # Errors
    ///
    /// If the session ended.
    pub async fn authenticate_keyboard_interactive_start<
        U: Into<String>,
        S: Into<Option<String>>,
    >(
        &mut self,
        user: U,
        submethods: S,
    ) -> Result<KeyboardInteractiveAuthResponse, Error> {
        let request = AuthRequest::KeyboardInteractive {
            user: user.into(),
            submethods: submethods.into().unwrap_or_default(),
        };
        keyboard_response(self.auth(request).await?)
    }

    /// Answers the prompts of the last
    /// [`KeyboardInteractiveAuthResponse::InfoRequest`], in order.
    ///
    /// # Errors
    ///
    /// [`Error::Inconsistent`] without a keyboard-interactive attempt in
    /// progress, or if the session ended.
    pub async fn authenticate_keyboard_interactive_respond(
        &mut self,
        responses: Vec<String>,
    ) -> Result<KeyboardInteractiveAuthResponse, Error> {
        let responses = responses
            .into_iter()
            .map(glomar::zeroize::Zeroizing::new)
            .collect();
        keyboard_response(self.auth_step(AuthStep::Responses(responses)).await?)
    }

    /// Authenticates with `gssapi-with-mic` (RFC 4462), offering the DER
    /// OIDs in `mechanism_oids`; `authenticator` runs the mechanism.
    ///
    /// # Errors
    ///
    /// The authenticator's error, which abandons the attempt.
    pub async fn authenticate_gssapi_with_mic<U: Into<String>, G: GssapiAuthenticator>(
        &mut self,
        user: U,
        mechanism_oids: Vec<Vec<u8>>,
        authenticator: &mut G,
    ) -> Result<AuthResult, G::Error> {
        let request = AuthRequest::Gssapi {
            user: user.into(),
            mechanisms: mechanism_oids,
        };
        let mut event = self.auth(request).await;
        loop {
            let step = match event {
                Ok(AuthEvent::Done(result)) => return Ok(result),
                Ok(AuthEvent::GssapiResponse {
                    mechanism,
                    mic_data,
                }) => {
                    authenticator
                        .gssapi_step(Some(mechanism), None, mic_data)
                        .await?
                }
                Ok(AuthEvent::GssapiToken { token, mic_data }) => {
                    authenticator
                        .gssapi_step(None, Some(token), mic_data)
                        .await?
                }
                Ok(AuthEvent::GssapiError(error)) => {
                    authenticator.gssapi_error(error).await;
                    event = self.auth_step(AuthStep::Wait).await;
                    continue;
                }
                Err(Error::SendError) => return Err(SendError {}.into()),
                _ => return Ok(unanswered()),
            };
            let step = match step {
                GssapiStep::Continue { token } => AuthStep::GssapiToken(token),
                GssapiStep::Complete { token, mic } => AuthStep::GssapiDone { token, mic },
            };
            event = self.auth_step(step).await;
        }
    }

    /// What binds an agent to this session, for
    /// [`AgentClient::bind_session`](crate::keys::agent::client::AgentClient::bind_session):
    /// OpenSSH's `session-bind@openssh.com`.
    #[must_use]
    pub const fn agent_session_binding(&self) -> Option<&AgentSessionBinding> {
        self.binding.as_ref()
    }

    /// The best RSA signature hash the server announced: `Some(Some(_))`
    /// for `rsa-sha2-512` or `rsa-sha2-256`, `Some(None)` if it announced
    /// neither, and `None` if it sent no `server-sig-algs` within a second.
    ///
    /// # Errors
    ///
    /// If the session ended.
    pub async fn best_supported_rsa_hash(&self) -> Result<Option<Option<HashAlg>>, Error> {
        let algs = tokio::time::timeout(EXT_INFO_WAIT, self.call(run::Command::BestRsaHash))
            .await
            .unwrap_or(Ok(None))?;
        Ok(algs.map(|algs| {
            let has = |name: &str| algs.iter().any(|a| a == name);
            if has("rsa-sha2-512") {
                Some(HashAlg::Sha512)
            } else if has("rsa-sha2-256") {
                Some(HashAlg::Sha256)
            } else {
                None
            }
        }))
    }

    /// Opens a session channel.
    ///
    /// # Errors
    ///
    /// [`Error::ChannelOpenFailure`] if the server refused, or if the
    /// session ended.
    pub async fn channel_open_session(&self) -> Result<Channel<Msg>, Error> {
        self.open(OpenKind::Session).await
    }

    /// Opens an X11 channel, for a connection to the local X server.
    ///
    /// # Errors
    ///
    /// As [`Self::channel_open_session`].
    pub async fn channel_open_x11<A: Into<String>>(
        &self,
        originator_address: A,
        originator_port: u32,
    ) -> Result<Channel<Msg>, Error> {
        self.open(OpenKind::X11 {
            originator: originator_address.into(),
            originator_port,
        })
        .await
    }

    /// Opens a channel to `host_to_connect:port_to_connect` through the
    /// server (`direct-tcpip`).
    ///
    /// # Errors
    ///
    /// As [`Self::channel_open_session`].
    pub async fn channel_open_direct_tcpip<A: Into<String>, B: Into<String>>(
        &self,
        host_to_connect: A,
        port_to_connect: u32,
        originator_address: B,
        originator_port: u32,
    ) -> Result<Channel<Msg>, Error> {
        self.open(OpenKind::DirectTcpip {
            host: host_to_connect.into(),
            port: port_to_connect,
            originator: originator_address.into(),
            originator_port,
        })
        .await
    }

    /// Opens a channel to a Unix socket through the server.
    ///
    /// # Errors
    ///
    /// As [`Self::channel_open_session`].
    pub async fn channel_open_direct_streamlocal<S: Into<String>>(
        &self,
        socket_path: S,
    ) -> Result<Channel<Msg>, Error> {
        self.open(OpenKind::DirectStreamlocal(socket_path.into()))
            .await
    }

    /// Asks the server to forward connections to `address:port`; the
    /// port it bound when `port` is 0.
    ///
    /// # Errors
    ///
    /// [`Error::RequestDenied`] if the server refused, or if the session
    /// ended.
    pub async fn tcpip_forward<A: Into<String>>(
        &self,
        address: A,
        port: u32,
    ) -> Result<u32, Error> {
        let body = forward_body(&address.into(), port);
        self.global("tcpip-forward", body, |tx| GlobalReply::Forward(tx, port))
            .await?
            .ok_or(Error::RequestDenied)
    }

    /// Stops a forwarding from [`Self::tcpip_forward`].
    ///
    /// # Errors
    ///
    /// As [`Self::tcpip_forward`].
    pub async fn cancel_tcpip_forward<A: Into<String>>(
        &self,
        address: A,
        port: u32,
    ) -> Result<(), Error> {
        let body = forward_body(&address.into(), port);
        denied(
            self.global("cancel-tcpip-forward", body, GlobalReply::Done)
                .await?,
        )
    }

    /// Asks the server to forward connections to the Unix socket
    /// `socket_path` on its side (OpenSSH's `streamlocal-forward`).
    ///
    /// # Errors
    ///
    /// As [`Self::tcpip_forward`].
    pub async fn streamlocal_forward<A: Into<String>>(&self, socket_path: A) -> Result<(), Error> {
        let body = path_body(&socket_path.into());
        let name = "streamlocal-forward@openssh.com";
        denied(self.global(name, body, GlobalReply::Done).await?)
    }

    /// Stops a forwarding from [`Self::streamlocal_forward`].
    ///
    /// # Errors
    ///
    /// As [`Self::tcpip_forward`].
    pub async fn cancel_streamlocal_forward<A: Into<String>>(
        &self,
        socket_path: A,
    ) -> Result<(), Error> {
        let body = path_body(&socket_path.into());
        let name = "cancel-streamlocal-forward@openssh.com";
        denied(self.global(name, body, GlobalReply::Done).await?)
    }

    /// Sends a global request `name` with request-specific `data`. With
    /// `want_reply`, waits for the reply: its data on success.
    ///
    /// # Errors
    ///
    /// [`Error::RequestDenied`] if the server refused, or if the session
    /// ended.
    pub async fn send_global_request<A: Into<String>>(
        &self,
        name: A,
        data: &[u8],
        want_reply: bool,
    ) -> Result<Option<CryptoVec>, Error> {
        let (name, body) = (name.into(), data.to_vec());
        if !want_reply {
            self.send(run::Command::Global {
                name,
                body,
                reply: None,
            })
            .await?;
            return Ok(None);
        }
        let data = self.global(&name, body, GlobalReply::Data).await?;
        data.map(Some).ok_or(Error::RequestDenied)
    }

    /// Asks the server to prove it holds the private halves of `keys`,
    /// which it announced with OpenSSH's `hostkeys-00@openssh.com` (see
    /// [`Handler::openssh_ext_host_keys_announced`]). RSA proofs signed
    /// with SHA-1 fail, as `sshd` makes when the key exchange used another
    /// key type, and so do `ssh-dss` proofs: leave such keys out.
    ///
    /// # Errors
    ///
    /// [`Error::RequestDenied`] if the server refused,
    /// [`Error::WrongServerSig`] for a bad proof, or if the session ended.
    pub async fn hostkeys_prove(&self, keys: Vec<PublicKey>) -> Result<(), Error> {
        if keys.is_empty() {
            return Ok(());
        }
        let body = hostkeys::blobs(&keys);
        self.global(hostkeys::PROVE, body, |tx| {
            GlobalReply::HostkeysProve(keys, tx)
        })
        .await?
    }

    /// Sends a keepalive and waits for the server's answer.
    ///
    /// # Errors
    ///
    /// If the session ended.
    pub async fn send_ping(&self) -> Result<(), Error> {
        let name = "keepalive@openssh.com";
        self.global(name, Vec::new(), GlobalReply::Ping).await
    }

    /// Tells the server no more session channels will open (OpenSSH's
    /// `no-more-sessions@openssh.com`).
    ///
    /// # Errors
    ///
    /// If the session ended.
    pub async fn no_more_sessions(&self, want_reply: bool) -> Result<(), Error> {
        self.send(run::Command::Global {
            name: "no-more-sessions@openssh.com".into(),
            body: Vec::new(),
            reply: want_reply.then_some(GlobalReply::Ignore),
        })
        .await
    }

    /// Disconnects. Like writes it waits while the session is busy, as with
    /// a server that doesn't read; dropping every handle and channel ends
    /// the session regardless.
    ///
    /// # Errors
    ///
    /// If the session already ended.
    pub async fn disconnect(
        &self,
        reason: Disconnect,
        description: &str,
        language_tag: &str,
    ) -> Result<(), Error> {
        let (description, language) = (description.to_owned(), language_tag.to_owned());
        self.send(run::Command::Disconnect(reason, description, language))
            .await
    }

    /// Sends data on a channel, as its window allows.
    ///
    /// # Errors
    ///
    /// The data back if the session ended.
    pub async fn data(&self, id: ChannelId, data: impl Into<Bytes>) -> Result<(), Bytes> {
        let data = data.into();
        self.sender
            .send(Msg(run::Command::Data(id, None, data)))
            .await
            .map_err(|e| match e.0.0 {
                run::Command::Data(_, _, data) => data,
                _ => Bytes::new(),
            })
    }

    /// Starts a key exchange now; before authentication it does nothing,
    /// as servers such as this crate's refuse one then.
    ///
    /// # Errors
    ///
    /// If the session ended.
    pub async fn rekey_soon(&self) -> Result<(), Error> {
        self.send(run::Command::Rekey).await
    }

    /// Sends OpenSSH's `keepalive@openssh.com` global request.
    ///
    /// # Errors
    ///
    /// If the session ended.
    pub async fn send_keepalive(&self, want_reply: bool) -> Result<(), Error> {
        self.send(run::Command::Global {
            name: "keepalive@openssh.com".into(),
            body: Vec::new(),
            reply: want_reply.then_some(GlobalReply::Ignore),
        })
        .await
    }
}

/// RSA's signature hash, `rsa-sha2-256` by default; `None` for others.
fn rsa_hash(rsa: bool, hash_alg: Option<HashAlg>) -> Option<HashAlg> {
    rsa.then(|| hash_alg.unwrap_or_default())
}

const fn denied(accepted: bool) -> Result<(), Error> {
    if accepted {
        Ok(())
    } else {
        Err(Error::RequestDenied)
    }
}

pub(crate) fn forward_body(address: &str, port: u32) -> Vec<u8> {
    use crate::wire::Writer as _;
    let mut body = Vec::new();
    body.put_string(address);
    body.put_u32(port);
    body
}

pub(crate) fn path_body(path: &str) -> Vec<u8> {
    use crate::wire::Writer as _;
    let mut body = Vec::new();
    body.put_string(path);
    body
}

impl<H: Handler> Future for Handle<H> {
    type Output = Result<(), H::Error>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.join).poll(cx).map(|r| match r {
            Ok(r) => r,
            Err(e) => Err(Error::from(e).into()),
        })
    }
}

/// What an attempt that never got an answer returns, as in russh.
const fn unanswered() -> AuthResult {
    AuthResult::Failure {
        remaining_methods: MethodSet::empty(),
        partial_success: false,
    }
}

fn auth_result(event: AuthEvent) -> Result<AuthResult, Error> {
    match event {
        AuthEvent::Done(result) => Ok(result),
        _ => Err(Error::Inconsistent),
    }
}

fn keyboard_response(event: AuthEvent) -> Result<KeyboardInteractiveAuthResponse, Error> {
    Ok(match event {
        AuthEvent::Done(AuthResult::Success) => KeyboardInteractiveAuthResponse::Success,
        AuthEvent::Done(AuthResult::Failure {
            remaining_methods,
            partial_success,
        }) => KeyboardInteractiveAuthResponse::Failure {
            remaining_methods,
            partial_success,
        },
        AuthEvent::Info {
            name,
            instructions,
            prompts,
        } => KeyboardInteractiveAuthResponse::InfoRequest {
            name,
            instructions,
            prompts,
        },
        _ => return Err(Error::Inconsistent),
    })
}

/// The SSH signature blob from a [`Signer`]'s output: `to_sign`, then the
/// blob as a `string`, with the signature algorithm `algorithm`.
fn signature_blob(signed: &[u8], to_sign: &[u8], algorithm: &str) -> Option<Vec<u8>> {
    let mut r = Reader::new(signed.strip_prefix(to_sign)?);
    let blob = r.string().ok()?;
    r.finish().ok()?;
    let name = Reader::new(blob).string().ok()?;
    (name == algorithm.as_bytes()).then(|| blob.to_vec())
}
