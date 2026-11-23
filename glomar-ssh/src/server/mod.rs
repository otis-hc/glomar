//! The SSH server: [`run_stream`] serves one connection, and a [`Server`]
//! accepts many; a [`Handler`] decides on authentication and requests.

use std::borrow::Cow;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, ToSocketAddrs};
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio::task::JoinHandle;

use crate::auth::MethodSet;
use crate::io::{Either, first};
use crate::keys::{Algorithm, Certificate, PrivateKey, PublicKey};
use crate::session::{GlobalReply, OpenKind};
use crate::{Channel, ChannelId, ChannelMsg, Disconnect, Error, Limits, Preferred, Sig, SshId};

mod auth;
mod handler;
mod run;
mod session;

pub use crate::open::ChannelOpenHandle;
pub use handler::Handler;
pub use session::Session;

/// The pause after a failed accept, which otherwise fails again at once
/// while out of file descriptors.
const ACCEPT_RETRY: Duration = Duration::from_millis(100);

/// How long a session has to end at shutdown, before it's aborted.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(10);

/// Server configuration.
#[derive(Debug, Clone)]
pub struct Config {
    /// Our version string.
    pub server_id: SshId,
    /// Authentication methods offered.
    pub methods: MethodSet,
    /// Delay before each rejection, against password guessing.
    pub auth_rejection_time: Duration,
    /// Delay before the first rejection, when it's a `none` probe;
    /// [`Self::auth_rejection_time`] if `None`.
    pub auth_rejection_time_initial: Option<Duration>,
    /// Host keys.
    pub keys: Vec<PrivateKey>,
    /// Host certificates (OpenSSH's `PROTOCOL.certkeys`), each offered,
    /// ahead of plain keys, when [`Self::keys`] holds its key.
    pub certificates: Vec<Certificate>,
    /// When to rekey.
    pub limits: Limits,
    /// Our initial receive window per channel.
    pub window_size: u32,
    /// The largest channel packet we accept, at most 255 KiB.
    pub maximum_packet_size: u32,
    /// Messages buffered per channel for its reader.
    pub channel_buffer_size: usize,
    /// Commands buffered for the session task.
    pub event_buffer_size: usize,
    /// Algorithms in order of preference.
    pub preferred: Preferred,
    /// Failed authentications before the next attempt disconnects; 0 for
    /// no limit. A partial success isn't a failure. Either way, the 1025th
    /// request disconnects.
    pub max_auth_attempts: usize,
    /// Disconnect after this long without traffic from the client.
    pub inactivity_timeout: Option<Duration>,
    /// Send a keepalive after this long without traffic from the client,
    /// once authenticated.
    pub keepalive_interval: Option<Duration>,
    /// Disconnect after this many unanswered keepalives; 0 for never.
    pub keepalive_max: usize,
    /// Disconnect a client still unauthenticated after this long, as
    /// OpenSSH's `LoginGraceTime`. Not in russh.
    pub login_grace_time: Option<Duration>,
    /// Set `TCP_NODELAY` on accepted connections.
    pub nodelay: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            server_id: SshId::Standard(crate::DEFAULT_ID.into()),
            methods: MethodSet::server_supported(),
            auth_rejection_time: Duration::from_secs(1),
            auth_rejection_time_initial: None,
            keys: Vec::new(),
            certificates: Vec::new(),
            limits: Limits::default(),
            window_size: 2 * 1024 * 1024,
            maximum_packet_size: 32768,
            channel_buffer_size: 100,
            event_buffer_size: 10,
            preferred: Preferred::default(),
            max_auth_attempts: 10,
            inactivity_timeout: Some(Duration::from_secs(600)),
            keepalive_interval: None,
            keepalive_max: 3,
            login_grace_time: Some(Duration::from_secs(120)),
            nodelay: false,
        }
    }
}

/// A [`Handler`]'s verdict on an authentication attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Auth {
    /// Refused.
    Reject {
        /// The methods to offer next; [`Config::methods`] if `None`.
        proceed_with_methods: Option<MethodSet>,
        /// Whether this method succeeded but more are required.
        partial_success: bool,
    },
    /// Accepted.
    Accept,
    /// Refused without delay: the method isn't supported.
    UnsupportedMethod,
    /// Keyboard-interactive prompts for the client to answer, which come
    /// back to [`Handler::auth_keyboard_interactive`]. From other methods,
    /// a rejection.
    Partial {
        /// The name.
        name: Cow<'static, str>,
        /// The instructions.
        instructions: Cow<'static, str>,
        /// The prompts, and whether each echoes.
        prompts: Cow<'static, [(Cow<'static, str>, bool)]>,
    },
}

impl Auth {
    /// A plain rejection.
    #[must_use]
    pub const fn reject() -> Self {
        Self::Reject {
            proceed_with_methods: None,
            partial_success: false,
        }
    }
}

/// A public key offered without a signature yet.
#[derive(Debug, Clone, Copy)]
pub struct PublicKeyOffer<'a> {
    /// The key.
    pub public_key: &'a PublicKey,
    /// The signature algorithm it would sign with.
    pub algorithm: &'a Algorithm,
}

/// A public key whose signature over the session verified.
#[derive(Debug, Clone, Copy)]
pub struct VerifiedPublicKey<'a> {
    /// The key.
    pub public_key: &'a PublicKey,
    /// The signature algorithm.
    pub algorithm: &'a Algorithm,
}

/// The client's answers to keyboard-interactive prompts, in order.
pub struct Response<'a>(&'a mut (dyn Iterator<Item = Option<Bytes>> + Send));

impl core::fmt::Debug for Response<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Response")
    }
}

impl Iterator for Response<'_> {
    type Item = Bytes;

    fn next(&mut self) -> Option<Bytes> {
        self.0.next().flatten()
    }
}

/// Creates a [`Handler`] per connection.
pub trait Server {
    /// The handler type.
    type Handler: Handler + Send + 'static;

    /// A handler for a new client.
    fn new_client(&mut self, peer_addr: Option<SocketAddr>) -> Self::Handler;

    /// A session ended with an error.
    fn handle_session_error(&mut self, error: <Self::Handler as Handler>::Error) {
        drop(error);
    }

    /// Serves every connection to `socket` until
    /// [`RunningServerHandle::shutdown`] or dropping the returned
    /// [`RunningServer`] disconnects every session. Each then has 10
    /// seconds to end before it's aborted. Failed accepts, as when out of
    /// file descriptors, are retried after 100 ms rather than returned, so
    /// that a connection flood can't stop the server; russh returns them.
    fn run_on_socket(
        &mut self,
        config: Arc<Config>,
        socket: &TcpListener,
    ) -> RunningServer<impl Future<Output = std::io::Result<()>> + Unpin + Send>
    where
        Self: Send,
    {
        // Two, so that dropping the server after a shutdown keeps its reason.
        let (shutdown_tx, _) = broadcast::channel(2);
        let shutdown = shutdown_tx.clone();
        let inner = Box::pin(async move {
            let mut shutdown_rx = shutdown.subscribe();
            let (errors_tx, mut errors_rx) = mpsc::unbounded_channel();
            loop {
                let event = first(shutdown_rx.recv(), first(errors_rx.recv(), socket.accept()));
                let (stream, peer) = match event.await {
                    Either::Left(_) => return Ok(()),
                    Either::Right(Either::Left(error)) => {
                        if let Some(error) = error {
                            self.handle_session_error(error);
                        }
                        continue;
                    }
                    Either::Right(Either::Right(Ok(accepted))) => accepted,
                    // Out of descriptors (a connection flood) or a client
                    // gone before accept: it passes, the server stays.
                    Either::Right(Either::Right(Err(_))) => {
                        let pause = tokio::time::sleep(ACCEPT_RETRY);
                        if let Either::Left(_) = first(shutdown_rx.recv(), pause).await {
                            return Ok(());
                        }
                        continue;
                    }
                };
                if config.nodelay {
                    // Fails only for a connection already reset.
                    drop(stream.set_nodelay(true));
                }
                let handler = self.new_client(Some(peer));
                let (config, errors_tx) = (config.clone(), errors_tx.clone());
                let mut session_shutdown = shutdown.subscribe();
                tokio::spawn(async move {
                    let mut session = match run_stream(config, stream, handler).await {
                        Ok(session) => session,
                        Err(e) => {
                            drop(errors_tx.send(e));
                            return;
                        }
                    };
                    let outcome = match first(session_shutdown.recv(), &mut session).await {
                        Either::Left(reason) => session.shut_down(reason.unwrap_or_default()).await,
                        Either::Right(outcome) => outcome,
                    };
                    if let Err(e) = outcome {
                        drop(errors_tx.send(e));
                    }
                });
            }
        });
        RunningServer { inner, shutdown_tx }
    }

    /// Binds `addrs` and serves every connection.
    fn run_on_address<A: ToSocketAddrs + Send>(
        &mut self,
        config: Arc<Config>,
        addrs: A,
    ) -> impl Future<Output = std::io::Result<()>> + Send
    where
        Self: Send,
    {
        async move {
            let socket = TcpListener::bind(addrs).await?;
            self.run_on_socket(config, &socket).await
        }
    }
}

/// Shuts down a [`RunningServer`].
#[derive(Debug, Clone)]
pub struct RunningServerHandle {
    shutdown_tx: broadcast::Sender<String>,
}

impl RunningServerHandle {
    /// Stops accepting and disconnects every session with `reason`. Returns
    /// at once; the [`RunningServer`] finishes when accepting has stopped.
    pub fn shutdown(&self, reason: String) {
        drop(self.shutdown_tx.send(reason));
    }
}

/// [`Server::run_on_socket`]'s accept loop. Awaiting it serves until
/// [`RunningServerHandle::shutdown`].
pub struct RunningServer<F: Future<Output = std::io::Result<()>> + Unpin + Send> {
    inner: F,
    shutdown_tx: broadcast::Sender<String>,
}

impl<F: Future<Output = std::io::Result<()>> + Unpin + Send> core::fmt::Debug for RunningServer<F> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RunningServer").finish_non_exhaustive()
    }
}

impl<F: Future<Output = std::io::Result<()>> + Unpin + Send> RunningServer<F> {
    /// A handle to shut the server down.
    #[must_use]
    pub fn handle(&self) -> RunningServerHandle {
        RunningServerHandle {
            shutdown_tx: self.shutdown_tx.clone(),
        }
    }
}

impl<F: Future<Output = std::io::Result<()>> + Unpin + Send> Future for RunningServer<F> {
    type Output = std::io::Result<()>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.inner).poll(cx)
    }
}

impl<F: Future<Output = std::io::Result<()>> + Unpin + Send> Drop for RunningServer<F> {
    fn drop(&mut self) {
        drop(self.shutdown_tx.send(String::new()));
    }
}

/// A message to the session task. Opaque: [`Channel`]s and [`Handle`]s
/// send them.
#[derive(Debug)]
pub struct Msg(pub(crate) run::Command);

impl From<(ChannelId, ChannelMsg)> for Msg {
    fn from((id, msg): (ChannelId, ChannelMsg)) -> Self {
        Self(run::Command::Channel(id, msg))
    }
}

/// Sends to a running session from outside its handler. Its methods
/// return `Result<_, ()>` as russh's do.
#[derive(Debug, Clone)]
pub struct Handle {
    sender: mpsc::Sender<Msg>,
}

impl Handle {
    async fn send(&self, msg: ChannelMsg, id: ChannelId) -> Result<(), ()> {
        self.sender.send(Msg::from((id, msg))).await.map_err(|_| ())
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

    /// Sends extended data on a channel.
    ///
    /// # Errors
    ///
    /// The data back if the session ended.
    pub async fn extended_data(
        &self,
        id: ChannelId,
        ext: u32,
        data: impl Into<Bytes>,
    ) -> Result<(), Bytes> {
        let data = data.into();
        self.sender
            .send(Msg(run::Command::Data(id, Some(ext), data)))
            .await
            .map_err(|e| match e.0.0 {
                run::Command::Data(_, _, data) => data,
                _ => Bytes::new(),
            })
    }

    /// Sends EOF on a channel.
    ///
    /// # Errors
    ///
    /// If the session ended.
    #[allow(clippy::result_unit_err, reason = "russh's signature")]
    pub async fn eof(&self, id: ChannelId) -> Result<(), ()> {
        self.send(ChannelMsg::Eof, id).await
    }

    /// Closes a channel.
    ///
    /// # Errors
    ///
    /// If the session ended.
    #[allow(clippy::result_unit_err, reason = "russh's signature")]
    pub async fn close(&self, id: ChannelId) -> Result<(), ()> {
        self.send(ChannelMsg::Close, id).await
    }

    /// Replies success to a channel request.
    ///
    /// # Errors
    ///
    /// If the session ended.
    #[allow(clippy::result_unit_err, reason = "russh's signature")]
    pub async fn channel_success(&self, id: ChannelId) -> Result<(), ()> {
        self.sender
            .send(Msg(run::Command::Reply(id, true)))
            .await
            .map_err(|_| ())
    }

    /// Replies failure to a channel request.
    ///
    /// # Errors
    ///
    /// If the session ended.
    #[allow(clippy::result_unit_err, reason = "russh's signature")]
    pub async fn channel_failure(&self, id: ChannelId) -> Result<(), ()> {
        self.sender
            .send(Msg(run::Command::Reply(id, false)))
            .await
            .map_err(|_| ())
    }

    /// Reports the command's exit status.
    ///
    /// # Errors
    ///
    /// If the session ended.
    #[allow(clippy::result_unit_err, reason = "russh's signature")]
    pub async fn exit_status_request(&self, id: ChannelId, exit_status: u32) -> Result<(), ()> {
        self.send(ChannelMsg::ExitStatus { exit_status }, id).await
    }

    /// Reports that the command was killed by a signal.
    ///
    /// # Errors
    ///
    /// If the session ended.
    #[allow(clippy::result_unit_err, reason = "russh's signature")]
    pub async fn exit_signal_request(
        &self,
        id: ChannelId,
        signal_name: Sig,
        core_dumped: bool,
        error_message: String,
        lang_tag: String,
    ) -> Result<(), ()> {
        let msg = ChannelMsg::ExitSignal {
            signal_name,
            core_dumped,
            error_message,
            lang_tag,
        };
        self.send(msg, id).await
    }

    /// Allows or forbids client flow control.
    ///
    /// # Errors
    ///
    /// If the session ended.
    #[allow(clippy::result_unit_err, reason = "russh's signature")]
    pub async fn xon_xoff_request(&self, id: ChannelId, client_can_do: bool) -> Result<(), ()> {
        self.send(ChannelMsg::XonXoff { client_can_do }, id).await
    }

    async fn global<T>(
        &self,
        name: &'static str,
        body: Vec<u8>,
        reply: impl FnOnce(oneshot::Sender<T>) -> GlobalReply,
    ) -> Result<T, ()> {
        let (tx, rx) = oneshot::channel();
        let command = run::Command::Global {
            name,
            body,
            reply: reply(tx),
        };
        self.sender.send(Msg(command)).await.map_err(|_| ())?;
        rx.await.map_err(|_| ())
    }

    /// Tells the client it may open `forwarded-tcpip` channels for
    /// `address:port`, a `tcpip-forward` request the other way; the port
    /// bound when `port` is 0. Clients other than glomar-ssh and russh
    /// usually refuse.
    ///
    /// # Errors
    ///
    /// If the client refused or the session ended.
    #[allow(clippy::result_unit_err, reason = "russh's signature")]
    pub async fn forward_tcpip(&self, address: String, port: u32) -> Result<u32, ()> {
        let body = crate::client::forward_body(&address, port);
        self.global("tcpip-forward", body, |tx| GlobalReply::Forward(tx, port))
            .await?
            .ok_or(())
    }

    /// Withdraws a [`Self::forward_tcpip`].
    ///
    /// # Errors
    ///
    /// If the client refused or the session ended.
    #[allow(clippy::result_unit_err, reason = "russh's signature")]
    pub async fn cancel_forward_tcpip(&self, address: String, port: u32) -> Result<(), ()> {
        let body = crate::client::forward_body(&address, port);
        let accepted = self
            .global("cancel-tcpip-forward", body, GlobalReply::Done)
            .await?;
        if accepted { Ok(()) } else { Err(()) }
    }

    async fn open(&self, kind: OpenKind) -> Result<Channel<Msg>, Error> {
        let (tx, rx) = oneshot::channel();
        self.sender
            .send(Msg(run::Command::Open(kind, tx)))
            .await
            .map_err(|_| Error::SendError)?;
        rx.await.map_err(|_| Error::RecvError)?
    }

    /// Opens a session channel to the client.
    ///
    /// # Errors
    ///
    /// [`Error::ChannelOpenFailure`] if the client refused, or if the
    /// session ended.
    pub async fn channel_open_session(&self) -> Result<Channel<Msg>, Error> {
        self.open(OpenKind::Session).await
    }

    /// Opens a `forwarded-tcpip` channel to the client, for a connection
    /// to a port it asked to forward.
    ///
    /// # Errors
    ///
    /// As [`Self::channel_open_session`].
    pub async fn channel_open_forwarded_tcpip<A: Into<String>, B: Into<String>>(
        &self,
        connected_address: A,
        connected_port: u32,
        originator_address: B,
        originator_port: u32,
    ) -> Result<Channel<Msg>, Error> {
        self.open(OpenKind::ForwardedTcpip {
            address: connected_address.into(),
            port: connected_port,
            originator: originator_address.into(),
            originator_port,
        })
        .await
    }

    /// Opens a `direct-tcpip` channel to the client, for it to connect to
    /// `host_to_connect:port_to_connect`.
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

    /// Opens a channel to a Unix socket on the client's side.
    ///
    /// # Errors
    ///
    /// As [`Self::channel_open_session`].
    pub async fn channel_open_direct_streamlocal<A: Into<String>>(
        &self,
        socket_path: A,
    ) -> Result<Channel<Msg>, Error> {
        self.open(OpenKind::DirectStreamlocal(socket_path.into()))
            .await
    }

    /// Opens a `forwarded-streamlocal@openssh.com` channel, for a
    /// connection to a socket the client asked to forward.
    ///
    /// # Errors
    ///
    /// As [`Self::channel_open_session`].
    pub async fn channel_open_forwarded_streamlocal<A: Into<String>>(
        &self,
        server_socket_path: A,
    ) -> Result<Channel<Msg>, Error> {
        self.open(OpenKind::ForwardedStreamlocal(server_socket_path.into()))
            .await
    }

    /// Opens an X11 channel to the client, after its `x11-req`.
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

    /// Opens an agent channel to the client (`PROTOCOL.agent`), after it
    /// asked for agent forwarding.
    ///
    /// # Errors
    ///
    /// As [`Self::channel_open_session`].
    pub async fn channel_open_agent(&self) -> Result<Channel<Msg>, Error> {
        self.open(OpenKind::Agent).await
    }

    /// Disconnects.
    ///
    /// # Errors
    ///
    /// If the session already ended.
    pub async fn disconnect(
        &self,
        reason: Disconnect,
        description: String,
        language_tag: String,
    ) -> Result<(), Error> {
        let command = run::Command::Disconnect(reason, description, language_tag);
        self.sender
            .send(Msg(command))
            .await
            .map_err(|_| Error::SendError)
    }
}

/// A running session. Awaiting it waits for the session to end.
pub struct RunningSession<H: Handler> {
    handle: Handle,
    join: JoinHandle<Result<(), H::Error>>,
}

impl<H: Handler> core::fmt::Debug for RunningSession<H> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RunningSession").finish_non_exhaustive()
    }
}

impl<H: Handler> RunningSession<H> {
    /// A handle to the session.
    #[must_use]
    pub fn handle(&self) -> Handle {
        self.handle.clone()
    }

    /// Disconnects, aborting a session that doesn't end in time: its peer
    /// may not be reading, or its handler stuck.
    async fn shut_down(&mut self, reason: String) -> Result<(), H::Error> {
        let handle = self.handle.clone();
        let ended = async {
            // An error means it ended already.
            drop(
                handle
                    .disconnect(Disconnect::ByApplication, reason, String::new())
                    .await,
            );
            (&mut *self).await
        };
        if let Ok(outcome) = tokio::time::timeout(SHUTDOWN_GRACE, ended).await {
            return outcome;
        }
        self.join.abort();
        Ok(())
    }
}

impl<H: Handler> Future for RunningSession<H> {
    type Output = Result<(), H::Error>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.join).poll(cx).map(|r| match r {
            Ok(r) => r,
            Err(e) => Err(Error::from(e).into()),
        })
    }
}

/// Serves one connection over `stream`.
///
/// # Errors
///
/// [`Error::InvalidConfig`] without host keys. Later errors end the
/// returned session.
#[allow(clippy::unused_async, reason = "russh's signature")]
pub async fn run_stream<H, R>(
    config: Arc<Config>,
    stream: R,
    handler: H,
) -> Result<RunningSession<H>, H::Error>
where
    H: Handler + Send + 'static,
    R: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if config.keys.is_empty() {
        return Err(Error::InvalidConfig("no host keys".into()).into());
    }
    let (sender, receiver) = mpsc::channel(config.event_buffer_size.max(1));
    let handle = Handle {
        sender: sender.clone(),
    };
    let join = tokio::spawn(run::run(config, stream, handler, sender, receiver));
    Ok(RunningSession { handle, join })
}
