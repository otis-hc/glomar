//! The client's session task.

use std::collections::HashMap;
use std::sync::Arc;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, oneshot};

use super::auth::{self, AuthRequest, AuthStep, ClientAuth};
use super::{Config, DisconnectReason, Handler, Msg, RemoteDisconnectInfo, Session};
use crate::channels::{ChannelReadHalf, ChannelWriteHalf, Window};
use crate::io::{Io, Liveness, Wake};
use crate::keys::agent::AgentSessionBinding;
use crate::keys::{HashAlg, PublicKey};
use crate::open::{ChannelOpenHandle, OpenReply};
use crate::session::{Connection, GlobalReply, Incoming, OpenKind, request_msg};
use crate::transport::{Event, Transport};
use crate::wire::Reader;
use crate::{Channel, ChannelId, ChannelMsg, Disconnect, Error, hostkeys, msg};

type Reply<T> = oneshot::Sender<T>;

pub(crate) enum Command {
    Channel(ChannelId, ChannelMsg),
    Auth(AuthRequest, auth::Reply),
    AuthStep(AuthStep, auth::Reply),
    Open(OpenKind, Reply<Result<Channel<Msg>, Error>>),
    #[allow(clippy::option_option, reason = "russh's `best_supported_rsa_hash`")]
    BestRsaHash(Reply<Option<Option<HashAlg>>>),
    Global {
        name: String,
        body: Vec<u8>,
        reply: Option<GlobalReply>,
    },
    Disconnect(Disconnect, String),
    Data(ChannelId, Option<u32>, Bytes),
    Rekey,
}

impl core::fmt::Debug for Command {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Never prints passwords.
        let name = match self {
            Self::Channel(..) => "Channel",
            Self::Auth(..) => "Auth",
            Self::AuthStep(..) => "AuthStep",
            Self::Open(..) => "Open",
            Self::BestRsaHash(_) => "BestRsaHash",
            Self::Global { .. } => "Global",
            Self::Disconnect(..) => "Disconnect",
            Self::Data(..) => "Data",
            Self::Rekey => "Rekey",
        };
        f.write_str(name)
    }
}

struct PendingOpen {
    read_half: ChannelReadHalf,
    window: Arc<Window>,
    reply: Reply<Result<Channel<Msg>, Error>>,
}

struct State<H: Handler> {
    handler: H,
    session: Session,
    config: Arc<Config>,
    sender: mpsc::WeakSender<Msg>,
    open_tx: mpsc::UnboundedSender<OpenReply>,
    pending_opens: HashMap<ChannelId, PendingOpen>,
    auth: ClientAuth,
    ready: Option<oneshot::Sender<Option<AgentSessionBinding>>>,
    liveness: Liveness,
}

pub(crate) async fn run<H: Handler, R: AsyncRead + AsyncWrite + Unpin + Send>(
    config: Arc<Config>,
    stream: R,
    handler: H,
    sender: mpsc::Sender<Msg>,
    mut receiver: mpsc::Receiver<Msg>,
    ready: oneshot::Sender<Option<AgentSessionBinding>>,
) -> Result<(), H::Error> {
    let transport = Transport::new(
        config.client_id.bytes(),
        config.preferred.clone(),
        config.limits.clone(),
        None,
    )?;
    let (conn, mut drained) = Connection::new(
        transport,
        config.window_size,
        config.maximum_packet_size,
        config.channel_buffer_size,
    );
    let (open_tx, mut open_rx) = mpsc::unbounded_channel();
    let liveness = Liveness::new(
        config.inactivity_timeout,
        config.keepalive_interval,
        config.keepalive_max,
        None,
    );
    let mut state = State {
        handler,
        session: Session { conn },
        config,
        sender: sender.downgrade(),
        open_tx,
        pending_opens: HashMap::new(),
        auth: ClientAuth::new(),
        ready: Some(ready),
        liveness,
    };
    drop(sender);

    let mut io = Io::new(stream);
    let outcome: Result<Option<DisconnectReason<H::Error>>, H::Error> = async {
        loop {
            state.conn().flush_stalled()?;
            let deadline = state.liveness.deadline();
            let busy = state.session.conn.transport.is_busy();
            let output = state.session.conn.transport.output();
            let wake = io.next(
                output,
                busy,
                deadline,
                &mut receiver,
                &mut open_rx,
                &mut drained,
            );
            match wake.await.map_err(Error::from)? {
                Wake::Read(0) => return Ok(Some(DisconnectReason::Error(Error::HUP.into()))),
                Wake::Read(n) => {
                    state.liveness.received();
                    state.session.conn.transport.feed(io.input(n));
                    if let Some(reason) = state.process().await? {
                        return Ok(Some(reason));
                    }
                }
                Wake::Written(n) => state.session.conn.transport.consume_output(n),
                Wake::Command(Some(Msg(command))) => {
                    if state.command(command)? {
                        return Ok(None);
                    }
                }
                // Every handle and channel dropped.
                Wake::Command(None) => {
                    state
                        .session
                        .conn
                        .transport
                        .disconnect(Disconnect::ByApplication, "")?;
                    return Ok(None);
                }
                Wake::Open(reply) => state.conn().open_reply(reply)?,
                Wake::Drained => state.drained(),
                Wake::Timer => state.tick()?,
            }
        }
    }
    .await;

    // Best effort: a queued DISCONNECT.
    io.finish(state.session.conn.transport.output()).await;
    state.session.conn.close_all();
    for (_, open) in state.pending_opens.drain() {
        drop(open.reply.send(Err(Error::Disconnect)));
    }
    state.auth.close();
    match outcome {
        Ok(None) => Ok(()),
        Ok(Some(reason)) => state.handler.disconnected(reason).await,
        Err(e) => state.handler.disconnected(DisconnectReason::Error(e)).await,
    }
}

impl<H: Handler> State<H> {
    const fn conn(&mut self) -> &mut Connection {
        &mut self.session.conn
    }

    fn tick(&mut self) -> Result<(), Error> {
        if self
            .liveness
            .tick(self.session.conn.transport.is_authenticated())?
        {
            self.conn()
                .global_request("keepalive@openssh.com", &[], Some(GlobalReply::Ignore))?;
        }
        self.conn().transport.maybe_rekey()
    }

    fn drained(&mut self) {
        let window = self.config.window_size;
        for id in self.conn().flush_overflow() {
            let target = self.handler.adjust_window(id, window);
            drop(self.conn().refill(id, target));
        }
    }

    /// Runs a command; `true` ends the session.
    fn command(&mut self, command: Command) -> Result<bool, Error> {
        match command {
            Command::Channel(id, msg) => ignore_closed(self.conn().send_channel_msg(id, msg))?,
            Command::Data(id, ext, data) => ignore_closed(self.conn().data(id, ext, data))?,
            Command::Auth(request, reply) => {
                self.auth.request(&mut self.session.conn, request, reply)?;
            }
            Command::AuthStep(step, reply) => {
                self.auth.step(&mut self.session.conn, step, reply)?;
            }
            Command::Open(kind, reply) => {
                let (id, read_half, window) = self.conn().open(&kind)?;
                self.pending_opens.insert(
                    id,
                    PendingOpen {
                        read_half,
                        window,
                        reply,
                    },
                );
            }
            Command::BestRsaHash(reply) => {
                let best = self.conn().transport.server_sig_algs().map(|algs| {
                    let has = |name: &str| algs.iter().any(|a| a == name);
                    if has("rsa-sha2-512") {
                        Some(HashAlg::Sha512)
                    } else if has("rsa-sha2-256") {
                        Some(HashAlg::Sha256)
                    } else {
                        None
                    }
                });
                let _ = reply.send(best);
            }
            Command::Global { name, body, reply } => {
                self.conn().global_request(&name, &body, reply)?;
            }
            Command::Disconnect(reason, description) => {
                self.conn().transport.disconnect(reason, &description)?;
                return Ok(true);
            }
            Command::Rekey => self.conn().transport.rekey()?,
        }
        Ok(false)
    }

    /// Handles everything the transport has; `Some` ends the session.
    async fn process(&mut self) -> Result<Option<DisconnectReason<H::Error>>, H::Error> {
        while let Some(event) = self.session.conn.transport.poll()? {
            match event {
                Event::HostKey(offered) => {
                    let accepted = self.handler.check_server_key(&offered).await?;
                    self.session.conn.transport.host_key_verdict(accepted)?;
                }
                Event::KexDone(names) => {
                    self.handler
                        .kex_done(None, &names, &mut self.session)
                        .await?;
                    if let Some(ready) = self.ready.take() {
                        drop(ready.send(self.session.conn.transport.agent_binding()));
                    }
                }
                Event::Disconnect {
                    reason,
                    description,
                } => {
                    let info = RemoteDisconnectInfo {
                        reason_code: Disconnect::try_from(reason)
                            .unwrap_or(Disconnect::ByApplication),
                        message: description,
                        lang_tag: String::new(),
                    };
                    return Ok(Some(DisconnectReason::ReceivedDisconnect(info)));
                }
                Event::Message(payload) => self.message(&payload).await?,
            }
        }
        Ok(None)
    }

    async fn message(&mut self, payload: &[u8]) -> Result<(), H::Error> {
        let number = payload.first().copied().unwrap_or_default();
        let mut r = Reader::new(payload.get(1..).unwrap_or_default());
        match number {
            msg::SERVICE_ACCEPT => {
                if r.string()? != b"ssh-userauth" {
                    return Err(Error::Inconsistent.into());
                }
                self.auth.service_accept(&mut self.session.conn)?;
            }
            msg::USERAUTH_BANNER => {
                let banner = String::from_utf8_lossy(r.string()?).into_owned();
                self.handler.auth_banner(&banner, &mut self.session).await?;
            }
            msg::USERAUTH_FAILURE..=msg::USERAUTH_SUCCESS | 60..=79 => {
                self.auth.message(&self.session.conn, payload)?;
            }
            msg::GLOBAL_REQUEST..=msg::CHANNEL_FAILURE
                if self.session.conn.transport.is_authenticated() =>
            {
                let incoming = self.session.conn.incoming(payload)?;
                self.incoming(incoming).await?;
            }
            // RFC 4252 §5: the connection protocol starts after
            // authentication.
            msg::GLOBAL_REQUEST..=msg::CHANNEL_FAILURE => return Err(Error::Inconsistent.into()),
            _ => self.session.conn.transport.unimplemented()?,
        }
        Ok(())
    }

    fn channel(
        &self,
        id: ChannelId,
        read_half: ChannelReadHalf,
        window: Arc<Window>,
        max_packet_size: u32,
    ) -> Result<Channel<Msg>, Error> {
        let sender = self.sender.upgrade().ok_or(Error::Disconnect)?;
        Ok(Channel {
            read_half,
            write_half: ChannelWriteHalf {
                id,
                sender,
                max_packet_size,
                window,
            },
        })
    }

    /// A channel the server opened; `remote` is its id, window and maximum
    /// packet.
    async fn peer_open(
        &mut self,
        kind: &str,
        remote: (u32, u32, u32),
        data: &[u8],
    ) -> Result<(), H::Error> {
        if !self.session.conn.admit_open(remote.0)? {
            return Ok(());
        }
        let (id, read_half, win) = self.session.conn.new_channel(Some(remote));
        let channel = self.channel(id, read_half, win, remote.2)?;
        let reply = ChannelOpenHandle::new(self.open_tx.clone(), id);
        let session = &mut self.session;
        let mut r = Reader::new(data);
        match kind {
            "forwarded-tcpip" => {
                let (address, port) = (r.utf8()?.to_owned(), r.u32()?);
                let (originator, originator_port) = (r.utf8()?.to_owned(), r.u32()?);
                self.handler
                    .server_channel_open_forwarded_tcpip(
                        channel,
                        &address,
                        port,
                        &originator,
                        originator_port,
                        reply,
                        session,
                    )
                    .await?;
            }
            "forwarded-streamlocal@openssh.com" => {
                let path = r.utf8()?.to_owned();
                self.handler
                    .server_channel_open_forwarded_streamlocal(channel, &path, reply, session)
                    .await?;
            }
            "auth-agent@openssh.com" => {
                self.handler
                    .server_channel_open_agent_forward(channel, reply, session)
                    .await?;
            }
            "x11" => {
                let (originator, originator_port) = (r.utf8()?.to_owned(), r.u32()?);
                self.handler
                    .server_channel_open_x11(channel, &originator, originator_port, reply, session)
                    .await?;
            }
            "session" => {
                self.handler
                    .server_channel_open_session(channel, reply, session)
                    .await?;
            }
            "direct-tcpip" => {
                let (host, port) = (r.utf8()?.to_owned(), r.u32()?);
                let (originator, originator_port) = (r.utf8()?.to_owned(), r.u32()?);
                self.handler
                    .server_channel_open_direct_tcpip(
                        channel,
                        &host,
                        port,
                        &originator,
                        originator_port,
                        reply,
                        session,
                    )
                    .await?;
            }
            "direct-streamlocal@openssh.com" => {
                let path = r.utf8()?.to_owned();
                self.handler
                    .server_channel_open_direct_streamlocal(channel, &path, reply, session)
                    .await?;
            }
            other => {
                if self
                    .handler
                    .should_accept_unknown_server_channel(id, other)
                    .await
                {
                    self.handler
                        .server_channel_open_unknown(channel, reply, session)
                        .await?;
                } else {
                    drop(reply);
                }
            }
        }
        Ok(())
    }

    async fn request(
        &mut self,
        id: ChannelId,
        kind: &str,
        want_reply: bool,
        data: &[u8],
    ) -> Result<(), H::Error> {
        let session = &mut self.session;
        let parsed = request_msg(kind, want_reply, data)?;
        match &parsed {
            Some(ChannelMsg::ExitStatus { exit_status }) => {
                self.handler.exit_status(id, *exit_status, session).await?;
            }
            Some(ChannelMsg::ExitSignal {
                signal_name,
                core_dumped,
                error_message,
                lang_tag,
            }) => {
                self.handler
                    .exit_signal(
                        id,
                        signal_name.clone(),
                        *core_dumped,
                        error_message,
                        lang_tag,
                        session,
                    )
                    .await?;
            }
            Some(ChannelMsg::XonXoff { client_can_do }) => {
                self.handler.xon_xoff(id, *client_can_do, session).await?;
            }
            _ => {
                if want_reply {
                    session.conn.channel_failure(id)?;
                }
                return Ok(());
            }
        }
        if let Some(msg) = parsed {
            self.session.conn.deliver(id, msg)?;
        }
        Ok(())
    }

    async fn global(&mut self, incoming: Incoming) -> Result<(), H::Error> {
        match incoming {
            Incoming::GlobalRequest {
                name,
                want_reply,
                data,
            } => {
                if name == hostkeys::ANNOUNCE {
                    let mut r = Reader::new(&data);
                    let mut keys = Vec::new();
                    while !r.rest().is_empty() {
                        if let Ok(key) = PublicKey::from_bytes(r.string()?) {
                            keys.push(key);
                        }
                    }
                    self.handler
                        .openssh_ext_host_keys_announced(keys, &mut self.session)
                        .await?;
                } else if want_reply {
                    self.session.conn.request_failure()?;
                }
            }
            Incoming::GlobalSuccess(data) => self.session.conn.global_reply(Some(&data)),
            Incoming::GlobalFailure => self.session.conn.global_reply(None),
            _ => {}
        }
        Ok(())
    }

    async fn incoming(&mut self, incoming: Incoming) -> Result<(), H::Error> {
        let session = &mut self.session;
        match incoming {
            Incoming::Open {
                kind,
                remote_id,
                window,
                max_packet,
                data,
            } => {
                self.peer_open(&kind, (remote_id, window, max_packet), &data)
                    .await?;
            }
            Incoming::OpenConfirmation {
                id,
                max_packet,
                window,
            } => {
                if let Some(open) = self.pending_opens.remove(&id) {
                    let channel = self.channel(id, open.read_half, open.window, max_packet)?;
                    drop(open.reply.send(Ok(channel)));
                }
                self.handler
                    .channel_open_confirmation(id, max_packet, window, &mut self.session)
                    .await?;
            }
            Incoming::OpenFailure {
                id,
                reason,
                description,
                language,
            } => {
                if let Some(open) = self.pending_opens.remove(&id) {
                    drop(
                        open.reply
                            .send(Err(Error::ChannelOpenFailure(reason.clone()))),
                    );
                }
                self.handler
                    .channel_open_failure(id, reason, &description, &language, &mut self.session)
                    .await?;
            }
            Incoming::WindowAdjust { id, new_size } => {
                self.handler.window_adjusted(id, new_size, session).await?;
                session
                    .conn
                    .deliver(id, ChannelMsg::WindowAdjusted { new_size })?;
            }
            Incoming::Data { id, data } => {
                self.handler.data(id, &data, session).await?;
                self.session.conn.deliver(id, ChannelMsg::Data { data })?;
                let target = self.handler.adjust_window(id, self.config.window_size);
                self.session.conn.refill(id, target)?;
            }
            Incoming::ExtendedData { id, ext, data } => {
                self.handler.extended_data(id, ext, &data, session).await?;
                self.session
                    .conn
                    .deliver(id, ChannelMsg::ExtendedData { data, ext })?;
                let target = self.handler.adjust_window(id, self.config.window_size);
                self.session.conn.refill(id, target)?;
            }
            Incoming::Eof(id) => {
                self.handler.channel_eof(id, session).await?;
                self.session.conn.deliver(id, ChannelMsg::Eof)?;
            }
            Incoming::Close(id) => {
                self.handler.channel_close(id, session).await?;
                self.session.conn.deliver(id, ChannelMsg::Close)?;
                self.session.conn.remove_channel(id);
            }
            Incoming::Request {
                id,
                kind,
                want_reply,
                data,
            } => self.request(id, &kind, want_reply, &data).await?,
            Incoming::Success(id) => {
                self.handler.channel_success(id, session).await?;
                self.session.conn.deliver(id, ChannelMsg::Success)?;
            }
            Incoming::Failure(id) => {
                self.handler.channel_failure(id, session).await?;
                self.session.conn.deliver(id, ChannelMsg::Failure)?;
            }
            global @ (Incoming::GlobalRequest { .. }
            | Incoming::GlobalSuccess(_)
            | Incoming::GlobalFailure) => {
                self.global(global).await?;
            }
        }
        Ok(())
    }
}

/// Channel operations on a channel that's gone are dropped: the channel
/// may close while a message to it is in flight.
fn ignore_closed<T>(result: Result<T, Error>) -> Result<(), Error> {
    match result {
        Ok(_) | Err(Error::WrongChannel) => Ok(()),
        Err(e) => Err(e),
    }
}
