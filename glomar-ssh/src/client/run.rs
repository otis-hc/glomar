//! The client's session task.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, oneshot};

use super::auth::{self, AuthRequest, AuthStep, ClientAuth};
use super::{Config, DisconnectReason, Handler, Msg, RemoteDisconnectInfo, Session};
use crate::channels::{ChannelReadHalf, ChannelWriteHalf, Window};
use crate::io::{Io, Liveness, Wake};
use crate::keys::PublicKey;
use crate::keys::agent::AgentSessionBinding;
use crate::open::{ChannelOpenHandle, OpenReply};
use crate::session::{Connection, GlobalReply, Incoming, OpenKind, ignore_closed, request_msg};
use crate::transport::{Event, Transport};
use crate::wire::Reader;
use crate::{Channel, ChannelId, ChannelMsg, Disconnect, Error, hostkeys, msg};

type Reply<T> = oneshot::Sender<T>;

pub(crate) enum Command {
    Channel(ChannelId, ChannelMsg),
    Auth(AuthRequest, auth::Reply),
    AuthStep(AuthStep, auth::Reply),
    Open(OpenKind, Reply<Result<Channel<Msg>, Error>>),
    BestRsaHash(Reply<Option<Vec<String>>>),
    Global {
        name: String,
        body: Vec<u8>,
        reply: Option<GlobalReply>,
    },
    Disconnect(Disconnect, String, String),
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
    /// Who waits for the server's `server-sig-algs`.
    rsa_hash: Vec<Reply<Option<Vec<String>>>>,
    /// Whether the server announced its host keys, which it may do once.
    announced: bool,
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
        rsa_hash: Vec::new(),
        announced: false,
        liveness,
    };
    drop(sender);

    let mut io = Io::new(stream);
    let outcome: Result<Option<DisconnectReason<H::Error>>, H::Error> = async {
        loop {
            state.conn().flush_stalled()?;
            let deadline = state
                .liveness
                .deadline(state.session.conn.transport.deadline());
            // Once every sender is gone, what's left is bounded, and then the
            // session ends.
            let busy = state.session.conn.is_busy() && state.sender.upgrade().is_some();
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
                Wake::Command(Some(Msg(command))) => state.command(command)?,
                // Every handle and channel dropped.
                Wake::Command(None) => {
                    state
                        .conn()
                        .transport
                        .disconnect(Disconnect::ByApplication, "", "")?;
                }
                Wake::Open(reply) => state.conn().open_reply(reply)?,
                Wake::Drained => state.drained()?,
                Wake::Timer => state.tick()?,
            }
            // By a command or in any of the handler's callbacks.
            if state.session.conn.transport.is_disconnected() {
                return Ok(None);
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

    fn drained(&mut self) -> Result<(), Error> {
        let window = self.config.window_size;
        for id in self.conn().flush_overflow() {
            let target = self.handler.adjust_window(id, window);
            self.conn().refill(id, target)?;
        }
        Ok(())
    }

    fn command(&mut self, command: Command) -> Result<(), Error> {
        match command {
            Command::Channel(id, msg) => ignore_closed(self.conn().send_channel_msg(id, msg))?,
            Command::Data(id, ext, data) => ignore_closed(self.conn().data(id, ext, data))?,
            Command::Auth(request, reply) => {
                self.auth.request(&mut self.session.conn, request, reply)?;
            }
            Command::AuthStep(step, reply) => {
                self.auth.step(&mut self.session.conn, step, reply)?;
            }
            Command::Open(kind, reply) => match self.conn().open(&kind) {
                Ok((id, read_half, window)) => {
                    let open = PendingOpen {
                        read_half,
                        window,
                        reply,
                    };
                    self.pending_opens.insert(id, open);
                }
                // Too many channels: that's the caller's, not the session's.
                Err(e @ Error::ChannelOpenFailure(_)) => drop(reply.send(Err(e))),
                Err(e) => return Err(e),
            },
            Command::BestRsaHash(reply) => {
                self.rsa_hash.push(reply);
                self.answer_rsa_hash();
            }
            Command::Global { name, body, reply } => {
                self.conn().global_request(&name, &body, reply)?;
            }
            Command::Disconnect(reason, description, language) => {
                self.conn()
                    .transport
                    .disconnect(reason, &description, &language)?;
            }
            Command::Rekey => self.conn().transport.rekey()?,
        }
        Ok(())
    }

    /// Answers those waiting, unless `server-sig-algs` may still come.
    fn answer_rsa_hash(&mut self) {
        let transport = &self.session.conn.transport;
        let algs = transport.server_sig_algs();
        if algs.is_none() && transport.may_get_ext_info() {
            return;
        }
        for reply in self.rsa_hash.drain(..) {
            drop(reply.send(algs.map(<[String]>::to_vec)));
        }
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
                    language,
                } => {
                    let info = RemoteDisconnectInfo {
                        reason_code: Disconnect::try_from(reason)
                            .unwrap_or(Disconnect::ByApplication),
                        message: description,
                        lang_tag: language,
                    };
                    return Ok(Some(DisconnectReason::ReceivedDisconnect(info)));
                }
                Event::Message(payload)
                    if self.session.conn.transport.is_authenticated()
                        && payload.first().is_some_and(|&n| msg::is_connection(n)) =>
                {
                    let incoming = self.session.conn.incoming(&payload.into())?;
                    self.incoming(incoming).await?;
                }
                Event::Message(payload) => self.message(&payload).await?,
            }
        }
        self.answer_rsa_hash();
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
            // RFC 4252 §5.4: only before authentication. Later it could
            // pass for a local prompt.
            msg::USERAUTH_BANNER if self.session.conn.transport.is_authenticated() => {}
            msg::USERAUTH_BANNER => {
                let banner = String::from_utf8_lossy(r.string()?).into_owned();
                self.handler.auth_banner(&banner, &mut self.session).await?;
            }
            msg::USERAUTH_FAILURE..=msg::USERAUTH_SUCCESS | 60..=79 => {
                self.auth.message(&self.session.conn, payload)?;
            }
            // RFC 4252 §5: the connection protocol starts after
            // authentication; from then `process` takes these.
            n if msg::is_connection(n) => return Err(Error::Inconsistent.into()),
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
                // As OpenSSH: once a connection, each key once.
                if name == hostkeys::ANNOUNCE && !core::mem::replace(&mut self.announced, true) {
                    let mut r = Reader::new(&data);
                    let mut seen = BTreeSet::new();
                    let mut keys = Vec::new();
                    while !r.rest().is_empty() {
                        let blob = r.string()?;
                        if !seen.insert(blob) {
                            continue;
                        }
                        if let Ok(key) = PublicKey::from_bytes(blob) {
                            keys.push(key);
                        }
                    }
                    self.handler
                        .openssh_ext_host_keys_announced(keys, &mut self.session)
                        .await?;
                }
                if want_reply {
                    self.session.conn.request_failure()?;
                }
            }
            Incoming::GlobalSuccess(data) => self.session.conn.global_reply(Some(&data)),
            Incoming::GlobalFailure => self.session.conn.global_reply(None),
            _ => {}
        }
        Ok(())
    }

    async fn open_confirmed(
        &mut self,
        id: ChannelId,
        max_packet: u32,
        window: u32,
    ) -> Result<(), H::Error> {
        let abandoned = match self.pending_opens.remove(&id) {
            Some(open) => {
                let channel = self.channel(id, open.read_half, open.window, max_packet)?;
                open.reply.send(Ok(channel)).is_err()
            }
            None => false,
        };
        self.handler
            .channel_open_confirmation(id, max_packet, window, &mut self.session)
            .await?;
        // The caller stopped waiting: nobody else would close it.
        if abandoned {
            ignore_closed(self.session.conn.close(id))?;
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
                self.open_confirmed(id, max_packet, window).await?;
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
                session.conn.answering = Some(id);
                self.handler.data(id, &data, session).await?;
                session.conn.answering = None;
                self.session.conn.deliver(id, ChannelMsg::Data { data })?;
                let target = self.handler.adjust_window(id, self.config.window_size);
                self.session.conn.refill(id, target)?;
            }
            Incoming::ExtendedData { id, ext, data } => {
                session.conn.answering = Some(id);
                self.handler.extended_data(id, ext, &data, session).await?;
                session.conn.answering = None;
                self.session
                    .conn
                    .deliver(id, ChannelMsg::ExtendedData { data, ext })?;
                let target = self.handler.adjust_window(id, self.config.window_size);
                self.session.conn.refill(id, target)?;
            }
            Incoming::Ignored => {}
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
