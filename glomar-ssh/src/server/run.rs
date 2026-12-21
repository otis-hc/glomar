//! The server's session task.

use std::collections::HashMap;
use std::sync::Arc;

use bytes::Bytes;
use glomar::zeroize::Zeroize as _;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, oneshot};

use super::{Config, Handle, Handler, Msg, Session};
use crate::channels::{ChannelReadHalf, ChannelWriteHalf, Window};
use crate::io::{Io, Liveness, Wake};
use crate::keys::Algorithm;
use crate::open::{ChannelOpenHandle, OpenReply};
use crate::session::{Connection, GlobalReply, Incoming, OpenKind, ignore_closed, request_msg};
use crate::transport::{Event, Transport};
use crate::wire::{Reader, Writer as _};
use crate::{Channel, ChannelId, ChannelMsg, ChannelOpenFailure, Disconnect, Error, hostkeys, msg};

pub(crate) enum Command {
    Channel(ChannelId, ChannelMsg),
    Data(ChannelId, Option<u32>, Bytes),
    Reply(ChannelId, bool),
    Open(OpenKind, oneshot::Sender<Result<Channel<Msg>, Error>>),
    Global {
        name: &'static str,
        body: Vec<u8>,
        reply: GlobalReply,
    },
    Disconnect(Disconnect, String, String),
}

impl core::fmt::Debug for Command {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Channel(..) => "Channel",
            Self::Data(..) => "Data",
            Self::Reply(..) => "Reply",
            Self::Open(..) => "Open",
            Self::Global { .. } => "Global",
            Self::Disconnect(..) => "Disconnect",
        })
    }
}

struct PendingOpen {
    read_half: ChannelReadHalf,
    window: Arc<Window>,
    reply: oneshot::Sender<Result<Channel<Msg>, Error>>,
}

pub(super) struct State<H: Handler> {
    pub(super) handler: H,
    pub(super) session: Session,
    sender: mpsc::WeakSender<Msg>,
    open_tx: mpsc::UnboundedSender<OpenReply>,
    pending_opens: HashMap<ChannelId, PendingOpen>,
    service_accepted: bool,
    pub(super) authenticated: bool,
    pub(super) banner_sent: bool,
    pub(super) failures: usize,
    /// The `USERAUTH_REQUEST`s and `USERAUTH_INFO_RESPONSE`s so far.
    pub(super) requests: usize,
    /// Who a method partially succeeded for; they can't change after.
    pub(super) partial_user: Option<String>,
    /// The keyboard-interactive exchange in progress: its user, submethods
    /// and number of prompts.
    pub(super) keyboard: Option<(String, String, usize)>,
    /// The last key exchange's host key algorithm.
    pub(super) kex_key: Option<Algorithm>,
    liveness: Liveness,
}

pub(super) enum Flow {
    Continue,
    Stop,
}

pub(crate) async fn run<H: Handler + Send, R: AsyncRead + AsyncWrite + Unpin + Send>(
    config: Arc<Config>,
    stream: R,
    handler: H,
    sender: mpsc::Sender<Msg>,
    mut receiver: mpsc::Receiver<Msg>,
) -> Result<(), H::Error> {
    let keys: Arc<[_]> = config.keys.clone().into();
    let certificates: Arc<[_]> = config.certificates.clone().into();
    let transport = Transport::new(
        config.server_id.bytes(),
        config.preferred.clone(),
        config.limits.clone(),
        Some((keys, certificates)),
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
        config.login_grace_time,
    );
    let weak = sender.downgrade();
    let mut state = State {
        handler,
        session: Session {
            conn,
            config,
            handle: Handle { sender },
            no_more_sessions: false,
        },
        sender: weak,
        open_tx,
        pending_opens: HashMap::new(),
        service_accepted: false,
        authenticated: false,
        banner_sent: false,
        failures: 0,
        requests: 0,
        partial_user: None,
        keyboard: None,
        kex_key: None,
        liveness,
    };

    let mut io = Io::new(stream);
    let outcome: Result<(), H::Error> = async {
        loop {
            state.conn().flush_stalled()?;
            let deadline = state
                .liveness
                .deadline(state.session.conn.transport.deadline());
            let busy = state.session.conn.is_busy();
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
                Wake::Read(0) | Wake::Command(None) => return Ok(()),
                Wake::Read(n) => {
                    state.liveness.received();
                    state.session.conn.transport.feed(io.input(n));
                    if matches!(state.process().await?, Flow::Stop) {
                        return Ok(());
                    }
                }
                Wake::Written(n) => state.session.conn.transport.consume_output(n),
                Wake::Command(Some(Msg(command))) => state.command(command)?,
                Wake::Open(reply) => state.conn().open_reply(reply)?,
                Wake::Drained => state.drained()?,
                Wake::Timer => state.tick()?,
            }
            // By a command or in any of the handler's callbacks.
            if state.session.conn.transport.is_disconnected() {
                return Ok(());
            }
        }
    }
    .await;

    io.finish(state.session.conn.transport.output()).await;
    state.session.conn.close_all();
    for (_, open) in state.pending_opens.drain() {
        drop(open.reply.send(Err(Error::Disconnect)));
    }
    outcome
}

impl<H: Handler + Send> State<H> {
    pub(super) const fn conn(&mut self) -> &mut Connection {
        &mut self.session.conn
    }

    fn tick(&mut self) -> Result<(), Error> {
        if self.liveness.tick(self.authenticated)? {
            self.conn()
                .global_request("keepalive@openssh.com", &[], Some(GlobalReply::Ignore))?;
        }
        self.conn().transport.maybe_rekey()
    }

    fn drained(&mut self) -> Result<(), Error> {
        let window = self.session.config.window_size;
        for id in self.conn().flush_overflow() {
            let target = self.handler.adjust_window(id, window);
            self.conn().refill(id, target)?;
        }
        Ok(())
    }

    fn command(&mut self, command: Command) -> Result<(), Error> {
        let result = match command {
            Command::Channel(id, msg) => self.conn().send_channel_msg(id, msg),
            Command::Data(id, ext, data) => self.conn().data(id, ext, data),
            Command::Reply(id, true) => self.conn().channel_success(id),
            Command::Reply(id, false) => self.conn().channel_failure(id),
            Command::Open(kind, reply) => match self.conn().open(&kind) {
                Ok((id, read_half, window)) => {
                    let open = PendingOpen {
                        read_half,
                        window,
                        reply,
                    };
                    self.pending_opens.insert(id, open);
                    Ok(())
                }
                // Too many channels: that's the caller's, not the session's.
                Err(e @ Error::ChannelOpenFailure(_)) => {
                    drop(reply.send(Err(e)));
                    Ok(())
                }
                Err(e) => Err(e),
            },
            Command::Global { name, body, reply } => {
                self.conn().global_request(name, &body, Some(reply))
            }
            Command::Disconnect(reason, description, language) => {
                self.conn()
                    .transport
                    .disconnect(reason, &description, &language)
            }
        };
        match result {
            Ok(()) | Err(Error::WrongChannel) => Ok(()),
            Err(e) => Err(e),
        }
    }

    async fn process(&mut self) -> Result<Flow, H::Error> {
        while let Some(event) = self.session.conn.transport.poll()? {
            match event {
                Event::HostKey(_) => return Err(Error::Inconsistent.into()),
                Event::KexDone(names) => self.kex_key = Some(names.key),
                Event::Disconnect { .. } => return Ok(Flow::Stop),
                Event::Message(payload)
                    if self.authenticated
                        && payload.first().is_some_and(|&n| msg::is_connection(n)) =>
                {
                    let incoming = self.session.conn.incoming(&payload.into())?;
                    self.incoming(incoming).await?;
                }
                Event::Message(mut payload) => {
                    // Until authentication it may hold a password.
                    let secret = !self.authenticated;
                    let flow = self.message(&payload).await;
                    if secret {
                        payload.zeroize();
                    }
                    if matches!(flow?, Flow::Stop) {
                        return Ok(Flow::Stop);
                    }
                }
            }
        }
        Ok(Flow::Continue)
    }

    async fn message(&mut self, payload: &[u8]) -> Result<Flow, H::Error> {
        let number = payload.first().copied().unwrap_or_default();
        let mut r = Reader::new(payload.get(1..).unwrap_or_default());
        match number {
            msg::SERVICE_REQUEST => {
                if r.string()? != b"ssh-userauth" || self.service_accepted {
                    self.conn()
                        .transport
                        .disconnect(Disconnect::ServiceNotAvailable, "", "")?;
                    return Ok(Flow::Stop);
                }
                self.service_accepted = true;
                let mut p = vec![msg::SERVICE_ACCEPT];
                p.put_string("ssh-userauth");
                self.conn().transport.send(p)?;
            }
            msg::USERAUTH_REQUEST if !self.service_accepted => {
                return Err(Error::Inconsistent.into());
            }
            // RFC 4252 §5.1: ignored once authenticated.
            msg::USERAUTH_REQUEST if self.authenticated => {}
            msg::USERAUTH_REQUEST => return self.userauth(payload).await,
            msg::USERAUTH_INFO_RESPONSE if !self.authenticated => {
                return self.info_response(payload).await;
            }
            // Once authenticated, `process` takes these.
            n if msg::is_connection(n) => return Err(Error::NotAuthenticated.into()),
            _ => self.conn().transport.unimplemented()?,
        }
        Ok(Flow::Continue)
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

    /// A channel the client opened; `remote` is its id, window and maximum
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
            "session" if session.no_more_sessions => {
                reply
                    .reject(ChannelOpenFailure::AdministrativelyProhibited)
                    .await;
            }
            "session" => {
                self.handler
                    .channel_open_session(channel, reply, session)
                    .await?;
            }
            "direct-tcpip" | "forwarded-tcpip" => {
                let (host, port) = (r.utf8()?.to_owned(), r.u32()?);
                let (originator, originator_port) = (r.utf8()?.to_owned(), r.u32()?);
                if kind == "direct-tcpip" {
                    self.handler
                        .channel_open_direct_tcpip(
                            channel,
                            &host,
                            port,
                            &originator,
                            originator_port,
                            reply,
                            session,
                        )
                        .await?;
                } else {
                    self.handler
                        .channel_open_forwarded_tcpip(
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
            }
            "direct-streamlocal@openssh.com" => {
                let path = r.utf8()?.to_owned();
                self.handler
                    .channel_open_direct_streamlocal(channel, &path, reply, session)
                    .await?;
            }
            "x11" => {
                let (originator, originator_port) = (r.utf8()?.to_owned(), r.u32()?);
                self.handler
                    .channel_open_x11(channel, &originator, originator_port, reply, session)
                    .await?;
            }
            _ => reply.reject(ChannelOpenFailure::UnknownChannelType).await,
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
        let window_size = self.session.config.window_size;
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
            Incoming::OpenFailure { id, reason, .. } => {
                if let Some(open) = self.pending_opens.remove(&id) {
                    drop(open.reply.send(Err(Error::ChannelOpenFailure(reason))));
                }
            }
            Incoming::WindowAdjust { id, new_size } => {
                self.handler
                    .window_adjusted(id, new_size, &mut self.session)
                    .await?;
                self.session
                    .conn
                    .deliver(id, ChannelMsg::WindowAdjusted { new_size })?;
            }
            Incoming::Data { id, data } => {
                self.session.conn.answering = Some(id);
                self.handler.data(id, &data, &mut self.session).await?;
                self.session.conn.answering = None;
                self.session.conn.deliver(id, ChannelMsg::Data { data })?;
                let target = self.handler.adjust_window(id, window_size);
                self.session.conn.refill(id, target)?;
            }
            Incoming::ExtendedData { id, ext, data } => {
                self.session.conn.answering = Some(id);
                self.handler
                    .extended_data(id, ext, &data, &mut self.session)
                    .await?;
                self.session.conn.answering = None;
                self.session
                    .conn
                    .deliver(id, ChannelMsg::ExtendedData { data, ext })?;
                let target = self.handler.adjust_window(id, window_size);
                self.session.conn.refill(id, target)?;
            }
            Incoming::Ignored => {}
            Incoming::Eof(id) => {
                self.handler.channel_eof(id, &mut self.session).await?;
                self.session.conn.deliver(id, ChannelMsg::Eof)?;
            }
            Incoming::Close(id) => {
                self.handler.channel_close(id, &mut self.session).await?;
                self.session.conn.deliver(id, ChannelMsg::Close)?;
                self.session.conn.remove_channel(id);
            }
            Incoming::Request {
                id,
                kind,
                want_reply,
                data,
            } => self.request(id, &kind, want_reply, &data).await?,
            Incoming::Success(id) => self.session.conn.deliver(id, ChannelMsg::Success)?,
            Incoming::Failure(id) => self.session.conn.deliver(id, ChannelMsg::Failure)?,
            Incoming::GlobalRequest {
                name,
                want_reply,
                data,
            } => self.global_request(&name, want_reply, &data).await?,
            Incoming::GlobalSuccess(data) => self.session.conn.global_reply(Some(&data)),
            Incoming::GlobalFailure => self.session.conn.global_reply(None),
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
        let Some(parsed) = request_msg(kind, want_reply, data)? else {
            if want_reply {
                self.session.conn.channel_failure(id)?;
            }
            return Ok(());
        };
        let (h, s) = (&mut self.handler, &mut self.session);
        match &parsed {
            ChannelMsg::RequestPty {
                term,
                col_width,
                row_height,
                pix_width,
                pix_height,
                terminal_modes,
                ..
            } => {
                h.pty_request(
                    id,
                    term,
                    *col_width,
                    *row_height,
                    *pix_width,
                    *pix_height,
                    terminal_modes,
                    s,
                )
                .await?;
            }
            ChannelMsg::RequestShell { .. } => h.shell_request(id, s).await?,
            ChannelMsg::Exec { command, .. } => h.exec_request(id, command, s).await?,
            ChannelMsg::RequestSubsystem { name, .. } => h.subsystem_request(id, name, s).await?,
            ChannelMsg::SetEnv {
                variable_name,
                variable_value,
                ..
            } => h.env_request(id, variable_name, variable_value, s).await?,
            ChannelMsg::RequestX11 {
                single_connection,
                x11_authentication_protocol,
                x11_authentication_cookie,
                x11_screen_number,
                ..
            } => {
                h.x11_request(
                    id,
                    *single_connection,
                    x11_authentication_protocol,
                    x11_authentication_cookie,
                    *x11_screen_number,
                    s,
                )
                .await?;
            }
            ChannelMsg::WindowChange {
                col_width,
                row_height,
                pix_width,
                pix_height,
            } => {
                h.window_change_request(id, *col_width, *row_height, *pix_width, *pix_height, s)
                    .await?;
            }
            ChannelMsg::Signal { signal } => h.signal(id, signal.clone(), s).await?,
            ChannelMsg::AgentForward { want_reply } => {
                let accepted = h.agent_request(id, s).await?;
                if *want_reply {
                    if accepted {
                        s.conn.channel_success(id)?;
                    } else {
                        s.conn.channel_failure(id)?;
                    }
                }
            }
            _ => {
                if want_reply {
                    s.conn.channel_failure(id)?;
                }
            }
        }
        self.session.conn.deliver(id, parsed)?;
        Ok(())
    }

    async fn global_request(
        &mut self,
        name: &str,
        want_reply: bool,
        data: &[u8],
    ) -> Result<(), H::Error> {
        let mut r = Reader::new(data);
        let (accepted, body) = match name {
            "tcpip-forward" | "cancel-tcpip-forward" => {
                let address = r.utf8()?.to_owned();
                let mut port = r.u32()?;
                if name == "tcpip-forward" {
                    let requested = port;
                    let accepted = self
                        .handler
                        .tcpip_forward(&address, &mut port, &mut self.session)
                        .await?;
                    let mut body = Vec::new();
                    if requested == 0 {
                        body.put_u32(port);
                    }
                    (accepted, body)
                } else {
                    let accepted = self
                        .handler
                        .cancel_tcpip_forward(&address, port, &mut self.session)
                        .await?;
                    (accepted, Vec::new())
                }
            }
            "streamlocal-forward@openssh.com" => {
                let path = r.utf8()?.to_owned();
                let accepted = self
                    .handler
                    .streamlocal_forward(&path, &mut self.session)
                    .await?;
                (accepted, Vec::new())
            }
            "cancel-streamlocal-forward@openssh.com" => {
                let path = r.utf8()?.to_owned();
                let accepted = self
                    .handler
                    .cancel_streamlocal_forward(&path, &mut self.session)
                    .await?;
                (accepted, Vec::new())
            }
            "no-more-sessions@openssh.com" => {
                self.session.no_more_sessions = true;
                (true, Vec::new())
            }
            hostkeys::PROVE => {
                let rsa_hash = match self.kex_key {
                    Some(Algorithm::Rsa { hash }) => hash,
                    _ => None,
                };
                let session_id = self.session.conn.transport.session_id();
                let keys = &self.session.config.keys;
                hostkeys::prove(session_id, keys, data, rsa_hash)?
                    .map_or_else(|| (false, Vec::new()), |proof| (true, proof))
            }
            _ => (false, Vec::new()),
        };
        if want_reply {
            if accepted {
                self.session.conn.request_success(&body)?;
            } else {
                self.session.conn.request_failure()?;
            }
        }
        Ok(())
    }
}
