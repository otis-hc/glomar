//! The connection protocol (RFC 4254) shared by client and server: the
//! channel table, flow control and message encoding.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::{Bytes, BytesMut};
use tokio::sync::{mpsc, oneshot};

use crate::channels::{ChannelMsg, ChannelReadHalf, Window, data_len};
use crate::keys::PublicKey;
use crate::open::OpenReply;
use crate::transport::Transport;
use crate::wire::{Reader, Writer as _};
use crate::{ChannelId, ChannelOpenFailure, CryptoVec, Error, Pty, Sig, hostkeys, msg};

/// What a global request with `want_reply` waits for. Replies come in
/// request order (RFC 4254 §4).
pub(crate) enum GlobalReply {
    /// `tcpip-forward`: the bound port, or the requested one when the reply
    /// carries none.
    Forward(oneshot::Sender<Option<u32>>, u32),
    /// Whether it succeeded.
    Done(oneshot::Sender<bool>),
    /// The reply's data on success.
    Data(oneshot::Sender<Option<CryptoVec>>),
    /// Any reply.
    Ping(oneshot::Sender<()>),
    /// `hostkeys-prove-00@openssh.com` for these keys.
    HostkeysProve(Vec<PublicKey>, oneshot::Sender<Result<(), Error>>),
    /// Nobody waits, as for keepalives.
    Ignore,
}

/// A channel type and its type-specific open data (RFC 4254 §6.1, §6.3.2,
/// §7.2; OpenSSH's `PROTOCOL` §2.4 and `PROTOCOL.agent`).
pub(crate) enum OpenKind {
    Session,
    X11 {
        originator: String,
        originator_port: u32,
    },
    DirectTcpip {
        host: String,
        port: u32,
        originator: String,
        originator_port: u32,
    },
    ForwardedTcpip {
        address: String,
        port: u32,
        originator: String,
        originator_port: u32,
    },
    DirectStreamlocal(String),
    ForwardedStreamlocal(String),
    Agent,
}

impl OpenKind {
    fn encode(&self) -> (&'static str, Vec<u8>) {
        let mut extra = Vec::new();
        let kind = match self {
            Self::Session => "session",
            Self::X11 {
                originator,
                originator_port,
            } => {
                extra.put_string(originator);
                extra.put_u32(*originator_port);
                "x11"
            }
            Self::DirectTcpip {
                host,
                port,
                originator,
                originator_port,
            }
            | Self::ForwardedTcpip {
                address: host,
                port,
                originator,
                originator_port,
            } => {
                extra.put_string(host);
                extra.put_u32(*port);
                extra.put_string(originator);
                extra.put_u32(*originator_port);
                if matches!(self, Self::DirectTcpip { .. }) {
                    "direct-tcpip"
                } else {
                    "forwarded-tcpip"
                }
            }
            Self::DirectStreamlocal(path) => {
                extra.put_string(path);
                extra.put_string("");
                extra.put_u32(0);
                "direct-streamlocal@openssh.com"
            }
            Self::ForwardedStreamlocal(path) => {
                extra.put_string(path);
                extra.put_string("");
                "forwarded-streamlocal@openssh.com"
            }
            Self::Agent => "auth-agent@openssh.com",
        };
        (kind, extra)
    }
}

pub(crate) struct ChannelState {
    pub(crate) remote_id: u32,
    awaiting: Awaiting,
    pub(crate) remote_max_packet: u32,
    pub(crate) window: Arc<Window>,
    local_window: u32,
    sender: mpsc::Sender<ChannelMsg>,
    /// Data given to the reader, buffered or kept, and not yet taken: it
    /// counts against the window we grant.
    unread: Arc<AtomicUsize>,
    /// Messages the channel's reader hasn't room for yet.
    overflow: Overflow,
    /// Data sent through the session, waiting for window.
    pending: VecDeque<Pending>,
    /// Messages waiting for the open to be confirmed.
    held: Vec<Vec<u8>>,
    /// What's still pending of the handler's answers to this channel's
    /// data, and whether that holds its window back.
    answers: usize,
    withheld: bool,
    /// Whether it's in [`Connection::stalled`].
    stalled: bool,
    eof: Phase,
    peer_eof: bool,
    close: Phase,
}

struct Pending {
    ext: Option<u32>,
    data: Bytes,
    /// The channel whose data the handler was answering with it.
    answers: Option<ChannelId>,
}

/// What a queued message costs, for the limits on queued bytes.
const fn cost(len: usize) -> usize {
    len.saturating_add(64)
}

/// Whose confirmation of a channel's open is still to come.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Awaiting {
    /// We opened it.
    Peer,
    /// The peer opened it; the handler hasn't accepted it yet.
    Us,
    Nobody,
}

/// Where a channel's EOF or close is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Open,
    /// After the pending data.
    Pending,
    Sent,
}

/// A connection-layer message, parsed; window and close bookkeeping done.
#[derive(Debug)]
pub(crate) enum Incoming {
    Open {
        kind: String,
        remote_id: u32,
        window: u32,
        max_packet: u32,
        data: Vec<u8>,
    },
    OpenConfirmation {
        id: ChannelId,
        max_packet: u32,
        window: u32,
    },
    OpenFailure {
        id: ChannelId,
        reason: ChannelOpenFailure,
        description: String,
        language: String,
    },
    WindowAdjust {
        id: ChannelId,
        new_size: u32,
    },
    Data {
        id: ChannelId,
        data: Bytes,
    },
    ExtendedData {
        id: ChannelId,
        ext: u32,
        data: Bytes,
    },
    Eof(ChannelId),
    Close(ChannelId),
    /// Data or EOF after the peer's EOF, dropped as by OpenSSH.
    Ignored,
    Request {
        id: ChannelId,
        kind: String,
        want_reply: bool,
        data: Vec<u8>,
    },
    Success(ChannelId),
    Failure(ChannelId),
    GlobalRequest {
        name: String,
        want_reply: bool,
        data: Vec<u8>,
    },
    GlobalSuccess(Vec<u8>),
    GlobalFailure,
}

/// The most channel data a packet carries either way, whatever a side
/// asks for: the rest of [`crate::packet::MAX_PACKET_LEN`] covers the
/// message header, padding and compression's growth.
pub(crate) const MAX_CHANNEL_PACKET: u32 = 255 * 1024;

/// Open channels at most, so unread windows hold at most this many times
/// `window_size`. The peer's opens past it fail with
/// [`ChannelOpenFailure::ResourceShortage`] before the handler hears of
/// them.
pub(crate) const MAX_CHANNELS: usize = 1024;

/// Bytes waiting for windows or confirmations, over all channels, past
/// which the application's commands wait. Lower, and one channel whose peer
/// doesn't read would stop the others; higher, and what a confirmation
/// releases at once would overrun the transport's queue.
const PENDING_HIGH: usize = 32 << 20;
/// Handler callbacks can still enqueue while application commands wait.
const PENDING_MAX: usize = 64 << 20;
/// Even keepalives need a slot to preserve reply order.
const MAX_GLOBAL_REPLIES: usize = 1024;
/// A handler's unsent answers to a channel's data past which the channel's
/// window isn't refilled, unless the window is larger: otherwise echoing
/// to a peer that doesn't read queues without end.
const ANSWERS_MAX: usize = 1 << 20;

pub(crate) struct Connection {
    pub(crate) transport: Transport,
    /// The channel whose data the handler is being given.
    pub(crate) answering: Option<ChannelId>,
    channels: BTreeMap<u32, ChannelState>,
    /// Channels whose pending data waits for the transport to be less
    /// busy, in turn.
    stalled: VecDeque<ChannelId>,
    /// Channels with overflow.
    backlogged: BTreeSet<ChannelId>,
    /// Channels whose withheld window may be due.
    refills: BTreeSet<ChannelId>,
    /// The cost of every pending and held message.
    queued: usize,
    next_id: u32,
    pub(crate) window_size: u32,
    pub(crate) max_packet_size: u32,
    buffer_size: usize,
    drained: mpsc::Sender<()>,
    /// Readers of removed channels, still owed the messages kept for them.
    draining: Vec<(mpsc::Sender<ChannelMsg>, Overflow)>,
    replies: VecDeque<GlobalReply>,
}

#[derive(Default)]
struct Overflow {
    messages: VecDeque<ChannelMsg>,
    bytes: usize,
}

/// Whether all messages went through or the reader is gone.
fn hand_over(sender: &mpsc::Sender<ChannelMsg>, kept: &mut Overflow) -> bool {
    while let Some(msg) = kept.messages.pop_front() {
        let bytes = weight(&msg);
        match sender.try_send(msg) {
            Ok(()) => kept.bytes = kept.bytes.saturating_sub(bytes),
            Err(mpsc::error::TrySendError::Full(msg)) => {
                kept.messages.push_front(msg);
                return false;
            }
            Err(mpsc::error::TrySendError::Closed(_)) => *kept = Overflow::default(),
        }
    }
    true
}

/// Channel operations on a channel that's gone are dropped: the channel
/// may close while a message to it is in flight.
pub(crate) fn ignore_closed<T>(result: Result<T, Error>) -> Result<(), Error> {
    match result {
        Ok(_) | Err(Error::WrongChannel) => Ok(()),
        Err(e) => Err(e),
    }
}

/// Messages kept for a reader that's behind, past its buffer, and their
/// bytes besides data. Data, which our window bounds, and window changes
/// merge into the last of their kind, so only a flood of requests or
/// replies gets here.
const MAX_OVERFLOW: usize = 1024;
const MAX_OVERFLOW_BYTES: usize = 1 << 20;

/// The bytes a message other than data holds.
fn weight(msg: &ChannelMsg) -> usize {
    match msg {
        ChannelMsg::RequestPty {
            term,
            terminal_modes,
            ..
        } => term
            .len()
            .saturating_add(terminal_modes.len().saturating_mul(8)),
        ChannelMsg::Exec { command, .. } => command.len(),
        ChannelMsg::RequestSubsystem { name, .. } => name.len(),
        ChannelMsg::RequestX11 {
            x11_authentication_protocol,
            x11_authentication_cookie,
            ..
        } => x11_authentication_protocol
            .len()
            .saturating_add(x11_authentication_cookie.len()),
        ChannelMsg::SetEnv {
            variable_name,
            variable_value,
            ..
        } => variable_name.len().saturating_add(variable_value.len()),
        ChannelMsg::Signal { signal } => signal.name().len(),
        ChannelMsg::ExitSignal {
            signal_name,
            error_message,
            lang_tag,
            ..
        } => signal_name
            .name()
            .len()
            .saturating_add(error_message.len())
            .saturating_add(lang_tag.len()),
        _ => 0,
    }
}

/// Whether `a` and `b` are of one stream, so that one can join the other.
fn mergeable(a: &ChannelMsg, b: &ChannelMsg) -> bool {
    match (a, b) {
        (ChannelMsg::Data { .. }, ChannelMsg::Data { .. })
        | (ChannelMsg::WindowAdjusted { .. }, ChannelMsg::WindowAdjusted { .. }) => true,
        (ChannelMsg::ExtendedData { ext: a, .. }, ChannelMsg::ExtendedData { ext: b, .. }) => {
            a == b
        }
        _ => false,
    }
}

fn keep(overflow: &mut Overflow, msg: ChannelMsg) -> Result<(), Error> {
    let join = |kept: &mut Bytes, more: &[u8]| {
        let mut joined = BytesMut::from(core::mem::take(kept));
        joined.extend_from_slice(more);
        *kept = joined.freeze();
    };
    // Streams may pass each other, never another message.
    let last = overflow
        .messages
        .iter_mut()
        .rev()
        .take_while(|kept| {
            matches!(
                kept,
                ChannelMsg::Data { .. }
                    | ChannelMsg::ExtendedData { .. }
                    | ChannelMsg::WindowAdjusted { .. }
            )
        })
        .find(|kept| mergeable(kept, &msg));
    match (last, msg) {
        (
            Some(ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. }),
            ChannelMsg::Data { data: more } | ChannelMsg::ExtendedData { data: more, .. },
        ) => join(data, &more),
        (
            Some(ChannelMsg::WindowAdjusted { new_size }),
            ChannelMsg::WindowAdjusted { new_size: newer },
        ) => *new_size = newer,
        (_, msg) => {
            let bytes = overflow.bytes.saturating_add(weight(&msg));
            if overflow.messages.len() >= MAX_OVERFLOW || bytes > MAX_OVERFLOW_BYTES {
                return Err(Error::Inconsistent);
            }
            overflow.bytes = bytes;
            overflow.messages.push_back(msg);
        }
    }
    Ok(())
}

fn utf8(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

impl Connection {
    /// The connection, and the receiver its channel readers wake when they
    /// make room.
    pub(crate) fn new(
        transport: Transport,
        window_size: u32,
        max_packet_size: u32,
        buffer_size: usize,
    ) -> (Self, mpsc::Receiver<()>) {
        let (drained, drained_rx) = mpsc::channel(1);
        let conn = Self {
            transport,
            answering: None,
            channels: BTreeMap::new(),
            stalled: VecDeque::new(),
            backlogged: BTreeSet::new(),
            refills: BTreeSet::new(),
            queued: 0,
            next_id: 0,
            window_size,
            max_packet_size: max_packet_size.min(MAX_CHANNEL_PACKET),
            buffer_size: buffer_size.max(1),
            drained,
            draining: Vec::new(),
            replies: VecDeque::new(),
        };
        (conn, drained_rx)
    }

    fn send(&mut self, payload: Vec<u8>) -> Result<(), Error> {
        self.transport.send(payload)
    }

    /// Whether the application's commands should wait.
    pub(crate) const fn is_busy(&self) -> bool {
        self.transport.is_busy() || self.queued >= PENDING_HIGH
    }

    /// Sends `number` and what `body` writes on a channel. Until the open
    /// is confirmed it's held; after our close it's dropped (RFC 4254
    /// §5.3).
    fn send_on(
        &mut self,
        id: ChannelId,
        number: u8,
        body_len: usize,
        body: impl FnOnce(&mut Vec<u8>),
    ) -> Result<(), Error> {
        let queued = self.queued;
        let state = self.channel(id)?;
        if state.close == Phase::Sent {
            return Ok(());
        }
        let mut p = Vec::with_capacity(body_len.saturating_add(5));
        p.push(number);
        p.put_u32(state.remote_id);
        body(&mut p);
        if state.awaiting == Awaiting::Nobody {
            return self.send(p);
        }
        let total = queued.saturating_add(cost(p.len()));
        if total > PENDING_MAX {
            return Err(Error::Inconsistent);
        }
        state.held.push(p);
        self.queued = total;
        Ok(())
    }

    /// Sends what was held for the open's confirmation.
    fn confirmed(&mut self, id: ChannelId) -> Result<(), Error> {
        let state = self.channel(id)?;
        state.awaiting = Awaiting::Nobody;
        let remote = state.remote_id.to_be_bytes();
        for mut p in core::mem::take(&mut state.held) {
            self.queued = self.queued.saturating_sub(cost(p.len()));
            // The recipient wasn't known when it was made.
            p.get_mut(1..5)
                .ok_or(Error::Inconsistent)?
                .copy_from_slice(&remote);
            self.send(p)?;
        }
        self.flush_pending(id).map(|_| ())
    }

    /// Accounts for pending bytes that left the queue.
    fn unqueue(&mut self, answers: Option<ChannelId>, bytes: usize) {
        self.queued = self.queued.saturating_sub(bytes);
        if let Some(id) = answers
            && let Some(state) = self.channels.get_mut(&id.0)
        {
            state.answers = state.answers.saturating_sub(bytes);
            if state.withheld && self.refills.insert(id) {
                self.drained.try_send(()).ok();
            }
        }
    }

    fn drop_pending(&mut self, pending: VecDeque<Pending>) {
        for entry in pending {
            self.unqueue(entry.answers, cost(entry.data.len()));
        }
    }

    /// Whether [`MAX_CHANNELS`] are open or still draining.
    fn is_full(&mut self) -> bool {
        if self.channels.len().saturating_add(self.draining.len()) < MAX_CHANNELS {
            return false;
        }
        self.draining.retain(|(sender, _)| !sender.is_closed());
        self.channels.len().saturating_add(self.draining.len()) >= MAX_CHANNELS
    }

    fn channel(&mut self, id: ChannelId) -> Result<&mut ChannelState, Error> {
        self.channels.get_mut(&id.0).ok_or(Error::WrongChannel)
    }

    pub(crate) fn channel_state(&self, id: ChannelId) -> Option<&ChannelState> {
        self.channels.get(&id.0)
    }

    /// Whether the peer's `CHANNEL_OPEN` from `remote_id` fits under
    /// [`MAX_CHANNELS`]; if not, it's refused here.
    pub(crate) fn admit_open(&mut self, remote_id: u32) -> Result<bool, Error> {
        if !self.is_full() {
            return Ok(true);
        }
        let reason = ChannelOpenFailure::ResourceShortage;
        self.send_open_failure(remote_id, &reason, "too many channels", "")?;
        Ok(false)
    }

    /// A new channel entry; `remote` is the peer's id, window and maximum
    /// packet for channels the peer opened.
    pub(crate) fn new_channel(
        &mut self,
        remote: Option<(u32, u32, u32)>,
    ) -> (ChannelId, ChannelReadHalf, Arc<Window>) {
        while self.channels.contains_key(&self.next_id) {
            self.next_id = self.next_id.wrapping_add(1);
        }
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        let (remote_id, window, remote_max_packet) = remote.unwrap_or_default();
        let (sender, receiver) = mpsc::channel(self.buffer_size);
        let unread = Arc::new(AtomicUsize::new(0));
        let window = Window::new(window);
        self.channels.insert(
            id,
            ChannelState {
                remote_id,
                awaiting: if remote.is_some() {
                    Awaiting::Us
                } else {
                    Awaiting::Peer
                },
                remote_max_packet,
                window: window.clone(),
                local_window: self.window_size,
                sender,
                unread: unread.clone(),
                overflow: Overflow::default(),
                pending: VecDeque::new(),
                held: Vec::new(),
                answers: 0,
                withheld: false,
                stalled: false,
                eof: Phase::Open,
                peer_eof: false,
                close: Phase::Open,
            },
        );
        let read_half = ChannelReadHalf {
            receiver,
            drained: self.drained.clone(),
            unread,
            remainder: None,
            eof: false,
        };
        (ChannelId(id), read_half, window)
    }

    pub(crate) fn remove_channel(&mut self, id: ChannelId) {
        if let Some(state) = self.channels.remove(&id.0) {
            state.window.close();
            self.backlogged.remove(&id);
            self.refills.remove(&id);
            for p in &state.held {
                self.queued = self.queued.saturating_sub(cost(p.len()));
            }
            self.drop_pending(state.pending);
            if !state.overflow.messages.is_empty() {
                self.draining.push((state.sender, state.overflow));
            }
        }
    }

    /// Asks the peer to open a channel; its reader gets what arrives.
    pub(crate) fn open(
        &mut self,
        kind: &OpenKind,
    ) -> Result<(ChannelId, ChannelReadHalf, Arc<Window>), Error> {
        if self.is_full() {
            return Err(Error::ChannelOpenFailure(
                ChannelOpenFailure::ResourceShortage,
            ));
        }
        let (id, read_half, window) = self.new_channel(None);
        let (name, extra) = kind.encode();
        let mut p = vec![msg::CHANNEL_OPEN];
        p.put_string(name);
        p.put_u32(id.0);
        p.put_u32(self.window_size);
        p.put_u32(self.max_packet_size);
        p.put_bytes(&extra);
        self.send(p)?;
        Ok((id, read_half, window))
    }

    /// [`Self::open`] for a handler, which hears of the channel through its
    /// callbacks rather than a reader.
    pub(crate) fn open_detached(&mut self, kind: &OpenKind) -> Result<ChannelId, Error> {
        self.open(kind).map(|(id, ..)| id)
    }

    pub(crate) fn send_open_confirmation(&mut self, id: ChannelId) -> Result<(), Error> {
        let (window_size, max_packet) = (self.window_size, self.max_packet_size);
        let remote = self.channel(id)?.remote_id;
        let mut p = vec![msg::CHANNEL_OPEN_CONFIRMATION];
        p.put_u32(remote);
        p.put_u32(id.0);
        p.put_u32(window_size);
        p.put_u32(max_packet);
        self.send(p)?;
        self.confirmed(id)
    }

    /// Sends the handler's decision on a channel the peer opened.
    pub(crate) fn open_reply(&mut self, reply: OpenReply) -> Result<(), Error> {
        let Some(remote_id) = self.channel_state(reply.id).map(|s| s.remote_id) else {
            return Ok(());
        };
        match reply.result {
            Ok(()) => self.send_open_confirmation(reply.id),
            Err(reason) => {
                self.send_open_failure(remote_id, &reason, reason.description(), "")?;
                self.remove_channel(reply.id);
                Ok(())
            }
        }
    }

    pub(crate) fn send_open_failure(
        &mut self,
        remote_id: u32,
        reason: &ChannelOpenFailure,
        description: &str,
        language: &str,
    ) -> Result<(), Error> {
        let mut p = vec![msg::CHANNEL_OPEN_FAILURE];
        p.put_u32(remote_id);
        p.put_u32(reason.code());
        p.put_string(description);
        p.put_string(language);
        self.send(p)
    }

    /// Sends `data` as the window allows; the rest waits for
    /// `SSH_MSG_CHANNEL_WINDOW_ADJUST`.
    pub(crate) fn data(
        &mut self,
        id: ChannelId,
        ext: Option<u32>,
        data: Bytes,
    ) -> Result<(), Error> {
        let answers = self.answering;
        let cost = cost(data.len());
        let total = self.queued.saturating_add(cost);
        let state = self.channel(id)?;
        if state.eof != Phase::Open || state.close != Phase::Open {
            return Err(Error::WrongChannel);
        }
        if data.is_empty() {
            return Ok(());
        }
        if total > PENDING_MAX {
            return Err(Error::Inconsistent);
        }
        let first = state.pending.is_empty();
        state.pending.push_back(Pending { ext, data, answers });
        self.queued = total;
        if let Some(source) = answers
            && let Some(source) = self.channels.get_mut(&source.0)
        {
            source.answers = source.answers.saturating_add(cost);
        }
        // A blocked head resumes on window adjustment, confirmation or transport drain.
        if first {
            self.flush_pending(id)?;
        }
        Ok(())
    }

    /// Sends data whose window the channel already took.
    fn send_data_now(&mut self, id: ChannelId, ext: Option<u32>, data: &[u8]) -> Result<(), Error> {
        let number = match ext {
            None => msg::CHANNEL_DATA,
            Some(_) => msg::CHANNEL_EXTENDED_DATA,
        };
        self.send_on(id, number, data.len().saturating_add(8), |p| {
            if let Some(ext) = ext {
                p.put_u32(ext);
            }
            p.put_string(data);
        })
    }

    /// Sends data a writer took window for, unless it was queued behind
    /// our EOF or close.
    fn send_written(&mut self, id: ChannelId, ext: Option<u32>, data: &[u8]) -> Result<(), Error> {
        let state = self.channel(id)?;
        if state.eof != Phase::Open || state.close != Phase::Open {
            return Err(Error::WrongChannel);
        }
        self.send_data_now(id, ext, data)
    }

    /// Sends pending data, then any deferred EOF and close; how many bytes
    /// went out. Data waits while the transport is busy:
    /// [`Self::flush_stalled`] resumes it.
    pub(crate) fn flush_pending(&mut self, id: ChannelId) -> Result<usize, Error> {
        let mut sent = 0usize;
        loop {
            if self.transport.is_busy() && self.has_pending_data(id) {
                let state = self.channel(id)?;
                if !core::mem::replace(&mut state.stalled, true) {
                    self.stalled.push_back(id);
                }
                return Ok(sent);
            }
            let state = self.channel(id)?;
            let max = state.remote_max_packet.max(1);
            let Some(front) = state.pending.front_mut() else {
                break;
            };
            let (ext, answers) = (front.ext, front.answers);
            let n = state
                .window
                .try_take(u32::try_from(front.data.len()).unwrap_or(u32::MAX).min(max));
            if n == 0 {
                return Ok(sent);
            }
            let chunk = front.data.split_to(usize::try_from(n).unwrap_or(0));
            let mut freed = chunk.len();
            if front.data.is_empty() {
                state.pending.pop_front();
                freed = cost(freed);
            }
            self.unqueue(answers, freed);
            sent = sent.saturating_add(chunk.len());
            self.send_data_now(id, ext, &chunk)?;
        }
        let state = self.channel(id)?;
        let (eof, close) = (state.eof == Phase::Pending, state.close == Phase::Pending);
        if eof {
            state.eof = Phase::Open;
            self.eof(id)?;
        }
        if close {
            self.channel(id)?.close = Phase::Open;
            self.close(id)?;
        }
        Ok(sent)
    }

    /// Resumes the data [`Self::flush_pending`] held back, once the
    /// transport isn't busy.
    pub(crate) fn flush_stalled(&mut self) -> Result<(), Error> {
        for _ in 0..self.stalled.len() {
            if self.transport.is_busy() {
                break;
            }
            let Some(id) = self.stalled.pop_front() else {
                break;
            };
            if let Some(state) = self.channels.get_mut(&id.0) {
                state.stalled = false;
                self.flush_pending(id)?;
            }
        }
        Ok(())
    }

    pub(crate) fn has_pending_data(&self, id: ChannelId) -> bool {
        self.channels
            .get(&id.0)
            .is_some_and(|s| !s.pending.is_empty())
    }

    fn simple(&mut self, id: ChannelId, number: u8) -> Result<(), Error> {
        self.send_on(id, number, 0, |_| {})
    }

    pub(crate) fn eof(&mut self, id: ChannelId) -> Result<(), Error> {
        let state = self.channel(id)?;
        if state.eof != Phase::Open || state.close == Phase::Sent {
            return Ok(());
        }
        // No data follows EOF (RFC 4254 §5.3): writers stop here.
        state.window.close();
        if !state.pending.is_empty() {
            state.eof = Phase::Pending;
            return Ok(());
        }
        state.eof = Phase::Sent;
        self.simple(id, msg::CHANNEL_EOF)
    }

    pub(crate) fn close(&mut self, id: ChannelId) -> Result<(), Error> {
        let state = self.channel(id)?;
        if state.close != Phase::Open {
            return Ok(());
        }
        if !state.pending.is_empty() {
            state.close = Phase::Pending;
            return Ok(());
        }
        state.window.close();
        self.simple(id, msg::CHANNEL_CLOSE)?;
        self.channel(id)?.close = Phase::Sent;
        Ok(())
    }

    pub(crate) fn channel_success(&mut self, id: ChannelId) -> Result<(), Error> {
        self.simple(id, msg::CHANNEL_SUCCESS)
    }

    pub(crate) fn channel_failure(&mut self, id: ChannelId) -> Result<(), Error> {
        self.simple(id, msg::CHANNEL_FAILURE)
    }

    pub(crate) fn request(
        &mut self,
        id: ChannelId,
        kind: &str,
        want_reply: bool,
        body: &[u8],
    ) -> Result<(), Error> {
        let len = kind.len().saturating_add(body.len()).saturating_add(5);
        self.send_on(id, msg::CHANNEL_REQUEST, len, |p| {
            p.put_string(kind);
            p.put_bool(want_reply);
            p.put_bytes(body);
        })
    }

    /// Sends a global request; with `reply`, it wants one.
    pub(crate) fn global_request(
        &mut self,
        name: &str,
        body: &[u8],
        reply: Option<GlobalReply>,
    ) -> Result<(), Error> {
        if reply.is_some() && self.replies.len() >= MAX_GLOBAL_REPLIES {
            return Err(Error::Inconsistent);
        }
        let mut p = vec![msg::GLOBAL_REQUEST];
        p.put_string(name);
        p.put_bool(reply.is_some());
        p.put_bytes(body);
        self.send(p)?;
        self.replies.extend(reply);
        Ok(())
    }

    /// Hands `REQUEST_SUCCESS`'s data, or `None` for `REQUEST_FAILURE`, to
    /// the oldest request waiting.
    pub(crate) fn global_reply(&mut self, data: Option<&[u8]>) {
        let Some(reply) = self.replies.pop_front() else {
            return;
        };
        match reply {
            GlobalReply::Forward(tx, port) => {
                let bound = data.map(|d| Reader::new(d).u32().unwrap_or(port));
                tx.send(bound).ok();
            }
            GlobalReply::Done(tx) => drop(tx.send(data.is_some())),
            GlobalReply::Data(tx) => drop(tx.send(data.map(CryptoVec::from_slice))),
            GlobalReply::Ping(tx) => drop(tx.send(())),
            GlobalReply::HostkeysProve(keys, tx) => {
                let result = data.map_or(Err(Error::RequestDenied), |proof| {
                    hostkeys::verify(self.transport.session_id(), &keys, proof)
                });
                drop(tx.send(result));
            }
            GlobalReply::Ignore => {}
        }
    }

    pub(crate) fn request_success(&mut self, body: &[u8]) -> Result<(), Error> {
        let mut p = vec![msg::REQUEST_SUCCESS];
        p.put_bytes(body);
        self.send(p)
    }

    pub(crate) fn request_failure(&mut self) -> Result<(), Error> {
        self.send(vec![msg::REQUEST_FAILURE])
    }

    /// Tops our receive window and the reader's unread data up to `target`
    /// once below half, unless the channel's reader is behind or the
    /// handler's answers to it haven't gone out.
    pub(crate) fn refill(&mut self, id: ChannelId, target: u32) -> Result<(), Error> {
        let state = self.channel(id)?;
        // A dropped reader's buffer is gone with it.
        let unread = if state.sender.is_closed() {
            0
        } else {
            u32::try_from(state.unread.load(Ordering::Relaxed)).unwrap_or(u32::MAX)
        };
        let held = state.local_window.saturating_add(unread);
        let threshold = target.div_ceil(2);
        if !state.overflow.messages.is_empty() || state.close == Phase::Sent || held >= threshold {
            if state.local_window < threshold && unread > 0 {
                // The reader's next read wakes us to try again.
                self.refills.insert(id);
            }
            return Ok(());
        }
        let limit = usize::try_from(target)
            .unwrap_or(usize::MAX)
            .max(ANSWERS_MAX);
        state.withheld = state.answers >= limit;
        if state.withheld {
            return Ok(());
        }
        let grow = target.saturating_sub(held);
        state.local_window = state.local_window.saturating_add(grow);
        self.send_on(id, msg::CHANNEL_WINDOW_ADJUST, 4, |p| p.put_u32(grow))
    }

    /// Hands `msg` to the channel's reader, keeping it if the reader is
    /// full.
    ///
    /// # Errors
    ///
    /// [`Error::Inconsistent`] when the peer floods a reader that's behind.
    pub(crate) fn deliver(&mut self, id: ChannelId, msg: ChannelMsg) -> Result<(), Error> {
        let Some(state) = self.channels.get_mut(&id.0) else {
            return Ok(());
        };
        let len = data_len(&msg);
        state.unread.fetch_add(len, Ordering::Relaxed);
        let msg = if state.overflow.messages.is_empty() {
            match state.sender.try_send(msg) {
                Ok(()) => return Ok(()),
                Err(mpsc::error::TrySendError::Full(msg)) => msg,
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    state.unread.fetch_sub(len, Ordering::Relaxed);
                    return Ok(());
                }
            }
        } else {
            msg
        };
        self.backlogged.insert(id);
        keep(&mut state.overflow, msg)
    }

    /// Retries kept messages; the open channels whose window may be due.
    pub(crate) fn flush_overflow(&mut self) -> BTreeSet<ChannelId> {
        let mut drained = core::mem::take(&mut self.refills);
        let channels = &mut self.channels;
        self.backlogged.retain(|&id| {
            let Some(state) = channels.get_mut(&id.0) else {
                return false;
            };
            if hand_over(&state.sender, &mut state.overflow) {
                drained.insert(id);
                return false;
            }
            true
        });
        self.draining
            .retain_mut(|(sender, kept)| !hand_over(sender, kept));
        drained
    }

    /// Sends what a [`Channel`](crate::Channel) asked for.
    pub(crate) fn send_channel_msg(&mut self, id: ChannelId, msg: ChannelMsg) -> Result<(), Error> {
        match msg {
            ChannelMsg::Data { data } => self.send_written(id, None, &data),
            ChannelMsg::ExtendedData { data, ext } => self.send_written(id, Some(ext), &data),
            ChannelMsg::Eof => self.eof(id),
            ChannelMsg::Close => self.close(id),
            other => match request_body(other) {
                Some((kind, want_reply, body)) => self.request(id, kind, want_reply, &body),
                None => Ok(()),
            },
        }
    }

    /// Parses a connection-layer message and does its bookkeeping. Channel
    /// data is handed on as a slice of `payload`, not a copy.
    pub(crate) fn incoming(&mut self, payload: &Bytes) -> Result<Incoming, Error> {
        let (&number, rest) = payload.split_first().ok_or(Error::Inconsistent)?;
        let mut r = Reader::new(rest);
        let incoming = match number {
            msg::GLOBAL_REQUEST => Incoming::GlobalRequest {
                name: utf8(r.string()?),
                want_reply: r.bool()?,
                data: r.rest().to_vec(),
            },
            msg::REQUEST_SUCCESS => Incoming::GlobalSuccess(r.rest().to_vec()),
            msg::REQUEST_FAILURE => Incoming::GlobalFailure,
            msg::CHANNEL_OPEN => Incoming::Open {
                kind: utf8(r.string()?),
                remote_id: r.u32()?,
                window: r.u32()?,
                max_packet: r.u32()?.min(MAX_CHANNEL_PACKET),
                data: r.rest().to_vec(),
            },
            _ => {
                let id = ChannelId(r.u32()?);
                self.channel_message(number, id, &mut r, payload)?
            }
        };
        Ok(incoming)
    }

    fn channel_message(
        &mut self,
        number: u8,
        id: ChannelId,
        r: &mut Reader<'_>,
        payload: &Bytes,
    ) -> Result<Incoming, Error> {
        let max_packet = self.max_packet_size;
        let state = self.channel(id)?;
        // A channel the peer opened has no messages until we accept it, nor
        // one we opened until the peer answers: a peer that guessed its id
        // would reach the handler for a channel it never accepted.
        let answer = matches!(
            number,
            msg::CHANNEL_OPEN_CONFIRMATION | msg::CHANNEL_OPEN_FAILURE
        );
        let expected = if answer {
            Awaiting::Peer
        } else {
            Awaiting::Nobody
        };
        if state.awaiting != expected {
            return Err(Error::Inconsistent);
        }
        Ok(match number {
            msg::CHANNEL_OPEN_CONFIRMATION => {
                state.remote_id = r.u32()?;
                let window = r.u32()?;
                state.remote_max_packet = r.u32()?.min(MAX_CHANNEL_PACKET);
                let max_packet = state.remote_max_packet;
                state.window.grow(window);
                self.confirmed(id)?;
                Incoming::OpenConfirmation {
                    id,
                    max_packet,
                    window,
                }
            }
            msg::CHANNEL_OPEN_FAILURE => {
                let code = r.u32()?;
                let description = utf8(r.string()?);
                let language = utf8(r.string()?);
                self.remove_channel(id);
                Incoming::OpenFailure {
                    id,
                    reason: ChannelOpenFailure::from_code(code, &description),
                    description,
                    language,
                }
            }
            msg::CHANNEL_WINDOW_ADJUST => {
                let grow = r.u32()?;
                if !state.window.grow(grow) {
                    return Err(Error::Inconsistent);
                }
                let new_size = state.window.available();
                self.flush_pending(id)?;
                Incoming::WindowAdjust { id, new_size }
            }
            msg::CHANNEL_DATA | msg::CHANNEL_EXTENDED_DATA => {
                let ext = if number == msg::CHANNEL_EXTENDED_DATA {
                    Some(r.u32()?)
                } else {
                    None
                };
                let data = r.string()?;
                // As OpenSSH. Readers get a slice of the packet, which would
                // otherwise pin up to 256 KiB per byte of window.
                r.finish()?;
                let len = u32::try_from(data.len()).map_err(|_| Error::Inconsistent)?;
                // RFC 4254 §5.2: the peer may not exceed our window or
                // packet size.
                if len > state.local_window || len > max_packet {
                    return Err(Error::Inconsistent);
                }
                state.local_window = state.local_window.saturating_sub(len);
                if state.peer_eof {
                    return Ok(Incoming::Ignored);
                }
                let data = payload.slice_ref(data);
                match ext {
                    None => Incoming::Data { id, data },
                    Some(ext) => Incoming::ExtendedData { id, ext, data },
                }
            }
            msg::CHANNEL_EOF => {
                if core::mem::replace(&mut state.peer_eof, true) {
                    Incoming::Ignored
                } else {
                    Incoming::Eof(id)
                }
            }
            msg::CHANNEL_CLOSE => {
                if state.close != Phase::Sent {
                    let unsent = core::mem::take(&mut state.pending);
                    state.close = Phase::Open;
                    self.drop_pending(unsent);
                    self.close(id)?;
                }
                Incoming::Close(id)
            }
            msg::CHANNEL_REQUEST => Incoming::Request {
                id,
                kind: utf8(r.string()?),
                want_reply: r.bool()?,
                data: r.rest().to_vec(),
            },
            msg::CHANNEL_SUCCESS => Incoming::Success(id),
            msg::CHANNEL_FAILURE => Incoming::Failure(id),
            _ => return Err(Error::Inconsistent),
        })
    }

    /// Ends every channel, as when the session ends. Readers still get what
    /// was kept for them, then [`ChannelMsg::Close`].
    pub(crate) fn close_all(&mut self) {
        let mut kept = core::mem::take(&mut self.draining);
        for mut state in core::mem::take(&mut self.channels).into_values() {
            state.window.close();
            state.overflow.messages.push_back(ChannelMsg::Close);
            kept.push((state.sender, state.overflow));
        }
        for (sender, mut overflow) in kept {
            if hand_over(&sender, &mut overflow) {
                continue;
            }
            // Ends when the reader has them all or is dropped.
            tokio::spawn(async move {
                for msg in overflow.messages {
                    if sender.send(msg).await.is_err() {
                        break;
                    }
                }
            });
        }
    }
}

/// An aborted session's writers mustn't wait for window forever.
impl Drop for Connection {
    fn drop(&mut self) {
        for state in self.channels.values() {
            state.window.close();
        }
    }
}

/// A channel request's type, `want_reply` and body (RFC 4254 §6), or
/// `None` for messages that aren't requests.
fn request_body(msg: ChannelMsg) -> Option<(&'static str, bool, Vec<u8>)> {
    let mut body = Vec::new();
    let (kind, want_reply) = match msg {
        ChannelMsg::RequestPty {
            want_reply,
            term,
            col_width,
            row_height,
            pix_width,
            pix_height,
            terminal_modes,
        } => {
            body.put_string(term);
            for v in [col_width, row_height, pix_width, pix_height] {
                body.put_u32(v);
            }
            let mut modes = Vec::new();
            for (mode, value) in terminal_modes {
                modes.put_u8(mode.code());
                modes.put_u32(value);
            }
            modes.put_u8(Pty::TTY_OP_END.code());
            body.put_string(modes);
            ("pty-req", want_reply)
        }
        ChannelMsg::RequestShell { want_reply } => ("shell", want_reply),
        ChannelMsg::Exec {
            want_reply,
            command,
        } => {
            body.put_string(command);
            ("exec", want_reply)
        }
        ChannelMsg::Signal { signal } => {
            body.put_string(signal.name());
            ("signal", false)
        }
        ChannelMsg::RequestSubsystem { want_reply, name } => {
            body.put_string(name);
            ("subsystem", want_reply)
        }
        ChannelMsg::RequestX11 {
            want_reply,
            single_connection,
            x11_authentication_protocol,
            x11_authentication_cookie,
            x11_screen_number,
        } => {
            body.put_bool(single_connection);
            body.put_string(x11_authentication_protocol);
            body.put_string(x11_authentication_cookie);
            body.put_u32(x11_screen_number);
            ("x11-req", want_reply)
        }
        ChannelMsg::SetEnv {
            want_reply,
            variable_name,
            variable_value,
        } => {
            body.put_string(variable_name);
            body.put_string(variable_value);
            ("env", want_reply)
        }
        ChannelMsg::WindowChange {
            col_width,
            row_height,
            pix_width,
            pix_height,
        } => {
            for v in [col_width, row_height, pix_width, pix_height] {
                body.put_u32(v);
            }
            ("window-change", false)
        }
        ChannelMsg::AgentForward { want_reply } => ("auth-agent-req@openssh.com", want_reply),
        ChannelMsg::XonXoff { client_can_do } => {
            body.put_bool(client_can_do);
            ("xon-xoff", false)
        }
        ChannelMsg::ExitStatus { exit_status } => {
            body.put_u32(exit_status);
            ("exit-status", false)
        }
        ChannelMsg::ExitSignal {
            signal_name,
            core_dumped,
            error_message,
            lang_tag,
        } => {
            body.put_string(signal_name.name());
            body.put_bool(core_dumped);
            body.put_string(error_message);
            body.put_string(lang_tag);
            ("exit-signal", false)
        }
        _ => return None,
    };
    Some((kind, want_reply, body))
}

/// Parses a channel request body into the message a [`Channel`](crate::Channel)
/// reader gets, where there is one.
pub(crate) fn request_msg(
    kind: &str,
    want_reply: bool,
    data: &[u8],
) -> Result<Option<ChannelMsg>, Error> {
    let mut r = Reader::new(data);
    Ok(Some(match kind {
        "pty-req" => {
            let term = utf8(r.string()?);
            let (col_width, row_height, pix_width, pix_height) =
                (r.u32()?, r.u32()?, r.u32()?, r.u32()?);
            let mut modes = Reader::new(r.string()?);
            let mut terminal_modes = Vec::new();
            while let Ok(code) = modes.u8() {
                // Opcodes 160 to 255 have unknown argument lengths; stop.
                if code == 0 || code >= 160 {
                    break;
                }
                let value = modes.u32()?;
                if let Some(mode) = Pty::from_u8(code) {
                    terminal_modes.push((mode, value));
                }
            }
            ChannelMsg::RequestPty {
                want_reply,
                term,
                col_width,
                row_height,
                pix_width,
                pix_height,
                terminal_modes,
            }
        }
        "shell" => ChannelMsg::RequestShell { want_reply },
        "exec" => ChannelMsg::Exec {
            want_reply,
            command: r.string()?.to_vec(),
        },
        "subsystem" => ChannelMsg::RequestSubsystem {
            want_reply,
            name: utf8(r.string()?),
        },
        "env" => ChannelMsg::SetEnv {
            want_reply,
            variable_name: utf8(r.string()?),
            variable_value: utf8(r.string()?),
        },
        "x11-req" => ChannelMsg::RequestX11 {
            want_reply,
            single_connection: r.bool()?,
            x11_authentication_protocol: utf8(r.string()?),
            x11_authentication_cookie: utf8(r.string()?),
            x11_screen_number: r.u32()?,
        },
        "window-change" => ChannelMsg::WindowChange {
            col_width: r.u32()?,
            row_height: r.u32()?,
            pix_width: r.u32()?,
            pix_height: r.u32()?,
        },
        "signal" => ChannelMsg::Signal {
            signal: Sig::from_name(&utf8(r.string()?)),
        },
        "auth-agent-req@openssh.com" => ChannelMsg::AgentForward { want_reply },
        "xon-xoff" => ChannelMsg::XonXoff {
            client_can_do: r.bool()?,
        },
        "exit-status" => ChannelMsg::ExitStatus {
            exit_status: r.u32()?,
        },
        "exit-signal" => ChannelMsg::ExitSignal {
            signal_name: Sig::from_name(&utf8(r.string()?)),
            core_dumped: r.bool()?,
            error_message: utf8(r.string()?),
            lang_tag: utf8(r.string()?),
        },
        _ => return Ok(None),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn connection() -> Connection {
        let transport = Transport::new(
            b"SSH-2.0-test".to_vec(),
            crate::Preferred::DEFAULT,
            crate::Limits::default(),
            None,
        )
        .unwrap();
        Connection::new(transport, 1, 1, 1).0
    }

    #[test]
    fn one_byte_window_refills_once_after_reader_drains() {
        let mut conn = connection();
        let (id, mut reader, _) = conn.new_channel(Some((rand::random(), 1, 1)));
        conn.send_open_confirmation(id).unwrap();
        conn.deliver(id, ChannelMsg::Success).unwrap();
        let data = Bytes::from(vec![rand::random()]);
        conn.channel(id).unwrap().local_window = 0;
        conn.deliver(id, ChannelMsg::Data { data }).unwrap();
        conn.refill(id, 1).unwrap();
        reader.receiver.try_recv().unwrap();
        assert_eq!(conn.flush_overflow(), BTreeSet::from([id]));
        conn.refill(id, 1).unwrap();
        assert_eq!(conn.channel(id).unwrap().local_window, 0);
        drop(reader);
        for id in conn.flush_overflow() {
            conn.refill(id, 1).unwrap();
        }
        assert_eq!(conn.channel(id).unwrap().local_window, 1);
    }

    #[test]
    fn pending_limit_counts_held_requests_and_releases_on_close() {
        let mut conn = connection();
        let (id, _, _) = conn.new_channel(None);
        let chunk = Bytes::from(vec![rand::random(); (1 << 20) - cost(0)]);
        for _ in 0..64 {
            conn.data(id, None, chunk.clone()).unwrap();
        }
        assert_eq!(conn.queued, PENDING_MAX);
        assert!(conn.data(id, None, chunk).is_err());
        assert!(conn.send_on(id, msg::CHANNEL_SUCCESS, 0, |_| {}).is_err());
        conn.remove_channel(id);
        assert_eq!(conn.queued, 0);
    }

    #[test]
    fn global_reply_limit_allows_no_reply_requests_and_recovers() {
        let mut conn = connection();
        let ping = |conn: &mut Connection| {
            conn.global_request("keepalive@openssh.com", &[], Some(GlobalReply::Ignore))
        };
        for _ in 0..MAX_GLOBAL_REPLIES {
            ping(&mut conn).unwrap();
        }
        assert!(ping(&mut conn).is_err());
        conn.global_request("test", &[], None).unwrap();
        conn.global_reply(None);
        ping(&mut conn).unwrap();
        assert_eq!(conn.replies.len(), MAX_GLOBAL_REPLIES);
    }

    #[test]
    fn partial_drain_releases_only_delivered_bytes() {
        let mut kept = Overflow::default();
        let request = |n| ChannelMsg::Exec {
            want_reply: false,
            command: vec![0; n],
        };
        let first = rand::random_range(1..MAX_OVERFLOW_BYTES);
        keep(&mut kept, request(first)).unwrap();
        keep(&mut kept, request(MAX_OVERFLOW_BYTES - first)).unwrap();
        let (sender, _reader) = mpsc::channel(1);
        assert!(!hand_over(&sender, &mut kept));
        keep(&mut kept, request(first)).unwrap();
        assert!(keep(&mut kept, request(1)).is_err());
    }

    #[test]
    fn overflow_merges_data_and_bounds_the_rest() {
        let mut kept = Overflow::default();
        let mut sent = Vec::new();
        for _ in 0..rand::random_range(MAX_OVERFLOW..4 * MAX_OVERFLOW) {
            let chunk: Vec<u8> = (0..rand::random_range(0..8))
                .map(|_| rand::random())
                .collect();
            sent.extend_from_slice(&chunk);
            let data = Bytes::from(chunk);
            keep(&mut kept, ChannelMsg::Data { data }).unwrap();
        }
        let new_size = rand::random();
        for size in [rand::random(), new_size] {
            keep(&mut kept, ChannelMsg::WindowAdjusted { new_size: size }).unwrap();
        }
        assert!(matches!(&kept.messages[0], ChannelMsg::Data { data } if *data == sent));
        assert!(
            matches!(kept.messages[1], ChannelMsg::WindowAdjusted { new_size: n } if n == new_size)
        );

        while kept.messages.len() < MAX_OVERFLOW {
            keep(&mut kept, ChannelMsg::Success).unwrap();
        }
        assert!(keep(&mut kept, ChannelMsg::Success).is_err());
    }
}
