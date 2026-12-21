//! Channels (RFC 4254 §5), as russh exposes them.

use std::future::Future;
use std::io;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, ready};

use bytes::{Buf as _, Bytes};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, mpsc};

use crate::{ChannelId, ChannelOpenFailure, Error, Pty, Sig};

/// A message to or from a channel.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum ChannelMsg {
    /// The channel opened.
    Open {
        /// The channel.
        id: ChannelId,
        /// The peer's maximum packet size.
        max_packet_size: u32,
        /// The peer's initial window.
        window_size: u32,
    },
    /// Data.
    Data {
        /// The data.
        data: Bytes,
    },
    /// Extended data, such as stderr (`ext == 1`).
    ExtendedData {
        /// The data.
        data: Bytes,
        /// The data type code.
        ext: u32,
    },
    /// End of data.
    Eof,
    /// The channel closed.
    Close,
    /// A pseudo-terminal request.
    RequestPty {
        /// Whether a reply is wanted.
        want_reply: bool,
        /// `TERM`.
        term: String,
        /// Columns.
        col_width: u32,
        /// Rows.
        row_height: u32,
        /// Width in pixels.
        pix_width: u32,
        /// Height in pixels.
        pix_height: u32,
        /// Terminal modes.
        terminal_modes: Vec<(Pty, u32)>,
    },
    /// A shell request.
    RequestShell {
        /// Whether a reply is wanted.
        want_reply: bool,
    },
    /// A command execution request.
    Exec {
        /// Whether a reply is wanted.
        want_reply: bool,
        /// The command.
        command: Vec<u8>,
    },
    /// A signal.
    Signal {
        /// The signal.
        signal: Sig,
    },
    /// A subsystem request, such as `sftp`.
    RequestSubsystem {
        /// Whether a reply is wanted.
        want_reply: bool,
        /// The subsystem.
        name: String,
    },
    /// An X11 forwarding request.
    RequestX11 {
        /// Whether a reply is wanted.
        want_reply: bool,
        /// Whether to forward one connection only.
        single_connection: bool,
        /// The authentication protocol.
        x11_authentication_protocol: String,
        /// The authentication cookie.
        x11_authentication_cookie: String,
        /// The screen number.
        x11_screen_number: u32,
    },
    /// An environment variable.
    SetEnv {
        /// Whether a reply is wanted.
        want_reply: bool,
        /// The name.
        variable_name: String,
        /// The value.
        variable_value: String,
    },
    /// The terminal was resized.
    WindowChange {
        /// Columns.
        col_width: u32,
        /// Rows.
        row_height: u32,
        /// Width in pixels.
        pix_width: u32,
        /// Height in pixels.
        pix_height: u32,
    },
    /// An agent forwarding request.
    AgentForward {
        /// Whether a reply is wanted.
        want_reply: bool,
    },
    /// Flow control by the client (`xon-xoff`).
    XonXoff {
        /// Whether the client may do flow control.
        client_can_do: bool,
    },
    /// The command's exit status.
    ExitStatus {
        /// The status.
        exit_status: u32,
    },
    /// The command was killed by a signal.
    ExitSignal {
        /// The signal.
        signal_name: Sig,
        /// Whether core was dumped.
        core_dumped: bool,
        /// The error message.
        error_message: String,
        /// Its language tag.
        lang_tag: String,
    },
    /// The peer's window grew.
    WindowAdjusted {
        /// The new window.
        new_size: u32,
    },
    /// A request succeeded.
    Success,
    /// A request failed.
    Failure,
    /// The channel failed to open.
    OpenFailure(ChannelOpenFailure),
}

/// The peer's receive window, shared between a channel's writers and the
/// session, which grows it on `SSH_MSG_CHANNEL_WINDOW_ADJUST`.
#[derive(Debug, Default)]
pub(crate) struct Window {
    size: Mutex<WindowSize>,
    notify: Notify,
}

#[derive(Debug, Default)]
struct WindowSize {
    available: u32,
    closed: bool,
}

impl Window {
    pub(crate) fn new(size: u32) -> Arc<Self> {
        Arc::new(Self {
            size: Mutex::new(WindowSize {
                available: size,
                closed: false,
            }),
            notify: Notify::new(),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, WindowSize> {
        self.size.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn available(&self) -> u32 {
        self.lock().available
    }

    /// Waits for some window, taking none; `false` once the channel closed.
    async fn ready(&self) -> bool {
        loop {
            let notified = self.notify.notified();
            {
                let size = self.lock();
                if size.closed {
                    return false;
                }
                if size.available > 0 {
                    return true;
                }
            }
            notified.await;
        }
    }

    /// Takes up to `max` bytes of window without waiting.
    pub(crate) fn try_take(&self, max: u32) -> u32 {
        let mut size = self.lock();
        let n = size.available.min(max);
        size.available = size.available.saturating_sub(n);
        n
    }

    /// Grows the window; `false` if it would pass `2^32 - 1`.
    pub(crate) fn grow(&self, n: u32) -> bool {
        let grown = self.add(n);
        self.notify.notify_waiters();
        grown
    }

    fn add(&self, n: u32) -> bool {
        let mut size = self.lock();
        let Some(grown) = size.available.checked_add(n) else {
            return false;
        };
        size.available = grown;
        true
    }

    pub(crate) fn close(&self) {
        self.lock().closed = true;
        self.notify.notify_waiters();
    }
}

/// The bytes of data `msg` carries.
pub(crate) const fn data_len(msg: &ChannelMsg) -> usize {
    match msg {
        ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. } => data.len(),
        _ => 0,
    }
}

/// The receiving half of a channel.
#[derive(Debug)]
pub struct ChannelReadHalf {
    pub(crate) receiver: mpsc::Receiver<ChannelMsg>,
    /// Wakes the session when a stalled channel drains.
    pub(crate) drained: mpsc::Sender<()>,
    /// Data bytes the session handed over that haven't been taken.
    pub(crate) unread: Arc<AtomicUsize>,
    /// Unread tail of a short stream read, shared with subsequent readers.
    pub(crate) remainder: Option<(Option<u32>, Bytes)>,
    /// Readers saw the end of the data.
    pub(crate) eof: bool,
}

impl Drop for ChannelReadHalf {
    fn drop(&mut self) {
        // The session then drops what it kept and refills the window.
        self.receiver.close();
        self.drained.try_send(()).ok();
    }
}

impl ChannelReadHalf {
    fn poll_message(&mut self, cx: &mut Context<'_>) -> Poll<Option<ChannelMsg>> {
        match self.remainder.take() {
            Some((ext, data)) => Poll::Ready(Some(data_msg(ext, data))),
            None => self.receiver.poll_recv(cx),
        }
    }

    /// The next message, including any unread tail from a previous reader,
    /// or `None` once the session ended.
    pub async fn wait(&mut self) -> Option<ChannelMsg> {
        let msg = std::future::poll_fn(|cx| self.poll_message(cx)).await;
        self.took(msg.as_ref().map_or(0, data_len));
        self.eof |= matches!(msg, Some(ChannelMsg::Eof | ChannelMsg::Close) | None);
        msg
    }

    fn took(&self, bytes: usize) {
        if bytes != 0 {
            self.unread.fetch_sub(bytes, Ordering::Relaxed);
        }
        self.drained.try_send(()).ok();
    }

    /// A reader of the channel's data.
    pub fn make_reader(&mut self) -> impl AsyncRead + '_ {
        self.make_reader_ext(None)
    }

    /// A reader of the channel's data (`None`) or extended data `ext`.
    pub fn make_reader_ext(&mut self, ext: Option<u32>) -> impl AsyncRead + '_ {
        ChannelReader { half: self, ext }
    }
}

/// The sending half of a channel.
pub struct ChannelWriteHalf<S: From<(ChannelId, ChannelMsg)>> {
    pub(crate) id: ChannelId,
    pub(crate) sender: mpsc::Sender<S>,
    pub(crate) max_packet_size: u32,
    pub(crate) window: Arc<Window>,
}

impl<S: From<(ChannelId, ChannelMsg)>> core::fmt::Debug for ChannelWriteHalf<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ChannelWriteHalf")
            .field("id", &self.id)
            .field("max_packet_size", &self.max_packet_size)
            .finish_non_exhaustive()
    }
}

impl<S: From<(ChannelId, ChannelMsg)>> Clone for ChannelWriteHalf<S> {
    fn clone(&self) -> Self {
        Self {
            id: self.id,
            sender: self.sender.clone(),
            max_packet_size: self.max_packet_size,
            window: self.window.clone(),
        }
    }
}

impl<S: From<(ChannelId, ChannelMsg)> + Send + 'static> ChannelWriteHalf<S> {
    /// The channel.
    #[must_use]
    pub const fn id(&self) -> ChannelId {
        self.id
    }

    /// How much data can be sent now: the peer's window, at most a packet.
    #[allow(
        clippy::unused_async,
        clippy::unused_async_trait_impl,
        reason = "russh's signature"
    )]
    pub async fn writable_packet_size(&self) -> usize {
        usize::try_from(self.window.available().min(self.max_packet_size)).unwrap_or(0)
    }

    async fn send_msg(&self, msg: ChannelMsg) -> Result<(), Error> {
        self.sender
            .send(S::from((self.id, msg)))
            .await
            .map_err(|_| Error::SendError)
    }

    /// Requests a pseudo-terminal.
    ///
    /// # Errors
    ///
    /// If the session ended or the channel closed.
    #[allow(clippy::too_many_arguments, reason = "as in russh")]
    pub async fn request_pty(
        &self,
        want_reply: bool,
        term: &str,
        col_width: u32,
        row_height: u32,
        pix_width: u32,
        pix_height: u32,
        terminal_modes: &[(Pty, u32)],
    ) -> Result<(), Error> {
        self.send_msg(ChannelMsg::RequestPty {
            want_reply,
            term: term.to_owned(),
            col_width,
            row_height,
            pix_width,
            pix_height,
            terminal_modes: terminal_modes.to_vec(),
        })
        .await
    }

    /// Requests a shell.
    ///
    /// # Errors
    ///
    /// If the session ended or the channel closed.
    pub async fn request_shell(&self, want_reply: bool) -> Result<(), Error> {
        self.send_msg(ChannelMsg::RequestShell { want_reply }).await
    }

    /// Requests that `command` run.
    ///
    /// # Errors
    ///
    /// If the session ended or the channel closed.
    pub async fn exec<A: Into<Vec<u8>>>(&self, want_reply: bool, command: A) -> Result<(), Error> {
        self.send_msg(ChannelMsg::Exec {
            want_reply,
            command: command.into(),
        })
        .await
    }

    /// Sends a signal.
    ///
    /// # Errors
    ///
    /// If the session ended or the channel closed.
    pub async fn signal(&self, signal: Sig) -> Result<(), Error> {
        self.send_msg(ChannelMsg::Signal { signal }).await
    }

    /// Requests a subsystem, such as `sftp`.
    ///
    /// # Errors
    ///
    /// If the session ended or the channel closed.
    pub async fn request_subsystem<A: Into<String>>(
        &self,
        want_reply: bool,
        name: A,
    ) -> Result<(), Error> {
        self.send_msg(ChannelMsg::RequestSubsystem {
            want_reply,
            name: name.into(),
        })
        .await
    }

    /// Requests X11 forwarding.
    ///
    /// # Errors
    ///
    /// If the session ended or the channel closed.
    pub async fn request_x11<A: Into<String>, B: Into<String>>(
        &self,
        want_reply: bool,
        single_connection: bool,
        x11_authentication_protocol: A,
        x11_authentication_cookie: B,
        x11_screen_number: u32,
    ) -> Result<(), Error> {
        self.send_msg(ChannelMsg::RequestX11 {
            want_reply,
            single_connection,
            x11_authentication_protocol: x11_authentication_protocol.into(),
            x11_authentication_cookie: x11_authentication_cookie.into(),
            x11_screen_number,
        })
        .await
    }

    /// Sets an environment variable.
    ///
    /// # Errors
    ///
    /// If the session ended or the channel closed.
    pub async fn set_env<A: Into<String>, B: Into<String>>(
        &self,
        want_reply: bool,
        variable_name: A,
        variable_value: B,
    ) -> Result<(), Error> {
        self.send_msg(ChannelMsg::SetEnv {
            want_reply,
            variable_name: variable_name.into(),
            variable_value: variable_value.into(),
        })
        .await
    }

    /// Reports a terminal resize.
    ///
    /// # Errors
    ///
    /// If the session ended or the channel closed.
    pub async fn window_change(
        &self,
        col_width: u32,
        row_height: u32,
        pix_width: u32,
        pix_height: u32,
    ) -> Result<(), Error> {
        self.send_msg(ChannelMsg::WindowChange {
            col_width,
            row_height,
            pix_width,
            pix_height,
        })
        .await
    }

    /// Requests agent forwarding.
    ///
    /// # Errors
    ///
    /// If the session ended or the channel closed.
    pub async fn agent_forward(&self, want_reply: bool) -> Result<(), Error> {
        self.send_msg(ChannelMsg::AgentForward { want_reply }).await
    }

    /// Sends everything `data` reads, as the peer's window allows.
    ///
    /// # Errors
    ///
    /// If the session ended or the channel closed.
    pub async fn data<R: AsyncRead + Unpin>(&self, data: R) -> Result<(), Error> {
        self.send_reader(None, data).await
    }

    /// Sends `data`, as the peer's window allows.
    ///
    /// # Errors
    ///
    /// If the session ended or the channel closed.
    pub async fn data_bytes(&self, data: impl Into<Bytes>) -> Result<(), Error> {
        self.send_bytes(None, data.into()).await
    }

    /// Sends everything `data` reads as extended data `ext`.
    ///
    /// # Errors
    ///
    /// If the session ended or the channel closed.
    pub async fn extended_data<R: AsyncRead + Unpin>(
        &self,
        ext: u32,
        data: R,
    ) -> Result<(), Error> {
        self.send_reader(Some(ext), data).await
    }

    /// Sends `data` as extended data `ext`.
    ///
    /// # Errors
    ///
    /// If the session ended or the channel closed.
    pub async fn extended_data_bytes(&self, ext: u32, data: impl Into<Bytes>) -> Result<(), Error> {
        self.send_bytes(Some(ext), data.into()).await
    }

    async fn send_reader<R: AsyncRead + Unpin>(
        &self,
        ext: Option<u32>,
        mut data: R,
    ) -> Result<(), Error> {
        let mut buffer = vec![
            0;
            usize::try_from(self.max_packet_size)
                .unwrap_or(32768)
                .max(1)
        ];
        loop {
            let n = data.read(&mut buffer).await?;
            if n == 0 {
                return Ok(());
            }
            self.send_bytes(
                ext,
                Bytes::copy_from_slice(buffer.get(..n).unwrap_or_default()),
            )
            .await?;
        }
    }

    async fn send_bytes(&self, ext: Option<u32>, mut data: Bytes) -> Result<(), Error> {
        while !data.is_empty() {
            // The slot first: window taken before an await is lost if
            // cancelled there.
            let permit = self.slot().await?;
            let n = self.take_window(data.len());
            if n > 0 {
                let msg = data_msg(ext, data.split_to(n));
                permit.send(S::from((self.id, msg)));
            }
        }
        Ok(())
    }

    /// Waits for window, taking none, and queue room.
    async fn slot(&self) -> Result<mpsc::Permit<'_, S>, Error> {
        if !self.window.ready().await {
            return Err(Error::WrongChannel);
        }
        self.sender.reserve().await.map_err(|_| Error::SendError)
    }

    /// Takes window for up to `len` bytes of a packet; how many it got.
    fn take_window(&self, len: usize) -> usize {
        let want = u32::try_from(len)
            .unwrap_or(u32::MAX)
            .min(self.max_packet_size.max(1));
        usize::try_from(self.window.try_take(want)).unwrap_or(0)
    }

    /// Sends end of data.
    ///
    /// # Errors
    ///
    /// If the session ended or the channel closed.
    pub async fn eof(&self) -> Result<(), Error> {
        self.send_msg(ChannelMsg::Eof).await
    }

    /// Reports the command's exit status.
    ///
    /// # Errors
    ///
    /// If the session ended or the channel closed.
    pub async fn exit_status(&self, exit_status: u32) -> Result<(), Error> {
        self.send_msg(ChannelMsg::ExitStatus { exit_status }).await
    }

    /// Closes the channel.
    ///
    /// # Errors
    ///
    /// If the session ended or the channel closed.
    pub async fn close(&self) -> Result<(), Error> {
        self.send_msg(ChannelMsg::Close).await
    }

    /// A writer of data to the channel.
    #[must_use]
    pub fn make_writer(&self) -> impl AsyncWrite + 'static {
        self.make_writer_ext(None)
    }

    /// A writer of data (`None`) or extended data `ext`.
    #[must_use]
    pub fn make_writer_ext(&self, ext: Option<u32>) -> impl AsyncWrite + 'static {
        ChannelWriter {
            half: self.clone(),
            ext,
            slot: None,
            shutdown: None,
        }
    }
}

/// A channel: messages from the peer, and methods to send.
pub struct Channel<S: From<(ChannelId, ChannelMsg)>> {
    pub(crate) read_half: ChannelReadHalf,
    pub(crate) write_half: ChannelWriteHalf<S>,
}

impl<S: From<(ChannelId, ChannelMsg)>> core::fmt::Debug for Channel<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Channel")
            .field("id", &self.write_half.id)
            .finish_non_exhaustive()
    }
}

impl<S: From<(ChannelId, ChannelMsg)> + Send + 'static> core::ops::Deref for Channel<S> {
    type Target = ChannelWriteHalf<S>;

    fn deref(&self) -> &ChannelWriteHalf<S> {
        &self.write_half
    }
}

impl<S: From<(ChannelId, ChannelMsg)> + Send + 'static> Channel<S> {
    /// The channel.
    #[must_use]
    pub const fn id(&self) -> ChannelId {
        self.write_half.id
    }

    /// The next message, or `None` once the session ended.
    pub async fn wait(&mut self) -> Option<ChannelMsg> {
        self.read_half.wait().await
    }

    /// Splits into halves for separate tasks.
    #[must_use]
    pub fn split(self) -> (ChannelReadHalf, ChannelWriteHalf<S>) {
        (self.read_half, self.write_half)
    }

    /// A reader of the channel's data.
    pub fn make_reader(&mut self) -> impl AsyncRead + '_ {
        self.read_half.make_reader()
    }

    /// A reader of the channel's data (`None`) or extended data `ext`.
    pub fn make_reader_ext(&mut self, ext: Option<u32>) -> impl AsyncRead + '_ {
        self.read_half.make_reader_ext(ext)
    }

    /// The channel as one [`AsyncRead`] + [`AsyncWrite`] stream of its
    /// data. Shutting it down sends EOF.
    #[must_use]
    pub fn into_stream(self) -> ChannelStream<S> {
        ChannelStream {
            reader: self.read_half,
            writer: ChannelWriter {
                half: self.write_half,
                ext: None,
                slot: None,
                shutdown: None,
            },
        }
    }
}

const fn data_msg(ext: Option<u32>, data: Bytes) -> ChannelMsg {
    match ext {
        None => ChannelMsg::Data { data },
        Some(ext) => ChannelMsg::ExtendedData { data, ext },
    }
}

fn poll_read_channel(
    half: &mut ChannelReadHalf,
    ext: Option<u32>,
    cx: &mut Context<'_>,
    buf: &mut ReadBuf<'_>,
) -> Poll<io::Result<()>> {
    while buf.remaining() != 0 && !half.eof {
        let mut data = match ready!(half.poll_message(cx)) {
            Some(ChannelMsg::Data { data }) if ext.is_none() => data,
            Some(ChannelMsg::ExtendedData { data, ext: e }) if ext == Some(e) => data,
            msg => {
                half.took(msg.as_ref().map_or(0, data_len));
                half.eof = matches!(msg, Some(ChannelMsg::Eof | ChannelMsg::Close) | None);
                continue;
            }
        };
        if data.is_empty() {
            half.took(0);
            continue;
        }
        let n = data.len().min(buf.remaining());
        buf.put_slice(data.get(..n).unwrap_or_default());
        data.advance(n);
        if !data.is_empty() {
            half.remainder = Some((ext, data));
        }
        half.took(n);
        break;
    }
    Poll::Ready(Ok(()))
}

struct ChannelReader<'a> {
    half: &'a mut ChannelReadHalf,
    ext: Option<u32>,
}

impl AsyncRead for ChannelReader<'_> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        poll_read_channel(this.half, this.ext, cx, buf)
    }
}

type Waiting<T> = Pin<Box<dyn Future<Output = Result<T, Error>> + Send>>;

struct ChannelWriter<S: From<(ChannelId, ChannelMsg)>> {
    half: ChannelWriteHalf<S>,
    ext: Option<u32>,
    /// Waits for window and queue room, holding none of the caller's data,
    /// so that a write can be cancelled.
    slot: Option<Waiting<mpsc::OwnedPermit<S>>>,
    shutdown: Option<Waiting<()>>,
}

impl<S: From<(ChannelId, ChannelMsg)>> core::fmt::Debug for ChannelWriter<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ChannelWriter")
            .field("ext", &self.ext)
            .finish_non_exhaustive()
    }
}

fn to_io(e: Error) -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, e)
}

impl<S: From<(ChannelId, ChannelMsg)> + Send + 'static> AsyncWrite for ChannelWriter<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let half = &this.half;
        let data = |n| {
            let data = Bytes::copy_from_slice(buf.get(..n).unwrap_or_default());
            S::from((half.id, data_msg(this.ext, data)))
        };
        loop {
            // Mostly there's room at once, and nothing to allocate for.
            if this.slot.is_none()
                && let Poll::Ready(permit) = pin!(half.slot()).poll(cx)
            {
                let permit = permit.map_err(to_io)?;
                let n = half.take_window(buf.len());
                if n > 0 {
                    permit.send(data(n));
                    return Poll::Ready(Ok(n));
                }
                continue;
            }
            let slot = this.slot.get_or_insert_with(|| {
                let (window, sender) = (half.window.clone(), half.sender.clone());
                Box::pin(async move {
                    if !window.ready().await {
                        return Err(Error::WrongChannel);
                    }
                    sender.reserve_owned().await.map_err(|_| Error::SendError)
                })
            });
            let permit = ready!(slot.as_mut().poll(cx));
            this.slot = None;
            let permit = permit.map_err(to_io)?;
            let n = half.take_window(buf.len());
            if n > 0 {
                permit.send(data(n));
                return Poll::Ready(Ok(n));
            }
        }
    }

    /// A write returns once it's queued, so nothing is left to flush.
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().slot = None;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.slot = None;
        let shutdown = this.shutdown.get_or_insert_with(|| {
            let half = this.half.clone();
            Box::pin(async move { half.eof().await })
        });
        let result = ready!(shutdown.as_mut().poll(cx));
        this.shutdown = None;
        Poll::Ready(result.map_err(to_io))
    }
}

/// A channel's data as a byte stream, from [`Channel::into_stream`].
#[derive(Debug)]
pub struct ChannelStream<S: From<(ChannelId, ChannelMsg)>> {
    reader: ChannelReadHalf,
    writer: ChannelWriter<S>,
}

impl<S: From<(ChannelId, ChannelMsg)>> AsyncRead for ChannelStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        poll_read_channel(&mut self.get_mut().reader, None, cx, buf)
    }
}

impl<S: From<(ChannelId, ChannelMsg)> + Send + 'static> AsyncWrite for ChannelStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().writer).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().writer).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().writer).poll_shutdown(cx)
    }
}

impl<S: From<(ChannelId, ChannelMsg)>> Unpin for ChannelWriter<S> {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_reads_preserve_data_and_window_credit() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (sender, receiver) = mpsc::channel(1);
            let (drained, _wake) = mpsc::channel(1);
            let bytes: [u8; 32] = rand::random();
            let mut half = ChannelReadHalf {
                receiver,
                drained,
                unread: Arc::new(AtomicUsize::new(bytes.len())),
                remainder: None,
                eof: false,
            };
            sender
                .try_send(data_msg(Some(1), Bytes::copy_from_slice(&bytes)))
                .unwrap();
            drop(sender);
            assert_eq!(half.make_reader().read(&mut []).await.unwrap(), 0);
            let mut head = [0; 8];
            for part in head.chunks_mut(4) {
                half.make_reader_ext(Some(1))
                    .read_exact(part)
                    .await
                    .unwrap();
            }
            assert_eq!(head, bytes[..8]);
            assert_eq!(half.unread.load(Ordering::Relaxed), 24);
            let tail = half.wait().await;
            assert!(matches!(
                tail, Some(ChannelMsg::ExtendedData { ext: 1, data }) if data == bytes[8..]
            ));
            assert_eq!(half.unread.load(Ordering::Relaxed), 0);
        });
    }
}
