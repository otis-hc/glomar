//! The session task's I/O: one wait over the socket, the command queue,
//! channel-open replies, drained channel readers and the timer.

use std::future::{Future, poll_fn};
use std::io;
use std::pin::{Pin, pin};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _, ReadBuf, ReadHalf, WriteHalf};
use tokio::sync::mpsc;
use tokio::time::{Instant, Sleep};

use crate::Error;
use crate::open::OpenReply;

/// What woke the session task.
pub(crate) enum Wake<M> {
    /// Bytes read into [`Io::input`]; 0 at end of stream.
    Read(usize),
    /// Bytes of the output written.
    Written(usize),
    /// A command, or `None` once every sender dropped.
    Command(Option<M>),
    Open(OpenReply),
    /// A channel reader made room.
    Drained,
    Timer,
}

const SOURCES: usize = 6;

/// Unsent output past which the peer's input waits until it reads. The
/// application stops at 1 MiB ([`crate::transport::Transport::is_busy`]),
/// so only replies to a peer that doesn't read get here; it then holds
/// this much of our memory, not what it can make us answer.
const READ_PAUSE: usize = 4 << 20;

/// Output this large, or held over this many wakes, is written in turn
/// with the other sources; else it waits until nothing else is ready, to
/// go out in one write.
const BATCH: usize = 64 << 10;
const MAX_HELD: u8 = 16;

/// [`Io::finish`] gives up after this long without progress, or in all.
const FINISH_STALL: Duration = Duration::from_secs(1);
const FINISH_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) struct Io<R> {
    reader: ReadHalf<R>,
    writer: WriteHalf<R>,
    /// Written since the last flush, which a buffered stream needs.
    unflushed: bool,
    /// Wakes since output was last written.
    held: u8,
    buffer: Vec<u8>,
    sleep: Pin<Box<Sleep>>,
    /// The source polled first, rotated so none starves.
    turn: usize,
}

impl<R: AsyncRead + AsyncWrite> Io<R> {
    pub(crate) fn new(stream: R) -> Self {
        let (reader, writer) = tokio::io::split(stream);
        Self {
            reader,
            writer,
            unflushed: false,
            held: 0,
            buffer: vec![0; 64 * 1024],
            sleep: Box::pin(tokio::time::sleep(Duration::ZERO)),
            turn: 0,
        }
    }

    pub(crate) fn input(&self, n: usize) -> &[u8] {
        self.buffer.get(..n).unwrap_or_default()
    }

    /// The next wake. Commands wait while `busy`, so that the application
    /// can't queue faster than the peer reads or past a key exchange.
    pub(crate) async fn next<M>(
        &mut self,
        output: &[u8],
        busy: bool,
        deadline: Instant,
        commands: &mut mpsc::Receiver<M>,
        opens: &mut mpsc::UnboundedReceiver<OpenReply>,
        drained: &mut mpsc::Receiver<()>,
    ) -> io::Result<Wake<M>> {
        self.sleep.as_mut().reset(deadline);
        let first = self.turn;
        self.turn = if first.saturating_add(1) == SOURCES {
            0
        } else {
            first.saturating_add(1)
        };
        poll_fn(|cx| {
            for k in 0..SOURCES {
                let mut source = first.saturating_add(k);
                if source >= SOURCES {
                    source = source.saturating_sub(SOURCES);
                }
                let ready = match source {
                    0 if output.len() >= READ_PAUSE => None,
                    0 => {
                        let mut buf = ReadBuf::new(&mut self.buffer);
                        match Pin::new(&mut self.reader).poll_read(cx, &mut buf) {
                            Poll::Ready(r) => Some(r.map(|()| Wake::Read(buf.filled().len()))),
                            Poll::Pending => None,
                        }
                    }
                    1 if output.len() >= BATCH || self.held >= MAX_HELD => {
                        self.poll_output(cx, output)
                    }
                    2 if busy => None,
                    2 => match commands.poll_recv(cx) {
                        Poll::Ready(m) => Some(Ok(Wake::Command(m))),
                        Poll::Pending => None,
                    },
                    3 => match opens.poll_recv(cx) {
                        Poll::Ready(Some(reply)) => Some(Ok(Wake::Open(reply))),
                        _ => None,
                    },
                    4 => match drained.poll_recv(cx) {
                        Poll::Ready(Some(())) => Some(Ok(Wake::Drained)),
                        _ => None,
                    },
                    5 => self
                        .sleep
                        .as_mut()
                        .poll(cx)
                        .is_ready()
                        .then_some(Ok(Wake::Timer)),
                    _ => None,
                };
                if let Some(wake) = ready {
                    if source != 1 && !output.is_empty() {
                        self.held = self.held.saturating_add(1);
                    }
                    return Poll::Ready(wake);
                }
            }
            // Last, so that what else is ready joins the output first.
            self.poll_output(cx, output)
                .map_or(Poll::Pending, Poll::Ready)
        })
        .await
    }

    fn poll_output<M>(
        &mut self,
        cx: &mut Context<'_>,
        output: &[u8],
    ) -> Option<io::Result<Wake<M>>> {
        if !output.is_empty() {
            return match Pin::new(&mut self.writer).poll_write(cx, output) {
                Poll::Ready(Ok(0)) => Some(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(r) => {
                    self.unflushed = true;
                    self.held = 0;
                    Some(r.map(Wake::Written))
                }
                Poll::Pending => None,
            };
        }
        if !self.unflushed {
            return None;
        }
        match Pin::new(&mut self.writer).poll_flush(cx) {
            Poll::Ready(Ok(())) => {
                self.unflushed = false;
                None
            }
            Poll::Ready(Err(e)) => Some(Err(e)),
            Poll::Pending => None,
        }
    }

    /// Writes what's left, best effort, and closes the stream.
    pub(crate) async fn finish(&mut self, output: &[u8]) {
        let write = async {
            let mut rest = output;
            while !rest.is_empty() {
                let n = tokio::time::timeout(FINISH_STALL, self.writer.write(rest)).await??;
                if n == 0 {
                    return Err(io::ErrorKind::WriteZero.into());
                }
                rest = rest.get(n..).unwrap_or_default();
            }
            let close = async {
                self.writer.flush().await?;
                self.writer.shutdown().await
            };
            tokio::time::timeout(FINISH_STALL, close).await?
        };
        drop(tokio::time::timeout(FINISH_TIMEOUT, write).await);
    }
}

/// Which of two futures finished first.
pub(crate) enum Either<A, B> {
    Left(A),
    Right(B),
}

/// Waits for `a` or `b`, whichever is ready first; `a` wins a tie.
pub(crate) async fn first<A: Future, B: Future>(a: A, b: B) -> Either<A::Output, B::Output> {
    let (mut a, mut b) = (pin!(a), pin!(b));
    poll_fn(|cx| {
        if let Poll::Ready(out) = a.as_mut().poll(cx) {
            return Poll::Ready(Either::Left(out));
        }
        b.as_mut().poll(cx).map(Either::Right)
    })
    .await
}

/// The inactivity timeout and keepalives, from the peer's last packet,
/// and the login grace time, from the start.
pub(crate) struct Liveness {
    inactivity_timeout: Option<Duration>,
    keepalive_interval: Option<Duration>,
    keepalive_max: usize,
    login_grace_time: Option<Duration>,
    started: Instant,
    last_rx: Instant,
    last_keepalive: Instant,
    unanswered: usize,
}

impl Liveness {
    pub(crate) fn new(
        inactivity_timeout: Option<Duration>,
        keepalive_interval: Option<Duration>,
        keepalive_max: usize,
        login_grace_time: Option<Duration>,
    ) -> Self {
        let now = Instant::now();
        Self {
            inactivity_timeout,
            keepalive_interval,
            keepalive_max,
            login_grace_time,
            started: now,
            last_rx: now,
            last_keepalive: now,
            unanswered: 0,
        }
    }

    /// The peer sent something, which answers any keepalive.
    pub(crate) fn received(&mut self) {
        self.last_rx = Instant::now();
        self.unanswered = 0;
    }

    fn timers(&self) -> [(Instant, Option<Duration>); 3] {
        [
            (self.last_rx, self.inactivity_timeout),
            (
                self.last_rx.max(self.last_keepalive),
                self.keepalive_interval,
            ),
            (self.started, self.login_grace_time),
        ]
    }

    /// The next timer or `transport`'s, at most 60 s away.
    pub(crate) fn deadline(&self, transport: Option<std::time::Instant>) -> Instant {
        let now = Instant::now();
        let mut deadline = now.checked_add(Duration::from_secs(60)).unwrap_or(now);
        if let Some(at) = transport {
            deadline = deadline.min(Instant::from_std(at));
        }
        for (since, after) in self.timers() {
            if let Some(at) = after.and_then(|d| since.checked_add(d)) {
                deadline = deadline.min(at);
            }
        }
        deadline
    }

    /// Whether a keepalive is due now. As OpenSSH's, they start once
    /// `authenticated`: its client drops a connection that gets a global
    /// request during authentication.
    ///
    /// # Errors
    ///
    /// When the session timed out, or authentication outlasted the login
    /// grace time ([`Error::ConnectionTimeout`]).
    pub(crate) fn tick(&mut self, authenticated: bool) -> Result<bool, Error> {
        let elapsed = |(since, after): (Instant, Option<Duration>)| {
            after.is_some_and(|d| since.elapsed() >= d)
        };
        let [inactivity, keepalive, login] = self.timers();
        if elapsed(inactivity) {
            return Err(Error::InactivityTimeout);
        }
        if !authenticated && elapsed(login) {
            return Err(Error::ConnectionTimeout);
        }
        if authenticated {
            self.login_grace_time = None;
        }
        if !elapsed(keepalive) {
            return Ok(false);
        }
        self.last_keepalive = Instant::now();
        if !authenticated {
            return Ok(false);
        }
        // As russh, a maximum of 0 is none.
        if self.keepalive_max != 0 && self.unanswered >= self.keepalive_max {
            return Err(Error::KeepaliveTimeout);
        }
        self.unanswered = self.unanswered.saturating_add(1);
        Ok(true)
    }
}
