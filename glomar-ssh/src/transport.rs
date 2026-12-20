//! The transport layer (RFC 4253) as a state machine without I/O: bytes
//! go in with [`Transport::feed`], events come out of [`Transport::poll`],
//! and bytes to send collect in [`Transport::output`].

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::compression::{Deflate, Inflate, Stream};
use crate::keys::agent::AgentSessionBinding;
use crate::keys::{Algorithm, Certificate, PrivateKey, PublicKey, PublicKeyOrCertificate};
use crate::negotiation::{self, KexInit, Names, Preferred};
use crate::packet::{DirectionKeys, Opener, Padding, Sealer};
use crate::wire::{Reader, Writer as _};
use crate::{Disconnect, Error, Limits, kex, msg};
use glomar::zeroize::Zeroize as _;

/// RFC 4253 §4.2: at most 255 bytes with CR LF.
const MAX_ID_LEN: usize = 253;
/// Lines a server may send before its version, and their length, as
/// OpenSSH's `SSH_MAX_PRE_BANNER_LINES` and `SSH_MAX_BANNER_LEN`.
const MAX_BANNER_LINES: usize = 1024;
const MAX_BANNER_LEN: usize = 8192;

/// What the layers above need to act on.
#[derive(Debug)]
pub(crate) enum Event {
    /// A message above the transport layer.
    Message(Vec<u8>),
    /// The server's host key on the first key exchange, for the client to
    /// approve with [`Transport::host_key_verdict`].
    HostKey(PublicKeyOrCertificate),
    /// A key exchange finished; the first one makes the connection usable.
    KexDone(Box<Names>),
    /// The peer disconnected.
    Disconnect {
        reason: u32,
        description: String,
        language: String,
    },
}

/// OpenSSH's `MAX_PACKETS`: rekey after this many packets under one key.
const REKEY_PACKETS: u32 = 1 << 31;

/// Bytes queued for the peer, sealed or waiting out a key exchange, past
/// which [`Transport::is_busy`] holds the application back.
const QUEUE_HIGH: usize = 1 << 20;
/// Past this, only a peer that makes us answer without reading can have
/// queued the bytes, and it's dropped. The application stops at
/// [`QUEUE_HIGH`], so this leaves room for any packet in flight.
const QUEUE_MAX: usize = 64 << 20;
/// How long a key exchange after the first may take. Until it ends,
/// nothing else is sent, so a peer that stalls one stalls the session.
const REKEY_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Clone, Copy)]
enum Link {
    /// Until the first key exchange is done.
    Connecting,
    Connected,
    /// We sent `SSH_MSG_DISCONNECT`: nothing more goes or is handled.
    Disconnected,
}

/// What a deferred message costs besides its bytes.
const DEFERRED_OVERHEAD: usize = 64;

struct Direction<K, C> {
    keys: K,
    compression: Stream<C>,
    seq: u32,
    bytes: usize,
    /// Packets under `keys`.
    packets: u32,
}

impl<K, C> Direction<K, C> {
    const fn new(keys: K, compression: Stream<C>) -> Self {
        Self {
            keys,
            compression,
            seq: 0,
            bytes: 0,
            packets: 0,
        }
    }

    /// The next packet's sequence number. As OpenSSH, it errors rather
    /// than let one key see a sequence number twice (a reused
    /// `chacha20-poly1305` nonce, a replayable MAC).
    const fn next_seq(&self) -> Result<u32, Error> {
        if self.packets == u32::MAX {
            Err(Error::Kex)
        } else {
            Ok(self.seq)
        }
    }

    const fn count(&mut self, len: usize) {
        self.seq = self.seq.wrapping_add(1);
        self.packets = self.packets.saturating_add(1);
        self.bytes = self.bytes.saturating_add(len);
    }

    fn rekeyed(&mut self, keys: K, strict_kex: bool) {
        self.keys = keys;
        if strict_kex {
            self.seq = 0;
        }
        self.bytes = 0;
        self.packets = 0;
    }
}

enum Step {
    /// Waiting for both `KEXINIT`s.
    Init,
    ClientWaitReply {
        kex: kex::ClientKex,
        q_c: Vec<u8>,
    },
    ClientWaitVerdict,
    ServerWaitInit,
    WaitNewKeys,
}

struct KexState {
    ours: Option<Vec<u8>>,
    theirs: Option<Vec<u8>>,
    names: Option<Names>,
    step: Step,
    next_tx: Option<Sealer>,
    next_rx: Option<Opener>,
    ignore_guess: bool,
}

impl KexState {
    const fn idle() -> Self {
        Self {
            ours: None,
            theirs: None,
            names: None,
            step: Step::Init,
            next_tx: None,
            next_rx: None,
            ignore_guess: false,
        }
    }

    const fn running(&self) -> bool {
        self.ours.is_some() || self.theirs.is_some()
    }
}

/// A server's host keys and certificates for them.
pub(crate) type ServerKeys = (Arc<[PrivateKey]>, Arc<[Certificate]>);

pub(crate) struct Transport {
    server_keys: Option<Arc<[PrivateKey]>>,
    certificates: Arc<[Certificate]>,
    preferred: Preferred,
    limits: Limits,
    local_id: Vec<u8>,
    remote_id: Option<Vec<u8>>,
    banner_lines: usize,
    banner_scanned: usize,
    input: Vec<u8>,
    /// Bytes at the front of `input` already opened, dropped in one go
    /// when it runs dry: dropping each packet's moves the rest each time.
    opened: usize,
    output: Vec<u8>,
    /// Bytes at the front of `output` already written, as `opened`.
    written: usize,
    tx: Direction<Sealer, Deflate>,
    rx: Direction<Opener, Inflate>,
    padding: Padding,
    kex: KexState,
    session_id: Option<Vec<u8>>,
    host_key: Option<PublicKey>,
    /// The client's first `K_S` and the server's signature, for agents.
    first_exchange: Option<(Vec<u8>, Vec<u8>)>,
    strict_kex: bool,
    link: Link,
    authenticated: bool,
    deferred: VecDeque<Vec<u8>>,
    deferred_bytes: usize,
    last_kex: Instant,
    /// When our last `KEXINIT` went.
    kex_started: Instant,
    server_sig_algs: Option<Vec<String>>,
    /// Where the next packet stands for `EXT_INFO`.
    ext_info: ExtInfo,
    /// The sequence number of the last [`Event::Message`].
    message_seq: u32,
}

impl Transport {
    /// Starts a connection: our version line and `KEXINIT` are queued at
    /// once. `server` is `Some` for servers.
    pub(crate) fn new(
        local_id: Vec<u8>,
        preferred: Preferred,
        limits: Limits,
        server: Option<ServerKeys>,
    ) -> Result<Self, Error> {
        let (server_keys, certificates) = match server {
            Some((keys, certificates)) => (Some(keys), certificates),
            None => (None, Arc::from([])),
        };
        if server_keys.as_ref().is_some_and(|k| k.is_empty()) {
            return Err(Error::InvalidConfig("a server needs a host key".into()));
        }
        let mut output = local_id.clone();
        output.extend_from_slice(b"\r\n");
        let mut transport = Self {
            server_keys,
            certificates,
            preferred,
            limits,
            local_id,
            remote_id: None,
            banner_lines: 0,
            banner_scanned: 0,
            input: Vec::new(),
            opened: 0,
            output,
            written: 0,
            tx: Direction::new(Sealer::Clear, Stream::none()),
            rx: Direction::new(Opener::Clear, Stream::none()),
            padding: Padding::new(),
            kex: KexState::idle(),
            session_id: None,
            host_key: None,
            first_exchange: None,
            strict_kex: false,
            link: Link::Connecting,
            authenticated: false,
            deferred: VecDeque::new(),
            deferred_bytes: 0,
            last_kex: Instant::now(),
            kex_started: Instant::now(),
            server_sig_algs: None,
            ext_info: ExtInfo::Elsewhere,
            message_seq: 0,
        };
        transport.send_kexinit()?;
        Ok(transport)
    }

    const fn is_server(&self) -> bool {
        self.server_keys.is_some()
    }

    pub(crate) fn remote_id(&self) -> &[u8] {
        self.remote_id.as_deref().unwrap_or_default()
    }

    /// The exchange hash of the first key exchange (RFC 4253 §7.2).
    pub(crate) fn session_id(&self) -> &[u8] {
        self.session_id.as_deref().unwrap_or_default()
    }

    /// What binds an agent to this session, on a client.
    pub(crate) fn agent_binding(&self) -> Option<AgentSessionBinding> {
        let (host_key, signature) = self.first_exchange.clone()?;
        Some(AgentSessionBinding {
            host_key,
            session_id: crate::CryptoVec::from_slice(self.session_id()),
            signature,
        })
    }

    /// The signature algorithms the server announced (RFC 8308 §3.1).
    pub(crate) fn server_sig_algs(&self) -> Option<&[String]> {
        self.server_sig_algs.as_deref()
    }

    /// Whether the server's `EXT_INFO` may be the next packet.
    pub(crate) fn may_get_ext_info(&self) -> bool {
        self.ext_info == ExtInfo::Slot
    }

    pub(crate) fn feed(&mut self, data: &[u8]) {
        self.input.extend_from_slice(data);
    }

    pub(crate) fn output(&self) -> &[u8] {
        self.output.get(self.written..).unwrap_or_default()
    }

    pub(crate) fn consume_output(&mut self, n: usize) {
        self.written = self.written.saturating_add(n).min(self.output.len());
        // Once at least as much was written as is left to move.
        if self.written >= self.output.len().saturating_sub(self.written) {
            self.output.drain(..self.written);
            self.written = 0;
        }
    }

    /// Whether the application should hold back: a rekey runs, or the peer
    /// is behind on reading. The first key exchange doesn't count, so that
    /// a dropped handle still ends it.
    pub(crate) const fn is_busy(&self) -> bool {
        (self.is_connected() && self.kex.running()) || self.queued() >= QUEUE_HIGH
    }

    /// Whether [`Transport::disconnect`] ended the connection.
    pub(crate) const fn is_disconnected(&self) -> bool {
        matches!(self.link, Link::Disconnected)
    }

    const fn is_connected(&self) -> bool {
        matches!(self.link, Link::Connected)
    }

    const fn queued(&self) -> usize {
        self.output
            .len()
            .saturating_sub(self.written)
            .saturating_add(self.deferred_bytes)
    }

    /// Queues a message above the transport layer. It waits while a key
    /// exchange runs (RFC 4253 §7.1).
    ///
    /// # Errors
    ///
    /// [`Error::Inconsistent`] past [`QUEUE_MAX`] bytes queued.
    pub(crate) fn send(&mut self, mut payload: Vec<u8>) -> Result<(), Error> {
        if self.is_disconnected() {
            payload.zeroize();
            return Ok(());
        }
        if self.queued() >= QUEUE_MAX {
            return Err(Error::Inconsistent);
        }
        if self.kex.running() || !self.is_connected() {
            self.deferred_bytes = self
                .deferred_bytes
                .saturating_add(payload.len())
                .saturating_add(DEFERRED_OVERHEAD);
            self.deferred.push_back(payload);
            return Ok(());
        }
        self.seal_message(payload)?;
        self.maybe_rekey()
    }

    fn seal_message(&mut self, mut payload: Vec<u8>) -> Result<(), Error> {
        let sealed = self.seal(&payload);
        // Passwords travel before authentication.
        if !self.authenticated {
            payload.zeroize();
        }
        sealed
    }

    /// Answers the last [`Event::Message`] with `SSH_MSG_UNIMPLEMENTED`
    /// (RFC 4253 §11.4).
    pub(crate) fn unimplemented(&mut self) -> Result<(), Error> {
        let mut payload = vec![msg::UNIMPLEMENTED];
        payload.put_u32(self.message_seq);
        self.send(payload)
    }

    /// Sends `SSH_MSG_DISCONNECT` at once, even mid key exchange, and ends
    /// the connection.
    pub(crate) fn disconnect(
        &mut self,
        reason: Disconnect,
        description: &str,
        language: &str,
    ) -> Result<(), Error> {
        if self.is_disconnected() {
            return Ok(());
        }
        let mut payload = vec![msg::DISCONNECT];
        payload.put_u32(reason.code());
        payload.put_string(description);
        payload.put_string(language);
        self.seal(&payload)?;
        self.link = Link::Disconnected;
        Ok(())
    }

    /// When [`Transport::maybe_rekey`] next has work, packets or not.
    pub(crate) fn deadline(&self) -> Option<Instant> {
        if !self.is_connected() {
            None
        } else if self.kex.running() {
            self.kex_started.checked_add(REKEY_TIMEOUT)
        } else if self.authenticated {
            self.last_kex.checked_add(self.limits.rekey_time_limit)
        } else {
            None
        }
    }

    /// Starts a key exchange if the limits are reached. Until
    /// authentication only the packet count does, as OpenSSH: a server may
    /// refuse a rekey before.
    ///
    /// # Errors
    ///
    /// [`Error::Kex`] if a key exchange after the first has run past
    /// [`REKEY_TIMEOUT`].
    pub(crate) fn maybe_rekey(&mut self) -> Result<(), Error> {
        if !self.is_connected() {
            return Ok(());
        }
        if self.kex.running() {
            return if self.kex_started.elapsed() >= REKEY_TIMEOUT {
                Err(Error::Kex)
            } else {
                Ok(())
            };
        }
        let cap = |limit: usize, cipher: Option<usize>| cipher.map_or(limit, |c| limit.min(c));
        let limit_reached = || {
            self.tx.bytes >= cap(self.limits.rekey_write_limit, self.tx.keys.rekey_bytes())
                || self.rx.bytes >= cap(self.limits.rekey_read_limit, self.rx.keys.rekey_bytes())
                || self.last_kex.elapsed() >= self.limits.rekey_time_limit
        };
        if self.tx.packets.max(self.rx.packets) >= REKEY_PACKETS
            || (self.authenticated && limit_reached())
        {
            self.send_kexinit()?;
        }
        Ok(())
    }

    /// Starts a key exchange now (russh's `rekey_soon`), once
    /// authenticated: servers such as ours refuse one before.
    pub(crate) fn rekey(&mut self) -> Result<(), Error> {
        if self.is_connected() && self.authenticated && !self.kex.running() {
            self.send_kexinit()?;
        }
        Ok(())
    }

    fn seal(&mut self, payload: &[u8]) -> Result<(), Error> {
        let mut compressed = self.tx.compression.run(payload)?;
        let before = self.output.len();
        self.tx.keys.seal(
            self.tx.next_seq()?,
            compressed.as_deref().unwrap_or(payload),
            &mut self.padding,
            &mut self.output,
        )?;
        if !self.authenticated {
            compressed.zeroize();
        }
        self.tx.count(self.output.len().saturating_sub(before));
        if self.is_server() && payload.first() == Some(&msg::USERAUTH_SUCCESS) {
            self.authenticated();
        }
        Ok(())
    }

    /// Whether `USERAUTH_SUCCESS` went (server) or came (client).
    pub(crate) const fn is_authenticated(&self) -> bool {
        self.authenticated
    }

    /// Starts `zlib@openssh.com` both ways: after the server's
    /// `USERAUTH_SUCCESS`, as OpenSSH does.
    fn authenticated(&mut self) {
        if !self.authenticated {
            self.authenticated = true;
            self.tx.compression.authenticated();
            self.rx.compression.authenticated();
        }
    }

    fn send_kexinit(&mut self) -> Result<(), Error> {
        let server = self
            .server_keys
            .as_deref()
            .map(|keys| (keys, &*self.certificates));
        let payload = negotiation::kexinit(&self.preferred, server, self.session_id.is_none())?;
        self.seal(&payload)?;
        self.kex.ours = Some(payload);
        self.kex_started = Instant::now();
        Ok(())
    }

    /// The next event, or `None` when more input is needed.
    pub(crate) fn poll(&mut self) -> Result<Option<Event>, Error> {
        loop {
            if self.is_disconnected() {
                return Ok(None);
            }
            if self.remote_id.is_none() && !self.read_version()? {
                return Ok(None);
            }
            if matches!(self.kex.step, Step::ClientWaitVerdict) {
                return Ok(None);
            }
            let seq = self.rx.next_seq()?;
            let rest = self.input.get(self.opened..).unwrap_or_default();
            let Some((used, mut payload)) = self.rx.keys.open(seq, rest)? else {
                self.input.drain(..self.opened);
                self.opened = 0;
                self.maybe_rekey()?;
                return Ok(None);
            };
            self.opened = self.opened.saturating_add(used);
            if let Some(inflated) = self.rx.compression.run(&payload)? {
                if !self.authenticated {
                    payload.zeroize();
                }
                payload = inflated;
            }
            if !self.is_server() && payload.first() == Some(&msg::USERAUTH_SUCCESS) {
                self.authenticated();
            }
            self.rx.count(used);
            if let Some(event) = self.handle(payload, seq)? {
                return Ok(Some(event));
            }
        }
    }

    fn read_version(&mut self) -> Result<bool, Error> {
        loop {
            let rest = self.input.get(self.opened..).ok_or(Error::Version)?;
            let fresh = rest.get(self.banner_scanned..).ok_or(Error::Version)?;
            let Some(offset) = fresh.iter().position(|&b| b == b'\n') else {
                self.input.drain(..self.opened);
                self.opened = 0;
                self.banner_scanned = self.input.len();
                let id = self.is_server()
                    || self.input.starts_with(b"SSH-")
                    || b"SSH-".starts_with(&self.input);
                let max = if id { MAX_ID_LEN } else { MAX_BANNER_LEN };
                if self.input.len() > max.saturating_add(2) {
                    return Err(Error::Version);
                }
                return Ok(false);
            };
            let end = self.banner_scanned.saturating_add(offset);
            let line = rest.get(..end).ok_or(Error::Version)?;
            self.opened = self.opened.saturating_add(end).saturating_add(1);
            self.banner_scanned = 0;
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.starts_with(b"SSH-") {
                let supported = line.starts_with(b"SSH-2.0-") || line.starts_with(b"SSH-1.99-");
                if !supported || line.len() > MAX_ID_LEN {
                    return Err(Error::Version);
                }
                self.remote_id = Some(line.to_vec());
                return Ok(true);
            }
            self.banner_lines = self.banner_lines.saturating_add(1);
            if self.is_server()
                || self.banner_lines > MAX_BANNER_LINES
                || line.len() > MAX_BANNER_LEN
            {
                return Err(Error::Version);
            }
        }
    }

    fn handle(&mut self, payload: Vec<u8>, seq: u32) -> Result<Option<Event>, Error> {
        let number = *payload.first().ok_or(Error::Inconsistent)?;
        let strict_initial = self.strict_kex && !self.is_connected();
        let ext_info = core::mem::replace(&mut self.ext_info, ExtInfo::Elsewhere);
        if ext_info == ExtInfo::BeforeSuccess && number != msg::USERAUTH_SUCCESS {
            return Err(Error::Inconsistent);
        }
        match number {
            msg::DISCONNECT => {
                let mut r = Reader::new(payload.get(1..).unwrap_or_default());
                let reason = r.u32()?;
                let description = String::from_utf8_lossy(r.string()?).into_owned();
                // Some peers leave the language tag out.
                let language = r.string().unwrap_or_default();
                Ok(Some(Event::Disconnect {
                    reason,
                    description,
                    language: String::from_utf8_lossy(language).into_owned(),
                }))
            }
            msg::IGNORE | msg::DEBUG | msg::UNIMPLEMENTED if !strict_initial => Ok(None),
            msg::KEXINIT => self.on_kexinit(payload, seq).map(|()| None),
            msg::NEWKEYS => self.on_newkeys(),
            // A wrong guess is some method's first message: any of 30 to 49.
            msg::KEX_ECDH_INIT..=msg::KEX_METHOD_LAST if self.kex.ignore_guess => {
                self.kex.ignore_guess = false;
                if let Some(names) = &mut self.kex.names {
                    names.guessed_ignored = true;
                }
                Ok(None)
            }
            // `K` passes through digests and frames of ours that no glomar
            // call scrubs.
            msg::KEX_ECDH_INIT => {
                glomar::with_scrubbed_stack(|| self.on_ecdh_init(&payload)).map(|()| None)
            }
            msg::KEX_ECDH_REPLY => glomar::with_scrubbed_stack(|| self.on_ecdh_reply(&payload)),
            msg::EXT_INFO if self.is_connected() => {
                self.on_ext_info(&payload, ext_info == ExtInfo::Slot)?;
                Ok(None)
            }
            _ if strict_initial => Err(strict_violation(number, seq)),
            _ if msg::is_kex(number) || !self.is_connected() || self.kex.theirs.is_some() => {
                Err(Error::Inconsistent)
            }
            _ => {
                self.message_seq = seq;
                Ok(Some(Event::Message(payload)))
            }
        }
    }

    fn on_kexinit(&mut self, payload: Vec<u8>, seq: u32) -> Result<(), Error> {
        if self.kex.theirs.is_some() {
            return Err(Error::Inconsistent);
        }
        // Each exchange costs a server a host key signature, 350 times the
        // client's work for RSA-4096; before authentication, the client
        // gets one.
        if self.is_server() && self.is_connected() && !self.authenticated && self.kex.ours.is_none()
        {
            return Err(Error::Inconsistent);
        }
        if self.kex.ours.is_none() {
            self.send_kexinit()?;
        }
        let ours = self.kex.ours.as_deref().ok_or(Error::Inconsistent)?;
        let (theirs_init, ours_init) = (KexInit::parse(&payload)?, KexInit::parse(ours)?);
        let mut names = if self.is_server() {
            negotiation::negotiate(&theirs_init, &ours_init, true)?
        } else {
            negotiation::negotiate(&ours_init, &theirs_init, false)?
        };
        if self.session_id.is_none() {
            self.strict_kex = names.extensions.strict_kex;
            // The peer's KEXINIT must be its first packet.
            if self.strict_kex && seq != 0 {
                return Err(strict_violation(msg::KEXINIT, seq));
            }
        }
        names.extensions.strict_kex = self.strict_kex;
        if !self.strict_kex && !self.preferred.allow_terrapin_vulnerable && names.terrapin_prone() {
            return Err(Error::TerrapinVulnerable);
        }
        self.kex.ignore_guess = names.ignore_guessed;
        self.kex.step = if self.is_server() {
            Step::ServerWaitInit
        } else {
            let (client_kex, q_c) = kex::ClientKex::start(names.kex)?;
            let mut init = vec![msg::KEX_ECDH_INIT];
            init.put_string(&q_c);
            self.seal(&init)?;
            Step::ClientWaitReply {
                kex: client_kex,
                q_c,
            }
        };
        self.kex.names = Some(names);
        self.kex.theirs = Some(payload);
        Ok(())
    }

    fn exchange<'a>(
        &'a self,
        host_key: &'a [u8],
        q_c: &'a [u8],
        q_s: &'a [u8],
    ) -> Result<kex::Exchange<'a>, Error> {
        let ours = self.kex.ours.as_deref().ok_or(Error::Inconsistent)?;
        let theirs = self.kex.theirs.as_deref().ok_or(Error::Inconsistent)?;
        let (local, remote) = (self.local_id.as_slice(), self.remote_id());
        Ok(if self.is_server() {
            kex::Exchange {
                client_id: remote,
                server_id: local,
                client_kexinit: theirs,
                server_kexinit: ours,
                host_key,
                q_c,
                q_s,
            }
        } else {
            kex::Exchange {
                client_id: local,
                server_id: remote,
                client_kexinit: ours,
                server_kexinit: theirs,
                host_key,
                q_c,
                q_s,
            }
        })
    }

    /// Derives both directions' keys and keeps them until `NEWKEYS`.
    fn install_next_keys(
        &mut self,
        hash: &'static glomar::digest::Algorithm,
        k: &[u8],
        h: &[u8],
    ) -> Result<(), Error> {
        let session_id = self.session_id.get_or_insert_with(|| h.to_vec()).clone();
        let names = self.kex.names.as_ref().ok_or(Error::Inconsistent)?;
        let derive = |cipher, mac, letters: [u8; 3]| -> Result<DirectionKeys, Error> {
            let [iv, key, mac_key] = DirectionKeys::lengths(cipher, mac)?
                .iter()
                .zip(letters)
                .map(|(&len, letter)| kex::derive(hash, k, h, letter, &session_id, len))
                .collect::<Vec<_>>()
                .try_into()
                .map_err(|_| Error::Inconsistent)?;
            Ok(DirectionKeys {
                cipher,
                mac,
                iv,
                key,
                mac_key,
            })
        };
        let c2s = derive(names.cipher, names.client_mac, *b"ACE")?;
        let s2c = derive(names.server_cipher, names.server_mac, *b"BDF")?;
        let (tx, rx) = if self.is_server() {
            (s2c, c2s)
        } else {
            (c2s, s2c)
        };
        self.kex.next_tx = Some(Sealer::new(&tx)?);
        self.kex.next_rx = Some(Opener::new(&rx)?);
        Ok(())
    }

    fn on_ecdh_init(&mut self, payload: &[u8]) -> Result<(), Error> {
        if !matches!(self.kex.step, Step::ServerWaitInit) {
            return Err(Error::Inconsistent);
        }
        let mut r = Reader::new(payload.get(1..).unwrap_or_default());
        let q_c = r.string()?;
        r.finish()?;
        let names = self.kex.names.clone().ok_or(Error::Inconsistent)?;
        let keys = self.server_keys.as_deref().unwrap_or_default();
        let fits = |k: &&PrivateKey| k.algorithm() == names.key.key_type();
        let (host_key, k_s) = if names.host_key_certificate {
            self.certificates
                .iter()
                .filter(|c| c.algorithm() == names.key.key_type())
                .find_map(|c| {
                    let key = keys
                        .iter()
                        .find(|k| k.public_key().same_key(c.public_key()))?;
                    Some((key.clone(), c.blob().to_vec()))
                })
        } else {
            keys.iter()
                .find(fits)
                .map(|k| (k.clone(), k.public_key().blob()))
        }
        .ok_or(Error::UnknownKey)?;
        let (q_s, k, hash) = kex::server_reply(names.kex, q_c)?;
        let h = self.exchange(&k_s, q_c, &q_s)?.hash(hash, &k);
        let rsa_hash = match names.key {
            Algorithm::Rsa { hash } => hash,
            _ => None,
        };
        let signature = host_key.sign(rsa_hash, &h)?;
        self.install_next_keys(hash, &k, &h)?;

        let mut reply = vec![msg::KEX_ECDH_REPLY];
        reply.put_string(&k_s);
        reply.put_string(&q_s);
        reply.put_string(&signature);
        self.seal(&reply)?;
        self.send_newkeys()
    }

    fn on_ecdh_reply(&mut self, payload: &[u8]) -> Result<Option<Event>, Error> {
        let Step::ClientWaitReply { kex, q_c } =
            core::mem::replace(&mut self.kex.step, Step::ClientWaitVerdict)
        else {
            return Err(Error::Inconsistent);
        };
        let mut r = Reader::new(payload.get(1..).unwrap_or_default());
        let (k_s, q_s, signature) = (r.string()?, r.string()?, r.string()?);
        r.finish()?;
        let names = self.kex.names.as_ref().ok_or(Error::Inconsistent)?;
        let (host_key, offered) = if names.host_key_certificate {
            let cert = Certificate::from_bytes(k_s).map_err(|_| Error::WrongServerSig)?;
            if !cert.cert_type().is_host() || !cert.valid_now() {
                return Err(Error::WrongServerSig);
            }
            (
                cert.public_key().clone(),
                PublicKeyOrCertificate::from(cert),
            )
        } else {
            let key = PublicKey::from_bytes(k_s)?;
            let hash_alg = match names.key {
                Algorithm::Rsa { hash } => hash,
                _ => None,
            };
            let offered = PublicKeyOrCertificate::PublicKey {
                key: key.clone(),
                hash_alg,
            };
            (key, offered)
        };
        if host_key.algorithm() != names.key.key_type() {
            return Err(Error::WrongServerSig);
        }
        let hash = kex.hash();
        let k = kex.finish(q_s)?;
        let h = self.exchange(k_s, &q_c, q_s)?.hash(hash, &k);
        host_key
            .verify_as(names.key, &h, signature)
            .map_err(|_| Error::WrongServerSig)?;
        if self.session_id.is_none() {
            self.first_exchange = Some((k_s.to_vec(), signature.to_vec()));
        }
        self.install_next_keys(hash, &k, &h)?;
        match &self.host_key {
            // A rekey must keep the host key.
            Some(first) if first.same_key(&host_key) => {
                self.host_key_verdict(true)?;
                Ok(None)
            }
            Some(_) => Err(Error::WrongServerSig),
            None => {
                self.host_key = Some(host_key);
                Ok(Some(Event::HostKey(offered)))
            }
        }
    }

    /// The client's decision on [`Event::HostKey`].
    pub(crate) fn host_key_verdict(&mut self, accepted: bool) -> Result<(), Error> {
        if !matches!(self.kex.step, Step::ClientWaitVerdict) {
            return Err(Error::Inconsistent);
        }
        if !accepted {
            return Err(Error::UnknownKey);
        }
        self.send_newkeys()
    }

    fn send_newkeys(&mut self) -> Result<(), Error> {
        self.seal(&[msg::NEWKEYS])?;
        let names = self.kex.names.as_ref().ok_or(Error::Inconsistent)?;
        let (compression, peer_ext_info) = if self.is_server() {
            (names.server_compression, names.extensions.peer_ext_info)
        } else {
            (names.client_compression, false)
        };
        let keys = self.kex.next_tx.take().ok_or(Error::Inconsistent)?;
        self.tx.rekeyed(keys, self.strict_kex);
        self.tx.compression.rekey(compression, self.authenticated);
        self.kex.step = Step::WaitNewKeys;
        if !self.is_connected() && peer_ext_info {
            // RFC 8308 §2.4: the next packet after the first NEWKEYS.
            let mut ext = vec![msg::EXT_INFO];
            ext.put_u32(1);
            ext.put_string("server-sig-algs");
            let algs: Vec<&str> = self.preferred.key.iter().map(Algorithm::as_str).collect();
            ext.put_name_list(&algs);
            self.seal(&ext)?;
        }
        Ok(())
    }

    fn on_newkeys(&mut self) -> Result<Option<Event>, Error> {
        if !matches!(self.kex.step, Step::WaitNewKeys) {
            return Err(Error::Inconsistent);
        }
        let names = self.kex.names.take().ok_or(Error::Inconsistent)?;
        let compression = if self.is_server() {
            names.client_compression
        } else {
            names.server_compression
        };
        let keys = self.kex.next_rx.take().ok_or(Error::Inconsistent)?;
        self.rx.rekeyed(keys, self.strict_kex);
        self.rx.compression.rekey(compression, self.authenticated);
        self.kex = KexState::idle();
        if !self.is_connected() {
            self.ext_info = ExtInfo::Slot;
        }
        self.link = Link::Connected;
        self.last_kex = Instant::now();
        self.deferred_bytes = 0;
        while let Some(payload) = self.deferred.pop_front() {
            self.seal_message(payload)?;
        }
        Ok(Some(Event::KexDone(Box::new(names))))
    }

    /// RFC 8308 §2.4: a client's `EXT_INFO` only right after its first
    /// `NEWKEYS`; a server's there or right before `USERAUTH_SUCCESS`.
    fn on_ext_info(&mut self, payload: &[u8], slot: bool) -> Result<(), Error> {
        let before_success = !self.is_server() && !self.authenticated;
        if !slot && !before_success {
            return Err(Error::Inconsistent);
        }
        let mut r = Reader::new(payload.get(1..).unwrap_or_default());
        let mut algs = None;
        for _ in 0..r.u32()? {
            let (name, value) = (r.string()?, r.string()?);
            if name == b"server-sig-algs" {
                let value = core::str::from_utf8(value)?;
                algs = Some(value.split(',').map(str::to_owned).collect());
            }
        }
        r.finish()?;
        if self.is_server() {
            return Ok(());
        }
        if !slot {
            self.ext_info = ExtInfo::BeforeSuccess;
        }
        if algs.is_some() {
            self.server_sig_algs = algs;
        }
        Ok(())
    }
}

/// RFC 8308 §2.4's two places for `EXT_INFO`, as seen by the next packet.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ExtInfo {
    Elsewhere,
    /// Right after the first `NEWKEYS`.
    Slot,
    /// After a server's `EXT_INFO` outside the slot, which must have come
    /// right before `USERAUTH_SUCCESS`.
    BeforeSuccess,
}

impl Drop for Transport {
    fn drop(&mut self) {
        // Unsent, they may hold passwords.
        if !self.authenticated {
            self.deferred
                .iter_mut()
                .for_each(glomar::zeroize::Zeroize::zeroize);
        }
    }
}

fn strict_violation(message_type: u8, seq: u32) -> Error {
    Error::StrictKeyExchangeViolation {
        message_type,
        sequence_number: usize::try_from(seq).unwrap_or(usize::MAX),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::ssh_key::rand_core::OsRng;
    use crate::keys::{EcdsaCurve, PrivateKey};

    #[test]
    fn fragmented_banner_preserves_packet_bytes() {
        let mut client = Transport::new(
            b"SSH-2.0-client".to_vec(),
            Preferred::DEFAULT,
            Limits::default(),
            None,
        )
        .unwrap();
        for chunk in b"hello\r\nwelcome\nSSH-2.0-server\r".chunks(rand::random_range(1..=8)) {
            client.feed(chunk);
            assert!(!client.read_version().unwrap());
        }
        let packet: [u8; 16] = rand::random();
        client.feed(b"\n");
        client.feed(&packet);
        assert!(client.read_version().unwrap());
        assert_eq!(client.banner_lines, 2);
        assert_eq!(client.remote_id(), b"SSH-2.0-server");
        assert_eq!(&client.input[client.opened..], packet);
    }

    fn pump(a: &mut Transport, b: &mut Transport) -> Vec<Event> {
        let mut events = Vec::new();
        for _ in 0..16 {
            let out = a.output().to_vec();
            a.consume_output(out.len());
            b.feed(&out);
            while let Some(event) = b.poll().unwrap() {
                if let Event::HostKey(_) = event {
                    b.host_key_verdict(true).unwrap();
                }
                events.push(event);
            }
            core::mem::swap(a, b);
        }
        events
    }

    #[test]
    fn handshake_rekey_and_messages() {
        let keys: Arc<[PrivateKey]> = [
            Algorithm::Ed448,
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP384,
            },
            Algorithm::MlDsa87P384,
        ]
        .map(|alg| PrivateKey::random(&mut OsRng, alg).unwrap())
        .into();
        for (i, name) in kex::ALL_KEX_ALGORITHMS.iter().enumerate() {
            // Every other exchange signs with the composite, which no other
            // implementation has to test against.
            let key = if i.is_multiple_of(2) {
                Preferred::DEFAULT.key
            } else {
                vec![Algorithm::MlDsa87P384].into()
            };
            let preferred = Preferred {
                kex: vec![**name].into(),
                key,
                ..Preferred::DEFAULT
            };
            let mut client = Transport::new(
                b"SSH-2.0-client".to_vec(),
                preferred.clone(),
                Limits::default(),
                None,
            )
            .unwrap();
            let mut server = Transport::new(
                b"SSH-2.0-server".to_vec(),
                preferred,
                Limits::default(),
                Some((keys.clone(), Arc::from([]))),
            )
            .unwrap();
            client.send(vec![200, 1, 2, 3]).unwrap();
            let events = pump(&mut client, &mut server);
            assert!(client.is_connected() && server.is_connected(), "{name}");
            assert_eq!(client.session_id(), server.session_id());
            assert!(client.strict_kex && server.strict_kex);
            assert!(client.server_sig_algs().is_some());
            assert!(
                events
                    .iter()
                    .any(|e| matches!(e, Event::Message(m) if m == &[200, 1, 2, 3]))
            );

            server.send(vec![msg::USERAUTH_SUCCESS]).unwrap();
            pump(&mut client, &mut server);
            let session_id = client.session_id().to_vec();
            client.rekey().unwrap();
            client.send(vec![201]).unwrap();
            let events = pump(&mut client, &mut server);
            assert_eq!(
                events
                    .iter()
                    .filter(|e| matches!(e, Event::KexDone(_)))
                    .count(),
                2
            );
            assert!(
                events
                    .iter()
                    .any(|e| matches!(e, Event::Message(m) if m == &[201]))
            );
            assert_eq!(client.session_id(), session_id);
        }
    }

    #[cfg(feature = "zlib")]
    #[test]
    fn compression_starts_when_negotiated() {
        use crate::compression::{self, Compression};

        let host_keys: Arc<[PrivateKey]> =
            [PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap()].into();
        // A compressible message, and the bytes it took on the wire.
        let zeros = || [vec![200], vec![0; rand::random_range(5000..20_000)]].concat();
        let sent = |t: &mut Transport, payload: Vec<u8>| {
            let before = t.output().len();
            t.send(payload).unwrap();
            t.output().len() - before
        };
        let new = |name, keys| {
            let preferred = Preferred {
                compression: vec![name].into(),
                ..Preferred::DEFAULT
            };
            Transport::new(b"SSH-2.0-x".to_vec(), preferred, Limits::default(), keys)
        };
        // A server inflates nothing before authentication.
        let server_keys = || Some((host_keys.clone(), Arc::from([])));
        assert!(matches!(
            new(compression::ZLIB, server_keys()),
            Err(Error::InvalidConfig(_))
        ));
        let name = compression::ZLIB_LEGACY;
        let (mut client, mut server) =
            (new(name, None).unwrap(), new(name, server_keys()).unwrap());
        let events = pump(&mut client, &mut server);
        assert!(events.iter().any(|e| matches!(e, Event::KexDone(n)
            if n.client_compression == Compression::new(&name)
                && n.server_compression == Compression::new(&name))));

        // Deferred: not before authentication.
        assert!(sent(&mut client, zeros()) > 1000);
        pump(&mut client, &mut server);
        server.send(vec![msg::USERAUTH_SUCCESS]).unwrap();
        pump(&mut client, &mut server);
        client.rekey().unwrap();
        pump(&mut client, &mut server);
        for _ in 0..3 {
            assert!((1..1000).contains(&sent(&mut client, zeros())));
            assert!((1..1000).contains(&sent(&mut server, zeros())));
        }
        let events = pump(&mut client, &mut server);
        let messages = events
            .iter()
            .filter(|e| matches!(e, Event::Message(m) if m[0] == 200))
            .count();
        assert_eq!(messages, 6);
    }

    #[test]
    fn packet_count_rekeys_and_never_reuses_a_sequence_number() {
        let keys: Arc<[PrivateKey]> =
            [PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap()].into();
        let new = |keys| {
            Transport::new(
                b"SSH-2.0-x".to_vec(),
                Preferred::DEFAULT,
                Limits::default(),
                keys,
            )
            .unwrap()
        };
        let (mut client, mut server) = (new(None), new(Some((keys, Arc::from([])))));
        pump(&mut client, &mut server);
        server.send(vec![msg::USERAUTH_SUCCESS]).unwrap();
        pump(&mut client, &mut server);

        client.tx.packets = REKEY_PACKETS + rand::random_range(0..1000);
        client.maybe_rekey().unwrap();
        assert!(client.kex.running());
        pump(&mut client, &mut server);
        assert!(!client.kex.running() && client.tx.packets < REKEY_PACKETS);

        client.tx.packets = u32::MAX;
        let before = client.output().len();
        assert!(matches!(client.send(vec![200]), Err(Error::Kex)));
        assert_eq!(client.output().len(), before);
    }

    #[test]
    fn server_refuses_client_rekey_before_authentication() {
        let keys: Arc<[PrivateKey]> =
            [PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap()].into();
        let new = |keys| {
            Transport::new(
                b"SSH-2.0-x".to_vec(),
                Preferred::DEFAULT,
                Limits::default(),
                keys,
            )
            .unwrap()
        };
        let (mut client, mut server) = (new(None), new(Some((keys, Arc::from([])))));
        pump(&mut client, &mut server);
        client.rekey().unwrap();
        assert_eq!(client.output(), []);
        client.send_kexinit().unwrap();
        server.feed(client.output());
        assert!(matches!(server.poll(), Err(Error::Inconsistent)));
    }

    #[test]
    fn strict_kex_rejects_early_ignore() {
        let keys: Arc<[PrivateKey]> =
            [PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap()].into();
        let mut server = Transport::new(
            b"SSH-2.0-server".to_vec(),
            Preferred::DEFAULT,
            Limits::default(),
            Some((keys, Arc::from([]))),
        )
        .unwrap();
        // A Terrapin-style client: IGNORE before its KEXINIT.
        let mut client = Transport::new(
            b"SSH-2.0-client".to_vec(),
            Preferred::DEFAULT,
            Limits::default(),
            None,
        )
        .unwrap();
        let mut wire = b"SSH-2.0-client\r\n".to_vec();
        Sealer::Clear
            .seal(0, &[msg::IGNORE], &mut Padding::new(), &mut wire)
            .unwrap();
        let kexinit = client.kex.ours.take().unwrap();
        Sealer::Clear
            .seal(1, &kexinit, &mut Padding::new(), &mut wire)
            .unwrap();
        server.feed(&wire);
        assert!(matches!(
            server.poll(),
            Err(Error::StrictKeyExchangeViolation { .. })
        ));
    }
}
