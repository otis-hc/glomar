//! The worst clients: a hand-rolled peer that speaks just enough SSH to
//! reach each defence of the server, then abuses it. Every attack must end
//! in a clean refusal or a bounded stall: no panic, no hang, no unbounded
//! memory.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    missing_docs,
    clippy::unused_async_trait_impl,
    reason = "tests report failure by panicking; handlers implement async traits"
)]

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use glomar::agreement::{self, EphemeralPrivateKey, UnparsedPublicKey};
use glomar::cipher::{AES_128, EncryptingKey, EncryptionContext, UnboundCipherKey};
use glomar::rand::SystemRandom;
use glomar::{digest, hmac};
use glomar_ssh::keys::ssh_key::rand_core::OsRng;
use glomar_ssh::keys::{Algorithm, PrivateKey};
use glomar_ssh::server::{self, Auth, ChannelOpenHandle, Msg, RunningSession, Session};
use glomar_ssh::{Channel, Error, Preferred, kex};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};
use tokio::sync::mpsc;
use tokio::time::{Instant, timeout, timeout_at};

#[path = "hardening/connection.rs"]
mod connection;

const VERSION: &[u8] = b"SSH-2.0-hostile";
const PASSWORD: &str = "hunter2";
const MAC_LEN: usize = 32;

const IGNORE: u8 = 2;
const KEXINIT: u8 = 20;
const NEWKEYS: u8 = 21;
const SERVICE_REQUEST: u8 = 5;
const EXT_INFO: u8 = 7;
const USERAUTH_REQUEST: u8 = 50;
const USERAUTH_FAILURE: u8 = 51;
const USERAUTH_SUCCESS: u8 = 52;
const GLOBAL_REQUEST: u8 = 80;
const CHANNEL_OPEN: u8 = 90;
const CHANNEL_OPEN_CONFIRMATION: u8 = 91;
const CHANNEL_OPEN_FAILURE: u8 = 92;
const CHANNEL_WINDOW_ADJUST: u8 = 93;
const CHANNEL_DATA: u8 = 94;
const CHANNEL_REQUEST: u8 = 98;

trait Put {
    fn u32(&mut self, v: u32);
    fn string(&mut self, s: &[u8]);
}

impl Put for Vec<u8> {
    fn u32(&mut self, v: u32) {
        self.extend_from_slice(&v.to_be_bytes());
    }

    fn string(&mut self, s: &[u8]) {
        self.u32(u32::try_from(s.len()).unwrap());
        self.extend_from_slice(s);
    }
}

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    const fn u32(&mut self) -> u32 {
        let (head, rest) = self.0.split_first_chunk().expect("a u32");
        self.0 = rest;
        u32::from_be_bytes(*head)
    }

    fn string(&mut self) -> &'a [u8] {
        let len = usize::try_from(self.u32()).unwrap();
        let (s, rest) = self.0.split_at(len);
        self.0 = rest;
        s
    }
}

fn mpint(raw: &[u8]) -> Vec<u8> {
    let start = raw.iter().position(|&b| b != 0).unwrap_or(raw.len());
    let mut body = Vec::new();
    if raw.get(start).is_some_and(|&b| b & 0x80 != 0) {
        body.push(0);
    }
    body.extend_from_slice(&raw[start..]);
    let mut out = Vec::new();
    out.string(&body);
    out
}

fn random_bytes(len: usize) -> Vec<u8> {
    (0..len).map(|_| rand::random()).collect()
}

fn kexinit(kex: &str, cipher: &str, mac: &str) -> Vec<u8> {
    let mut p = vec![KEXINIT];
    p.extend(random_bytes(16));
    for list in [
        kex,
        "ssh-ed25519",
        cipher,
        cipher,
        mac,
        mac,
        "none",
        "none",
        "",
        "",
    ] {
        p.string(list.as_bytes());
    }
    p.push(0);
    p.u32(0);
    p
}

/// AES-128-CTR and HMAC-SHA-256 for one direction.
struct Keys {
    cipher: EncryptingKey,
    counter: u128,
    mac: hmac::Key,
}

impl Keys {
    fn new(key: &[u8], iv: &[u8], mac: &[u8]) -> Self {
        Self {
            cipher: EncryptingKey::ctr(UnboundCipherKey::new(&AES_128, key).unwrap()).unwrap(),
            counter: u128::from_be_bytes(iv.try_into().unwrap()),
            mac: hmac::Key::new(hmac::HMAC_SHA256, mac),
        }
    }

    fn apply(&mut self, data: &mut [u8]) {
        let iv = EncryptionContext::Iv128(self.counter.to_be_bytes().into());
        self.cipher.less_safe_encrypt(data, iv).unwrap();
        self.counter = self
            .counter
            .wrapping_add(u128::try_from(data.len() >> 4).unwrap());
    }

    fn tag(&self, seq: u32, plain: &[u8]) -> hmac::Tag {
        hmac::sign(&self.mac, &[&seq.to_be_bytes()[..], plain].concat())
    }
}

struct Peer {
    stream: DuplexStream,
    seal: Option<Keys>,
    open: Option<Keys>,
    sent: u32,
    received: u32,
}

impl Peer {
    /// One binary packet, sealed under the current keys.
    fn frame(&mut self, payload: &[u8]) -> Vec<u8> {
        let block = if self.seal.is_some() { 16 } else { 8 };
        let unpadded = 5 + payload.len();
        let mut padding = unpadded.next_multiple_of(block) - unpadded;
        if padding < 4 {
            padding += block;
        }
        let mut packet = Vec::new();
        packet.u32(u32::try_from(1 + payload.len() + padding).unwrap());
        packet.push(u8::try_from(padding).unwrap());
        packet.extend_from_slice(payload);
        packet.extend(random_bytes(padding));
        if let Some(keys) = &mut self.seal {
            let tag = keys.tag(self.sent, &packet);
            keys.apply(&mut packet);
            packet.extend_from_slice(tag.as_ref());
        }
        self.sent = self.sent.wrapping_add(1);
        packet
    }

    async fn send(&mut self, payload: &[u8]) -> std::io::Result<()> {
        let packet = self.frame(payload);
        self.stream.write_all(&packet).await
    }

    /// The next packet's payload, `None` once the server hung up.
    async fn recv_any(&mut self) -> Option<Vec<u8>> {
        let mut head = vec![0; if self.open.is_some() { 16 } else { 4 }];
        self.stream.read_exact(&mut head).await.ok()?;
        if let Some(keys) = &mut self.open {
            keys.apply(&mut head);
        }
        let len = usize::try_from(u32::from_be_bytes(head[..4].try_into().unwrap())).unwrap();
        assert!(len <= 256 * 1024, "the server sent a {len}-byte packet");
        let mac = if self.open.is_some() { MAC_LEN } else { 0 };
        let mut rest = vec![0; 4 + len - head.len() + mac];
        self.stream.read_exact(&mut rest).await.ok()?;
        let tag = rest.split_off(rest.len() - mac);
        if let Some(keys) = &mut self.open {
            keys.apply(&mut rest);
        }
        head.extend_from_slice(&rest);
        if let Some(keys) = &self.open {
            assert_eq!(keys.tag(self.received, &head).as_ref(), tag, "server MAC");
        }
        self.received = self.received.wrapping_add(1);
        let padding = usize::from(head[4]);
        Some(head[5..4 + len - padding].to_vec())
    }

    /// The next packet that isn't chatter.
    async fn recv(&mut self) -> Option<Vec<u8>> {
        loop {
            let payload = self.recv_any().await?;
            // IGNORE, DEBUG, USERAUTH_BANNER, the host keys announcement.
            if ![IGNORE, 4, 53, GLOBAL_REQUEST].contains(&payload[0]) {
                return Some(payload);
            }
        }
    }

    async fn expect(&mut self, number: u8) -> Vec<u8> {
        let payload = self.recv().await.expect("the server hung up");
        assert_eq!(payload[0], number, "{payload:?}");
        payload
    }

    /// Version exchange, curve25519-sha256 with strict key exchange, keys
    /// derived as RFC 4253 §7.2 says. The host key's signature is not
    /// checked: the attacker trusts whatever it reached.
    async fn connect(stream: DuplexStream) -> Self {
        let mut peer = Self {
            stream,
            seal: None,
            open: None,
            sent: 0,
            received: 0,
        };
        let v_s = peer.version().await;
        let i_c = kexinit(
            "curve25519-sha256,kex-strict-c-v00@openssh.com",
            "aes128-ctr",
            "hmac-sha2-256",
        );
        peer.send(&i_c).await.unwrap();
        let i_s = peer.expect(KEXINIT).await;

        let private =
            EphemeralPrivateKey::generate(&agreement::X25519, &SystemRandom::new()).unwrap();
        let q_c = private.compute_public_key().unwrap().as_ref().to_vec();
        let mut init = vec![30];
        init.string(&q_c);
        peer.send(&init).await.unwrap();
        let reply = peer.expect(31).await;
        let mut r = Cursor(&reply[1..]);
        let (k_s, q_s) = (r.string(), r.string());
        let k = agreement::agree_ephemeral(
            private,
            &UnparsedPublicKey::new(&agreement::X25519, q_s),
            mpint,
        )
        .unwrap();
        let mut hash = digest::Context::new(&digest::SHA256);
        for part in [VERSION, &v_s, &i_c, &i_s, k_s, &q_c, q_s] {
            let mut s = Vec::new();
            s.string(part);
            hash.update(&s);
        }
        hash.update(&k);
        let h = hash.finish();
        let derive = |letter: u8, len: usize| {
            let parts = [&k[..], h.as_ref(), &[letter][..], h.as_ref()].concat();
            digest::digest(&digest::SHA256, &parts).as_ref()[..len].to_vec()
        };

        peer.send(&[NEWKEYS]).await.unwrap();
        peer.seal = Some(Keys::new(
            &derive(b'C', 16),
            &derive(b'A', 16),
            &derive(b'E', 32),
        ));
        peer.sent = 0;
        peer.expect(NEWKEYS).await;
        peer.open = Some(Keys::new(
            &derive(b'D', 16),
            &derive(b'B', 16),
            &derive(b'F', 32),
        ));
        peer.received = 0;
        peer
    }

    async fn version(&mut self) -> Vec<u8> {
        self.stream
            .write_all(&[VERSION, b"\r\n"].concat())
            .await
            .unwrap();
        let mut line = Vec::new();
        while !line.ends_with(b"\r\n") {
            line.push(self.stream.read_u8().await.unwrap());
        }
        line.truncate(line.len() - 2);
        assert!(line.starts_with(b"SSH-2.0-"));
        line
    }

    async fn request_userauth(&mut self) {
        let mut p = vec![SERVICE_REQUEST];
        p.string(b"ssh-userauth");
        self.send(&p).await.unwrap();
        self.expect(6).await;
    }

    async fn userauth(&mut self, method: &str, rest: &[u8]) -> std::io::Result<()> {
        let mut p = vec![USERAUTH_REQUEST];
        for field in [&b"mallory"[..], b"ssh-connection", method.as_bytes()] {
            p.string(field);
        }
        p.extend_from_slice(rest);
        self.send(&p).await
    }

    async fn login(&mut self) {
        self.request_userauth().await;
        let mut rest = vec![0];
        rest.string(PASSWORD.as_bytes());
        self.userauth("password", &rest).await.unwrap();
        self.expect(USERAUTH_SUCCESS).await;
    }

    fn channel_open(sender: u32, window: u32) -> Vec<u8> {
        let mut p = vec![CHANNEL_OPEN];
        p.string(b"session");
        for v in [sender, window, 32768] {
            p.u32(v);
        }
        p
    }

    /// Opens our channel 0 with `window`; the server's id and window.
    async fn open_session(&mut self, window: u32) -> (u32, u32) {
        self.send(&Self::channel_open(0, window)).await.unwrap();
        let reply = self.expect(CHANNEL_OPEN_CONFIRMATION).await;
        let mut r = Cursor(&reply[1..]);
        assert_eq!(r.u32(), 0);
        (r.u32(), r.u32())
    }
}

/// Accepts [`PASSWORD`] and every session channel unless `reject`,
/// keeping the channels open, or handing them to `tell`.
#[derive(Default)]
struct Target {
    kept: Vec<Channel<Msg>>,
    tell: Option<mpsc::UnboundedSender<Channel<Msg>>>,
    reject: bool,
}

impl server::Handler for Target {
    type Error = Error;

    async fn auth_password(&mut self, _: &str, password: &str) -> Result<Auth, Error> {
        Ok(if password == PASSWORD {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Error> {
        if self.reject {
            reply
                .reject(glomar_ssh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }
        reply.accept().await;
        match &self.tell {
            Some(tell) => tell.send(channel).unwrap(),
            None => self.kept.push(channel),
        }
        Ok(())
    }

    async fn exec_request(
        &mut self,
        _: glomar_ssh::ChannelId,
        _: &[u8],
        _: &mut Session,
    ) -> Result<(), Error> {
        assert!(!self.reject, "exec on a channel never accepted");
        Ok(())
    }
}

fn base_config() -> server::Config {
    server::Config {
        keys: vec![PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap()],
        auth_rejection_time: Duration::ZERO,
        ..Default::default()
    }
}

fn config() -> server::Config {
    server::Config {
        // `Peer` speaks only curve25519-sha256.
        preferred: Preferred {
            kex: vec![kex::CURVE25519].into(),
            ..Preferred::DEFAULT
        },
        ..base_config()
    }
}

async fn serve(config: server::Config, target: Target) -> (DuplexStream, RunningSession<Target>) {
    let (ours, theirs) = tokio::io::duplex(1 << 16);
    let running = server::run_stream(Arc::new(config), theirs, target)
        .await
        .unwrap();
    (ours, running)
}

/// How the session ended, which must be soon and without a panic.
async fn ended(running: RunningSession<Target>) -> Result<(), Error> {
    let result = timeout(Duration::from_secs(20), running)
        .await
        .expect("the session never ended");
    assert!(!matches!(result, Err(Error::Join(_))), "{result:?}");
    result
}

fn block_on<F: Future>(test: F) -> F::Output {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(test)
}

#[test]
fn garbage_before_keys_is_refused_at_once() {
    block_on(async {
        let mut huge = [VERSION, b"\r\n"].concat();
        huge.extend_from_slice(&rand::random_range(0x0010_0000..=u32::MAX).to_be_bytes());
        let mut noise = [VERSION, b"\r\n"].concat();
        noise.extend(random_bytes(rand::random_range(64..4096)));
        let long_id = [b"SSH-2.0-".as_slice(), &[b'a'; 300]].concat();
        // Only the noise may leave the server waiting for more.
        for (attack, hang_up) in [
            (huge, false),
            (noise, true),
            (long_id, false),
            (b"SSH-1.5-old\r\n".to_vec(), false),
        ] {
            let (mut stream, running) = serve(config(), Target::default()).await;
            // The server may hang up mid-write.
            stream.write_all(&attack).await.ok();
            if hang_up {
                drop(stream);
                assert!(ended(running).await.is_err());
            } else {
                assert!(ended(running).await.is_err());
                drop(stream);
            }
        }
    });
}

#[test]
fn terrapin_prone_peer_without_strict_kex_is_refused() {
    block_on(async {
        for cipher in ["chacha20-poly1305@openssh.com", "aes128-cbc"] {
            let mut config = config();
            config.preferred.cipher = vec![
                glomar_ssh::cipher::CHACHA20_POLY1305,
                glomar_ssh::cipher::AES_128_CBC,
            ]
            .into();
            config.preferred.mac = vec![glomar_ssh::mac::HMAC_SHA256_ETM].into();
            let (stream, running) = serve(config, Target::default()).await;
            let mut peer = Peer {
                stream,
                seal: None,
                open: None,
                sent: 0,
                received: 0,
            };
            peer.version().await;
            // CBC is prone with EtM only.
            let init = kexinit("curve25519-sha256", cipher, "hmac-sha2-256-etm@openssh.com");
            peer.send(&init).await.unwrap();
            assert!(
                matches!(ended(running).await, Err(Error::TerrapinVulnerable)),
                "{cipher}"
            );
        }
    });
}

#[test]
fn protocol_violations_end_the_session() {
    block_on(async {
        let mut ext_info = vec![EXT_INFO];
        ext_info.u32(1);
        ext_info.string(b"server-sig-algs");
        ext_info.string(b"ssh-ed25519");
        let channel_open = Peer::channel_open(0, 1 << 20);
        let mut userauth = vec![USERAUTH_REQUEST];
        for field in ["mallory", "ssh-connection", "none"] {
            userauth.string(field.as_bytes());
        }

        // Before authentication.
        for (service, attack) in [(true, ext_info), (false, userauth), (true, channel_open)] {
            let (stream, running) = serve(config(), Target::default()).await;
            let mut peer = Peer::connect(stream).await;
            if service {
                peer.request_userauth().await;
            }
            peer.send(&attack).await.unwrap();
            let result = ended(running).await;
            assert!(
                matches!(result, Err(Error::Inconsistent | Error::NotAuthenticated)),
                "{attack:?}: {result:?}"
            );
        }

        // On an open channel: data past our window, and a window adjust
        // past 2^32 - 1.
        let window = rand::random_range(1..4096);
        for overflow in [false, true] {
            let mut config = config();
            config.window_size = window;
            let (stream, running) = serve(config, Target::default()).await;
            let mut peer = Peer::connect(stream).await;
            peer.login().await;
            let (id, their_window) = peer.open_session(u32::MAX).await;
            assert_eq!(their_window, window);
            let mut p = Vec::new();
            if overflow {
                p.push(CHANNEL_WINDOW_ADJUST);
                p.u32(id);
                p.u32(rand::random_range(1..=u32::MAX));
            } else {
                p.push(CHANNEL_DATA);
                p.u32(id);
                p.string(&random_bytes(usize::try_from(window).unwrap() + 1));
            }
            peer.send(&p).await.unwrap();
            assert!(matches!(ended(running).await, Err(Error::Inconsistent)));
        }
    });
}

#[test]
fn none_probes_beyond_the_first_count_as_failures() {
    block_on(async {
        let max = rand::random_range(1..8);
        let mut config = config();
        config.max_auth_attempts = max;
        let (stream, running) = serve(config, Target::default()).await;
        let mut peer = Peer::connect(stream).await;
        peer.request_userauth().await;
        let mut failures = 0;
        loop {
            // Pipelined, as fast as the server takes them.
            if peer.userauth("none", &[]).await.is_err() {
                break;
            }
            match peer.recv().await {
                Some(reply) if reply[0] == USERAUTH_FAILURE => failures += 1,
                Some(reply) => {
                    // DISCONNECT, no more auth methods available.
                    assert_eq!(reply[..5], [1, 0, 0, 0, 14]);
                    break;
                }
                None => break,
            }
        }
        assert_eq!(failures, max + 1);
        assert!(ended(running).await.is_ok());
    });
}

#[test]
fn login_grace_time_ends_a_busy_unauthenticated_peer() {
    block_on(async {
        let mut config = config();
        config.login_grace_time = Some(Duration::from_millis(500));
        let (stream, mut running) = serve(config, Target::default()).await;
        let mut peer = Peer::connect(stream).await;
        let started = Instant::now();
        let result = loop {
            if let Ok(result) = timeout(Duration::from_millis(50), &mut running).await {
                break result;
            }
            // Traffic resets the inactivity timer, not the grace.
            peer.send(&[IGNORE, 0, 0, 0, 0]).await.ok();
            assert!(started.elapsed() < Duration::from_secs(20), "never ended");
        };
        assert!(
            matches!(result, Err(Error::ConnectionTimeout)),
            "{result:?}"
        );
    });
}

#[test]
fn channel_flood_is_capped() {
    block_on(async {
        const MAX_CHANNELS: u32 = 1024;
        let extra = rand::random_range(1..64);
        let (stream, running) = serve(config(), Target::default()).await;
        let mut peer = Peer::connect(stream).await;
        peer.login().await;
        let (mut opened, mut refused) = (0, 0);
        let mut sender = 0;
        while sender < MAX_CHANNELS + extra {
            // Pipelined in batches that fit the pipe, so neither side waits
            // on the other's reads.
            let batch: Vec<u8> = (sender..(sender + 256).min(MAX_CHANNELS + extra))
                .flat_map(|id| peer.frame(&Peer::channel_open(id, 1 << 20)))
                .collect();
            sender = (sender + 256).min(MAX_CHANNELS + extra);
            peer.stream.write_all(&batch).await.unwrap();
            while opened + refused < sender {
                let reply = peer.recv().await.expect("a reply per open");
                match reply[0] {
                    CHANNEL_OPEN_CONFIRMATION => opened += 1,
                    CHANNEL_OPEN_FAILURE => {
                        // Resource shortage.
                        assert_eq!(reply[5..9], [0, 0, 0, 4]);
                        refused += 1;
                    }
                    other => panic!("message {other}"),
                }
            }
        }
        assert_eq!((opened, refused), (MAX_CHANNELS, extra));
        drop(peer);
        assert!(ended(running).await.is_ok());
    });
}

/// Writes from the application stop, not queue, while the peer reads
/// nothing or stalls a key exchange it started.
#[test]
fn stalled_peer_stalls_application_writes() {
    block_on(async {
        for rekey in [false, true] {
            let (tell, mut told) = mpsc::unbounded_channel();
            let target = Target {
                tell: Some(tell),
                ..Default::default()
            };
            let (stream, running) = serve(config(), target).await;
            let mut peer = Peer::connect(stream).await;
            peer.login().await;
            peer.open_session(u32::MAX).await;
            let channel = told.recv().await.unwrap();
            let written = Arc::new(AtomicUsize::new(0));
            let counter = written.clone();
            let writer = tokio::spawn(async move {
                let chunk = glomar_ssh::Bytes::from(random_bytes(1 << 15));
                while channel.data_bytes(chunk.clone()).await.is_ok() {
                    counter.fetch_add(chunk.len(), Ordering::Relaxed);
                }
            });
            if rekey {
                let init = kexinit("curve25519-sha256", "aes128-ctr", "hmac-sha2-256");
                peer.send(&init).await.unwrap();
            }
            // A reader that keeps up, so only the key exchange holds data
            // back; or none at all.
            let mut samples = Vec::new();
            for _ in 0..2 {
                let deadline = Instant::now() + Duration::from_millis(500);
                while rekey && timeout_at(deadline, peer.recv_any()).await.is_ok() {}
                tokio::time::sleep_until(deadline).await;
                samples.push(written.load(Ordering::Relaxed));
            }
            assert_eq!(samples[0], samples[1], "rekey {rekey}: writes went on");
            assert!(samples[1] < 8 << 20, "rekey {rekey}: {} queued", samples[1]);
            writer.abort();
            drop(peer);
            ended(running).await.ok();
        }
    });
}

/// Replies the peer never reads cost a few MiB: the server stops reading
/// until they go, and the peer then times out.
#[test]
fn unread_reply_flood_is_bounded() {
    block_on(async {
        let mut config = config();
        config.inactivity_timeout = Some(Duration::from_secs(1));
        let (stream, running) = serve(config, Target::default()).await;
        let mut peer = Peer::connect(stream).await;
        let mut sent = 0usize;
        loop {
            // Unknown before authentication: an UNIMPLEMENTED each.
            let batch: Vec<u8> = (0..4096).flat_map(|_| peer.frame(&[200])).collect();
            let write = peer.stream.write_all(&batch);
            if !matches!(timeout(Duration::from_millis(500), write).await, Ok(Ok(()))) {
                break;
            }
            sent += batch.len();
            assert!(sent < 16 << 20, "still reading after {sent} bytes");
        }
        let result = ended(running).await;
        assert!(
            matches!(result, Err(Error::InactivityTimeout)),
            "{result:?}"
        );
    });
}

/// A request pipelined behind a channel open, to the id the server would
/// pick, never reaches a handler that refused the channel.
#[test]
fn requests_wait_for_the_channel_to_be_accepted() {
    block_on(async {
        let target = Target {
            reject: true,
            ..Default::default()
        };
        let (stream, running) = serve(config(), target).await;
        let mut peer = Peer::connect(stream).await;
        peer.login().await;
        let mut exec = vec![CHANNEL_REQUEST];
        exec.u32(0);
        exec.string(b"exec");
        exec.push(1);
        exec.string(b"id");
        let open = peer.frame(&Peer::channel_open(0, 1 << 20));
        let batch = [open, peer.frame(&exec)].concat();
        peer.stream.write_all(&batch).await.unwrap();
        let result = ended(running).await;
        assert!(matches!(result, Err(Error::Inconsistent)), "{result:?}");
    });
}

/// Random messages, aimed at our channel half the time, after a full
/// login: whatever the server makes of them, it must not panic or hang.
#[test]
fn random_messages_never_panic() {
    block_on(async {
        for _ in 0..32 {
            let (stream, running) = serve(config(), Target::default()).await;
            let mut peer = Peer::connect(stream).await;
            peer.login().await;
            let (id, _) = peer.open_session(1 << 20).await;
            for _ in 0..rand::random_range(1..16) {
                let mut p = vec![rand::random()];
                if rand::random() {
                    p.u32(id);
                }
                p.extend(random_bytes(rand::random_range(0..64)));
                if peer.send(&p).await.is_err() {
                    break;
                }
            }
            drop(peer);
            ended(running).await.ok();
        }
    });
}
