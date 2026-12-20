//! What the application and the peer can do to each other after the key
//! exchange: ordering, limits, cancellation and shutdown.

use glomar_ssh::server::Server as _;
use glomar_ssh::{ChannelId, ChannelMsg, Disconnect, client};
use tokio::io::BufStream;

use super::*;

const DISCONNECT: u8 = 1;
const CHANNEL_EXTENDED_DATA: u8 = 95;
const CHANNEL_EOF: u8 = 96;
const CHANNEL_CLOSE: u8 = 97;

/// Greets on open, misuses channels on `exec` and disconnects on `shell`.
#[derive(Default)]
struct App {
    factors: usize,
    greeting: Vec<u8>,
    kept: Vec<Channel<Msg>>,
}

impl server::Handler for App {
    type Error = Error;

    async fn auth_password(&mut self, _: &str, password: &str) -> Result<Auth, Error> {
        if password != PASSWORD {
            return Ok(Auth::reject());
        }
        let Some(left) = self.factors.checked_sub(1) else {
            return Ok(Auth::Accept);
        };
        self.factors = left;
        Ok(Auth::Reject {
            proceed_with_methods: None,
            partial_success: true,
        })
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        session: &mut Session,
    ) -> Result<(), Error> {
        let id = channel.id();
        self.kept.push(channel);
        reply.accept().await;
        session.data(id, self.greeting.clone())
    }

    async fn exec_request(
        &mut self,
        id: ChannelId,
        _: &[u8],
        session: &mut Session,
    ) -> Result<(), Error> {
        let unconfirmed = session.channel_open_agent()?;
        session.close(unconfirmed)?;
        session.close(id)?;
        session.exit_status_request(id, 0)
    }

    async fn shell_request(&mut self, _: ChannelId, session: &mut Session) -> Result<(), Error> {
        session.disconnect(Disconnect::ByApplication, "", "")
    }
}

async fn serve_app(config: server::Config, app: App) -> (Peer, RunningSession<App>) {
    let (ours, theirs) = tokio::io::duplex(1 << 16);
    let running = server::run_stream(Arc::new(config), theirs, app)
        .await
        .unwrap();
    (Peer::connect(ours).await, running)
}

struct Trusting;

impl client::Handler for Trusting {
    type Error = Error;

    async fn check_server_key(
        &mut self,
        _: &glomar_ssh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Error> {
        Ok(true)
    }
}

struct Listener;

impl server::Server for Listener {
    type Handler = Target;

    fn new_client(&mut self, _: Option<std::net::SocketAddr>) -> Target {
        Target::default()
    }
}

fn channel_request(id: u32, kind: &str, body: &[u8]) -> Vec<u8> {
    let mut p = vec![CHANNEL_REQUEST];
    p.u32(id);
    p.string(kind.as_bytes());
    p.push(0);
    p.extend_from_slice(body);
    p
}

/// RFC 4254 §5: nothing goes on a channel before its confirmation or after
/// our close; and a handler's disconnect ends the session.
#[test]
fn handler_messages_keep_the_channel_order() {
    block_on(async {
        let greeting = random_bytes(rand::random_range(1..1000));
        let app = App {
            greeting: greeting.clone(),
            ..Default::default()
        };
        let (mut peer, running) = serve_app(config(), app).await;
        peer.login().await;
        let (id, _) = peer.open_session(1 << 20).await;
        let data = peer.expect(CHANNEL_DATA).await;
        assert_eq!(Cursor(&data[5..]).string(), greeting);

        let mut command = Vec::new();
        command.string(b"id");
        peer.send(&channel_request(id, "exec", &command))
            .await
            .unwrap();
        let open = peer.expect(CHANNEL_OPEN).await;
        let mut r = Cursor(&open[1..]);
        r.string();
        let agent = r.u32();
        assert_eq!(peer.expect(CHANNEL_CLOSE).await[1..], [0; 4]);

        let ours: u32 = rand::random_range(1..=u32::MAX);
        let mut confirm = vec![CHANNEL_OPEN_CONFIRMATION];
        for v in [agent, ours, 0, 32768] {
            confirm.u32(v);
        }
        peer.send(&confirm).await.unwrap();
        assert_eq!(peer.expect(CHANNEL_CLOSE).await[1..], ours.to_be_bytes());

        peer.send(&channel_request(id, "shell", &[])).await.unwrap();
        peer.expect(DISCONNECT).await;
        let ended = timeout(Duration::from_secs(5), running).await;
        assert!(matches!(ended, Ok(Ok(()))), "{ended:?}");
    });
}

/// A right password doesn't help past the attempt limit, or for another
/// user than the first factor's.
#[test]
fn authentication_limits_come_before_the_handler() {
    block_on(async {
        let mut password = vec![0];
        password.string(PASSWORD.as_bytes());

        let mut limited = config();
        limited.max_auth_attempts = rand::random_range(1..4);
        let attempts = limited.max_auth_attempts;
        let (mut peer, _running) = serve_app(limited, App::default()).await;
        peer.request_userauth().await;
        for _ in 0..attempts {
            let mut wrong = vec![0];
            wrong.string(&[b'x'; 8]);
            peer.userauth("password", &wrong).await.unwrap();
            peer.expect(USERAUTH_FAILURE).await;
        }
        peer.userauth("password", &password).await.unwrap();
        peer.expect(DISCONNECT).await;

        let app = App {
            factors: 1,
            ..Default::default()
        };
        // A factor that passed isn't held back as a failure would be.
        let mut slow = config();
        slow.auth_rejection_time = Duration::from_secs(60);
        let (mut peer, _running) = serve_app(slow, app).await;
        peer.request_userauth().await;
        peer.userauth("password", &password).await.unwrap();
        let partial = timeout(Duration::from_secs(10), peer.expect(USERAUTH_FAILURE))
            .await
            .expect("partial success was delayed");
        assert_eq!(partial.last(), Some(&1));
        let mut other = vec![USERAUTH_REQUEST];
        for field in ["eve", "ssh-connection", "password"] {
            other.string(field.as_bytes());
        }
        other.extend_from_slice(&password);
        peer.send(&other).await.unwrap();
        peer.expect(DISCONNECT).await;
    });
}

/// The time and byte limits rekey by themselves, and `keepalive_max` 0
/// never disconnects.
#[test]
fn limits_rekey_without_application_traffic() {
    block_on(async {
        for by_time in [true, false] {
            let mut config = config();
            config.keepalive_interval = Some(Duration::from_millis(100));
            config.keepalive_max = 0;
            if by_time {
                config.limits.rekey_time_limit = Duration::from_secs(1);
            } else {
                config.limits.rekey_read_limit = 1 << 16;
            }
            let (stream, _running) = serve(config, Target::default()).await;
            let mut peer = Peer::connect(stream).await;
            peer.login().await;
            if !by_time {
                let mut ignore = vec![IGNORE];
                ignore.string(&random_bytes(4096));
                for _ in 0..32 {
                    peer.send(&ignore).await.unwrap();
                }
            }
            let kexinit = timeout(Duration::from_secs(5), peer.expect(KEXINIT)).await;
            assert!(kexinit.is_ok(), "by time {by_time}");
        }
    });
}

/// A reader that's behind survives interleaved streams, and dropping it
/// gives the peer its window back.
#[test]
fn slow_then_dropped_reader() {
    block_on(async {
        let mut config = config();
        config.channel_buffer_size = 1;
        config.window_size = 1 << 16;
        let (tell, mut told) = mpsc::unbounded_channel();
        let target = Target {
            tell: Some(tell),
            ..Default::default()
        };
        let (stream, _running) = serve(config, target).await;
        let mut peer = Peer::connect(stream).await;
        peer.login().await;
        let (id, mut window) = peer.open_session(1 << 20).await;
        let (reader, _writer) = told.recv().await.unwrap().split();

        for i in 0..1500 {
            let mut p = vec![CHANNEL_DATA];
            p.u32(id);
            if i & 1 == 1 {
                p[0] = CHANNEL_EXTENDED_DATA;
                p.u32(1);
            }
            p.string(&random_bytes(1));
            peer.send(&p).await.unwrap();
            window -= 1;
        }
        while window > 0 {
            let len = window.min(4096);
            let mut p = vec![CHANNEL_DATA];
            p.u32(id);
            p.string(&random_bytes(usize::try_from(len).unwrap()));
            peer.send(&p).await.unwrap();
            window -= len;
        }
        let early = timeout(Duration::from_millis(500), peer.recv()).await;
        assert!(early.is_err(), "{early:?}");
        drop(reader);
        let refill = timeout(Duration::from_secs(5), peer.expect(CHANNEL_WINDOW_ADJUST)).await;
        assert!(refill.is_ok(), "no refill");
    });
}

/// Data waiting in a reader's buffer counts against the window, which
/// refills once the reader takes it.
#[test]
fn unread_data_holds_the_window() {
    block_on(async {
        let mut config = config();
        let window: usize = rand::random_range(1 << 16..1 << 18);
        config.window_size = u32::try_from(window).unwrap();
        let (tell, mut told) = mpsc::unbounded_channel();
        let target = Target {
            tell: Some(tell),
            ..Default::default()
        };
        let (stream, _running) = serve(config, target).await;
        let mut peer = Peer::connect(stream).await;
        peer.login().await;
        let (id, _) = peer.open_session(0).await;
        let mut channel = told.recv().await.unwrap();

        let mut sent = Vec::new();
        while sent.len() < window {
            let len = (window - sent.len()).min(rand::random_range(1..=32768));
            let data = random_bytes(len);
            let mut p = vec![CHANNEL_DATA];
            p.u32(id);
            p.string(&data);
            peer.send(&p).await.unwrap();
            sent.extend(data);
        }
        let early = timeout(Duration::from_millis(500), peer.recv()).await;
        assert!(early.is_err(), "{early:?}");

        let mut got = vec![0; sent.len()];
        channel.make_reader().read_exact(&mut got).await.unwrap();
        assert_eq!(got, sent);
        let adjust = timeout(Duration::from_secs(5), peer.expect(CHANNEL_WINDOW_ADJUST))
            .await
            .expect("no refill");
        let grow = usize::try_from(Cursor(&adjust[5..]).u32()).unwrap();
        assert!(grow > window >> 1 && grow <= window, "{grow}");
    });
}

/// Data and EOF after the peer's EOF don't reach the reader.
#[test]
fn nothing_after_peer_eof() {
    block_on(async {
        let (tell, mut told) = mpsc::unbounded_channel();
        let target = Target {
            tell: Some(tell),
            ..Default::default()
        };
        let (stream, _running) = serve(config(), target).await;
        let mut peer = Peer::connect(stream).await;
        peer.login().await;
        let (id, _) = peer.open_session(0).await;
        let mut channel = told.recv().await.unwrap();
        let mut data = vec![CHANNEL_DATA];
        data.u32(id);
        data.string(&random_bytes(rand::random_range(1..1000)));
        let mut eof = vec![CHANNEL_EOF];
        eof.u32(id);
        let mut close = vec![CHANNEL_CLOSE];
        close.u32(id);
        for p in [&data, &eof, &data, &eof, &close] {
            peer.send(p).await.unwrap();
        }
        let mut seen = Vec::new();
        while seen.last() != Some(&"close") {
            let msg = timeout(Duration::from_secs(5), channel.wait())
                .await
                .unwrap();
            seen.push(match msg.expect("a close") {
                ChannelMsg::Data { .. } => "data",
                ChannelMsg::Eof => "eof",
                ChannelMsg::Close => "close",
                other => panic!("{other:?}"),
            });
        }
        assert_eq!(seen, ["data", "eof", "close"]);
    });
}

/// Bytes after channel data end the connection, as OpenSSH.
#[test]
fn channel_data_with_trailing_bytes() {
    block_on(async {
        let (stream, _running) = serve(config(), Target::default()).await;
        let mut peer = Peer::connect(stream).await;
        peer.login().await;
        let (id, _) = peer.open_session(0).await;
        let mut p = vec![CHANNEL_DATA];
        p.u32(id);
        p.string(&random_bytes(1));
        p.extend(random_bytes(rand::random_range(1..1 << 17)));
        peer.send(&p).await.unwrap();
        let reply = timeout(Duration::from_secs(5), peer.recv()).await.unwrap();
        assert!(
            reply.as_ref().is_none_or(|p| p[0] == DISCONNECT),
            "{reply:?}"
        );
    });
}

/// A cancelled write sends none of its data, and EOF reads as EOF again.
#[test]
fn cancelled_write_and_repeated_eof() {
    block_on(async {
        let (tell, mut told) = mpsc::unbounded_channel();
        let target = Target {
            tell: Some(tell),
            ..Default::default()
        };
        let (stream, _running) = serve(config(), target).await;
        let mut peer = Peer::connect(stream).await;
        peer.login().await;
        let (id, _) = peer.open_session(0).await;
        let mut channel = told.recv().await.unwrap();
        {
            let mut writer = Box::pin(channel.make_writer());
            let cancelled = random_bytes(10);
            let write = timeout(Duration::from_millis(200), writer.write_all(&cancelled));
            assert!(write.await.is_err());
            let mut adjust = vec![CHANNEL_WINDOW_ADJUST];
            adjust.u32(id);
            adjust.u32(1 << 20);
            peer.send(&adjust).await.unwrap();
            let written = random_bytes(rand::random_range(11..100));
            writer.write_all(&written).await.unwrap();
            let data = peer.expect(CHANNEL_DATA).await;
            assert_eq!(Cursor(&data[5..]).string(), written);
        }
        let mut eof = vec![CHANNEL_EOF];
        eof.u32(id);
        peer.send(&eof).await.unwrap();
        let mut reader = Box::pin(channel.make_reader());
        for _ in 0..2 {
            let read = timeout(Duration::from_secs(2), reader.read(&mut [0; 8])).await;
            assert!(matches!(read, Ok(Ok(0))), "{read:?}");
        }
    });
}

/// No data follows our EOF on the wire (RFC 4254 §5.3), whether a write
/// was queued behind it or came after.
#[test]
fn no_data_after_eof() {
    block_on(async {
        let (tell, mut told) = mpsc::unbounded_channel();
        let target = Target {
            tell: Some(tell),
            ..Default::default()
        };
        let (stream, _running) = serve(config(), target).await;
        let mut peer = Peer::connect(stream).await;
        peer.login().await;
        peer.open_session(1 << 20).await;
        let channel = told.recv().await.unwrap();

        let written = random_bytes(rand::random_range(1..100));
        channel.data_bytes(written.clone()).await.unwrap();
        channel.eof().await.unwrap();
        // Queued before the session saw the EOF, or refused after.
        drop(channel.data_bytes(random_bytes(10)).await);
        let status = rand::random();
        channel.exit_status(status).await.unwrap();

        let data = peer.expect(CHANNEL_DATA).await;
        assert_eq!(Cursor(&data[5..]).string(), written);
        peer.expect(CHANNEL_EOF).await;
        let request = peer.expect(CHANNEL_REQUEST).await;
        let mut r = Cursor(&request[5..]);
        assert_eq!(r.string(), b"exit-status");
        assert_eq!(Cursor(&request[request.len() - 4..]).u32(), status);
        assert!(channel.data_bytes(random_bytes(10)).await.is_err());
    });
}

/// An abandoned client lets go of its stream: while connecting, and with
/// all the data queued that a windowless peer can make it hold. The
/// streams are buffered, so need flushing.
#[test]
fn abandoned_client_ends() {
    block_on(async {
        let (ours, mut theirs) = tokio::io::duplex(1 << 16);
        let connect = client::connect_stream(Arc::new(client::Config::default()), ours, Trusting);
        assert!(timeout(Duration::from_millis(300), connect).await.is_err());
        let mut sink = Vec::new();
        let closed = timeout(Duration::from_secs(3), theirs.read_to_end(&mut sink)).await;
        assert!(closed.is_ok(), "still connecting");

        let (ours, theirs) = tokio::io::duplex(1 << 16);
        let mut server_config = base_config();
        server_config.channel_buffer_size = 1;
        let running = server::run_stream(
            Arc::new(server_config),
            BufStream::new(theirs),
            Target::default(),
        )
        .await
        .unwrap();
        let client_config = Arc::new(client::Config {
            channel_buffer_size: 4,
            keepalive_interval: Some(Duration::from_millis(200)),
            keepalive_max: 0,
            ..Default::default()
        });
        let connect = client::connect_stream(client_config, BufStream::new(ours), Trusting);
        let mut handle = timeout(Duration::from_secs(5), connect)
            .await
            .expect("buffered streams hung")
            .unwrap();
        let auth = handle.authenticate_password("mallory", PASSWORD).await;
        assert!(auth.unwrap().success());
        let channel = handle.channel_open_session().await.unwrap();
        let chunk = glomar_ssh::Bytes::from(random_bytes(1 << 20));
        let mut accepted = 0;
        while accepted < 64 {
            let write = handle.data(channel.id(), chunk.clone());
            if timeout(Duration::from_secs(1), write).await.is_err() {
                break;
            }
            accepted += 1;
        }
        assert!(accepted < 64, "unbounded");
        drop(channel);
        drop(handle);
        ended(running).await.ok();
    });
}

/// Dropping a server disconnects its sessions.
#[test]
fn dropped_server_ends_sessions() {
    block_on(async {
        let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let mut listener = Listener;
        let mut running = listener.run_on_socket(Arc::new(base_config()), &socket);
        let _handle = running.handle();
        let session = {
            let connect = client::connect(Arc::new(client::Config::default()), address, Trusting);
            let mut connect = std::pin::pin!(connect);
            std::future::poll_fn(|cx| {
                assert!(std::pin::Pin::new(&mut running).poll(cx).is_pending());
                connect.as_mut().poll(cx)
            })
            .await
            .unwrap()
        };
        drop(running);
        let ended = timeout(Duration::from_secs(3), session).await;
        assert!(ended.is_ok(), "still connected");
    });
}
