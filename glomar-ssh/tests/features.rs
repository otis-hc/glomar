//! glomar-ssh against itself, in memory: keyboard-interactive, agent-signed
//! authentication, global requests, host key rotation, channels opened by
//! handlers, and server shutdown.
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

use std::borrow::Cow;
use std::sync::{Arc, Mutex};

use glomar_ssh::client::KeyboardInteractiveAuthResponse as Kbd;
use glomar_ssh::keys::agent::client::AgentClient;
use glomar_ssh::keys::ssh_key::rand_core::OsRng;
use glomar_ssh::keys::{self, Algorithm, EcdsaCurve, HashAlg, PrivateKey, PublicKey};
use glomar_ssh::server::{Auth, ChannelOpenHandle, Msg, Response, Session, VerifiedPublicKey};
use glomar_ssh::{Channel, ChannelId, ChannelMsg, Error, client, server};
use tokio::sync::mpsc;

fn same(a: &PublicKey, b: &PublicKey) -> bool {
    a.fingerprint(HashAlg::Sha256) == b.fingerprint(HashAlg::Sha256)
}

#[derive(Clone)]
struct Client {
    host_key: PublicKey,
    announced: Arc<Mutex<Vec<PublicKey>>>,
    from_server: mpsc::UnboundedSender<Vec<u8>>,
    bye: Arc<Mutex<Option<String>>>,
}

impl client::Handler for Client {
    type Error = Error;

    async fn disconnected(
        &mut self,
        reason: client::DisconnectReason<Self::Error>,
    ) -> Result<(), Self::Error> {
        match reason {
            client::DisconnectReason::ReceivedDisconnect(info) => {
                *self.bye.lock().unwrap() = Some(info.message);
                Ok(())
            }
            client::DisconnectReason::Error(e) => Err(e),
        }
    }

    async fn check_server_key(
        &mut self,
        key: &keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(same(&key.public_key(), &self.host_key))
    }

    async fn openssh_ext_host_keys_announced(
        &mut self,
        keys: Vec<PublicKey>,
        _: &mut client::Session,
    ) -> Result<(), Self::Error> {
        *self.announced.lock().unwrap() = keys;
        Ok(())
    }

    async fn server_channel_open_session(
        &mut self,
        mut channel: Channel<client::Msg>,
        reply: ChannelOpenHandle,
        _: &mut client::Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        let tx = self.from_server.clone();
        tokio::spawn(async move {
            let mut got = Vec::new();
            while let Some(msg) = channel.wait().await {
                match msg {
                    ChannelMsg::Data { data } => got.extend_from_slice(&data),
                    ChannelMsg::Eof => break,
                    _ => {}
                }
            }
            tx.send(got).unwrap();
        });
        Ok(())
    }
}

/// Answers prompts with `password` and `code`, accepts `user_key`, and on
/// `exec` opens a session channel back to the client with `greeting`.
struct Features {
    user_key: PublicKey,
    password: String,
    code: String,
    greeting: Vec<u8>,
}

impl server::Handler for Features {
    type Error = Error;

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        Ok(if user == "alice" && same(key.public_key, &self.user_key) {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        user: &str,
        _: &str,
        response: Option<Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        let Some(response) = response else {
            return Ok(Auth::Partial {
                name: "otp".into(),
                instructions: "two factors".into(),
                prompts: Cow::Owned(vec![("Password: ".into(), false), ("Code: ".into(), true)]),
            });
        };
        let answers: Vec<_> = response.collect();
        let right = answers.len() == 2
            && answers[0] == self.password.as_bytes()
            && answers[1] == self.code.as_bytes();
        Ok(if user == "alice" && right {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn channel_open_session(
        &mut self,
        _: Channel<Msg>,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        _: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        session.channel_open_session()?;
        Ok(())
    }

    async fn channel_open_confirmation(
        &mut self,
        id: ChannelId,
        _: u32,
        _: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.data(id, self.greeting.clone())?;
        session.eof(id)
    }

    async fn tcpip_forward(
        &mut self,
        _: &str,
        port: &mut u32,
        _: &mut Session,
    ) -> Result<bool, Self::Error> {
        if *port == 0 {
            *port = 4242;
        }
        Ok(true)
    }

    async fn streamlocal_forward(
        &mut self,
        path: &str,
        _: &mut Session,
    ) -> Result<bool, Self::Error> {
        Ok(path == "/tmp/allowed.sock")
    }
}

fn random_text() -> String {
    format!("{:016x}", rand::random::<u64>())
}

struct Setup {
    host: Vec<PrivateKey>,
    user: Arc<PrivateKey>,
    password: String,
    code: String,
    greeting: Vec<u8>,
}

impl Setup {
    fn new() -> Self {
        let host = vec![
            PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap(),
            PrivateKey::random(
                &mut OsRng,
                Algorithm::Ecdsa {
                    curve: EcdsaCurve::NistP384,
                },
            )
            .unwrap(),
        ];
        Self {
            host,
            user: Arc::new(PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap()),
            password: random_text(),
            code: random_text(),
            greeting: (0..rand::random_range(1..4096))
                .map(|_| rand::random())
                .collect(),
        }
    }

    /// A session to a fresh server, and what the client handler hears.
    async fn connect(
        &self,
    ) -> (
        client::Handle<Client>,
        Client,
        mpsc::UnboundedReceiver<Vec<u8>>,
    ) {
        let config = Arc::new(server::Config {
            keys: self.host.clone(),
            auth_rejection_time: std::time::Duration::ZERO,
            ..Default::default()
        });
        let handler = Features {
            user_key: self.user.public_key().clone(),
            password: self.password.clone(),
            code: self.code.clone(),
            greeting: self.greeting.clone(),
        };
        let (a, b) = tokio::io::duplex(1 << 16);
        let running = server::run_stream(config, b, handler).await.unwrap();
        tokio::spawn(running);
        let (tx, rx) = mpsc::unbounded_channel();
        let client = Client {
            host_key: self.host[0].public_key().clone(),
            announced: Arc::default(),
            from_server: tx,
            bye: Arc::default(),
        };
        let handle = client::connect_stream(Arc::default(), a, client.clone())
            .await
            .unwrap();
        (handle, client, rx)
    }
}

#[test]
fn keyboard_interactive_globals_and_reverse_channels() {
    runtime().block_on(async {
        let setup = Setup::new();
        let (mut session, client, mut from_server) = setup.connect().await;

        let prompts = |r: Kbd| match r {
            Kbd::InfoRequest { prompts, .. } => prompts,
            other => panic!("{other:?}"),
        };
        let first = session
            .authenticate_keyboard_interactive_start("alice", None)
            .await
            .unwrap();
        let prompts_seen = prompts(first);
        assert_eq!(prompts_seen.len(), 2);
        assert!(!prompts_seen[0].echo && prompts_seen[1].echo);
        let wrong = session
            .authenticate_keyboard_interactive_respond(vec![setup.password.clone(), "0".into()])
            .await
            .unwrap();
        assert!(matches!(wrong, Kbd::Failure { .. }));
        // Answering without prompts outstanding is refused here.
        assert!(
            session
                .authenticate_keyboard_interactive_respond(vec![])
                .await
                .is_err()
        );
        prompts(
            session
                .authenticate_keyboard_interactive_start("alice", None)
                .await
                .unwrap(),
        );
        let right = session
            .authenticate_keyboard_interactive_respond(vec![
                setup.password.clone(),
                setup.code.clone(),
            ])
            .await
            .unwrap();
        assert!(matches!(right, Kbd::Success));

        session.send_ping().await.unwrap();
        assert_eq!(session.tcpip_forward("127.0.0.1", 0).await.unwrap(), 4242);
        session
            .streamlocal_forward("/tmp/allowed.sock")
            .await
            .unwrap();
        assert!(matches!(
            session.streamlocal_forward("/tmp/other.sock").await,
            Err(Error::RequestDenied)
        ));
        assert!(matches!(
            session
                .send_global_request("x@example.com", b"", true)
                .await,
            Err(Error::RequestDenied)
        ));
        assert!(
            session
                .send_global_request("x@example.com", b"", false)
                .await
                .unwrap()
                .is_none()
        );

        // The server announced its keys after authentication; it proves
        // them, but not a stranger's.
        let announced = client.announced.lock().unwrap().clone();
        assert_eq!(announced.len(), setup.host.len());
        session.hostkeys_prove(announced).await.unwrap();
        let stranger = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
        assert!(matches!(
            session
                .hostkeys_prove(vec![stranger.public_key().clone()])
                .await,
            Err(Error::RequestDenied)
        ));

        // The server's handler opens a channel back and writes to it.
        let channel = session.channel_open_session().await.unwrap();
        channel.exec(true, "reverse").await.unwrap();
        assert_eq!(from_server.recv().await.unwrap(), setup.greeting);

        assert!(session.agent_session_binding().is_some());
        session
            .disconnect(glomar_ssh::Disconnect::ByApplication, "", "")
            .await
            .unwrap();
        session.await.unwrap();
    });
}

/// One connection's stream, as a listener for the agent server.
struct Once(Option<tokio::io::DuplexStream>);

impl futures_core::Stream for Once {
    type Item = std::io::Result<tokio::io::DuplexStream>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        std::task::Poll::Ready(self.0.take().map(Ok))
    }
}

#[test]
fn agent_signs_authentication() {
    runtime().block_on(async {
        let setup = Setup::new();
        let (a, b) = tokio::io::duplex(1 << 16);
        tokio::spawn(keys::agent::server::serve(Once(Some(b)), ()));
        let mut agent = AgentClient::connect(a);
        agent.add_identity(&setup.user, &[]).await.unwrap();
        let identities = agent.request_identities().await.unwrap();
        let held = identities[0].public_key().into_owned();

        let (mut session, ..) = setup.connect().await;
        // The agent can't sign for a key it doesn't hold; the attempt is
        // abandoned and the session stays usable.
        let other = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
        let refused = session
            .authenticate_publickey_with("alice", other.public_key().clone(), None, &mut agent)
            .await;
        assert!(matches!(
            refused,
            Err(glomar_ssh::AgentAuthError::Key(keys::Error::AgentFailure))
        ));
        let accepted = session
            .authenticate_publickey_with("alice", held, None, &mut agent)
            .await
            .unwrap();
        assert!(accepted.success());
    });
}

struct Listening;

impl server::Server for Listening {
    type Handler = Features;

    fn new_client(&mut self, _: Option<std::net::SocketAddr>) -> Features {
        Features {
            user_key: PrivateKey::random(&mut OsRng, Algorithm::Ed25519)
                .unwrap()
                .public_key()
                .clone(),
            password: String::new(),
            code: String::new(),
            greeting: Vec::new(),
        }
    }
}

#[test]
fn shutdown_disconnects_sessions() {
    use glomar_ssh::server::Server as _;
    runtime().block_on(async {
        let host = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
        let config = Arc::new(server::Config {
            keys: vec![host.clone()],
            ..Default::default()
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (handle_tx, handle_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let mut listening = Listening;
            let running = listening.run_on_socket(config, &listener);
            handle_tx.send(running.handle()).unwrap();
            running.await
        });
        let handle = handle_rx.await.unwrap();
        let (tx, _rx) = mpsc::unbounded_channel();
        let client = Client {
            host_key: host.public_key().clone(),
            announced: Arc::default(),
            from_server: tx,
            bye: Arc::default(),
        };
        let bye = client.bye.clone();
        let session = client::connect(Arc::default(), address, client)
            .await
            .unwrap();
        let reason = random_text();
        handle.shutdown(reason.clone());
        server.await.unwrap().unwrap();
        session.await.unwrap();
        assert_eq!(bye.lock().unwrap().as_deref(), Some(reason.as_str()));
    });
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
}
