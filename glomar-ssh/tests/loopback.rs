//! glomar-ssh's client against its own server, in memory.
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

use std::sync::Arc;

use glomar_ssh::keys::ssh_key::rand_core::OsRng;
use glomar_ssh::keys::{self, Algorithm, EcdsaCurve, PrivateKey, PrivateKeyWithHashAlg, PublicKey};
use glomar_ssh::server::{Auth, ChannelOpenHandle, Msg, Session, VerifiedPublicKey};
use glomar_ssh::{Channel, ChannelId, ChannelMsg, MethodKind, client, kex, server};

struct Client {
    host_key: PublicKey,
}

impl client::Handler for Client {
    type Error = glomar_ssh::Error;

    async fn check_server_key(
        &mut self,
        key: &keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(
            matches!(key, keys::PublicKeyOrCertificate::PublicKey { key, .. } if *key == self.host_key),
        )
    }
}

/// Echoes `exec`'s command back, then the data it gets until EOF, then
/// exits with the data's length.
struct Echo {
    user_key: PublicKey,
    received: usize,
}

impl server::Handler for Echo {
    type Error = glomar_ssh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        Ok(if user == "alice" && password == "correct horse" {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        Ok(if user == "alice" && *key.public_key == self.user_key {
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
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        session.data(channel, data.to_vec())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.received += data.len();
        session.data(channel, data.to_vec())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.exit_status_request(channel, u32::try_from(self.received).unwrap())?;
        session.eof(channel)?;
        session.close(channel)
    }
}

fn random_bytes(len: usize) -> Vec<u8> {
    (0..len).map(|_| rand::random()).collect()
}

/// Sends `payload` and EOF from one task while reading from another; what
/// came back and the exit status.
async fn round_trip(channel: Channel<client::Msg>, payload: Vec<u8>) -> (Vec<u8>, Option<u32>) {
    let (mut read_half, write_half) = channel.split();
    let writer = tokio::spawn(async move {
        write_half.data(&payload[..]).await.unwrap();
        write_half.eof().await.unwrap();
    });
    let (mut echoed, mut exit) = (Vec::new(), None);
    while let Some(msg) = read_half.wait().await {
        match msg {
            ChannelMsg::Data { data } => echoed.extend_from_slice(&data),
            ChannelMsg::ExitStatus { exit_status } => exit = Some(exit_status),
            ChannelMsg::Close => break,
            _ => {}
        }
    }
    writer.await.unwrap();
    (echoed, exit)
}

#[test]
fn auth_exec_and_flow_control() {
    runtime().block_on(async {
        let host = PrivateKey::random(
            &mut OsRng,
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP256,
            },
        )
        .unwrap();
        let user = Arc::new(PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap());
        // Small windows and packets, so the transfer needs many adjustments.
        let server_config = Arc::new(server::Config {
            keys: vec![host.clone()],
            auth_rejection_time: std::time::Duration::ZERO,
            window_size: 4096,
            maximum_packet_size: 1024,
            ..Default::default()
        });
        let client_config = Arc::new(client::Config {
            window_size: 3000,
            maximum_packet_size: 512,
            channel_buffer_size: 2,
            preferred: glomar_ssh::Preferred {
                kex: vec![kex::MLKEM768X25519_SHA256].into(),
                ..Default::default()
            },
            ..Default::default()
        });

        let (a, b) = tokio::io::duplex(1 << 16);
        let echo = Echo {
            user_key: user.public_key().clone(),
            received: 0,
        };
        let running = server::run_stream(server_config, b, echo).await.unwrap();
        let client = Client {
            host_key: host.public_key().clone(),
        };
        let mut session = client::connect_stream(client_config, a, client)
            .await
            .unwrap();

        let none = session.authenticate_none("alice").await.unwrap();
        let client::AuthResult::Failure {
            remaining_methods, ..
        } = none
        else {
            panic!("none must fail");
        };
        assert!(remaining_methods.contains(&MethodKind::PublicKey));
        assert!(
            !session
                .authenticate_password("alice", "wrong")
                .await
                .unwrap()
                .success()
        );
        let other = Arc::new(PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap());
        assert!(
            !session
                .authenticate_publickey("alice", PrivateKeyWithHashAlg::new(other, None))
                .await
                .unwrap()
                .success()
        );
        assert!(
            session
                .authenticate_publickey("alice", PrivateKeyWithHashAlg::new(user, None))
                .await
                .unwrap()
                .success()
        );

        let channel = session.channel_open_session().await.unwrap();
        channel.exec(true, "echo").await.unwrap();
        let payload = random_bytes(rand::random_range(50_000..200_000));
        let (echoed, exit) = round_trip(channel, payload.clone()).await;
        assert_eq!(&echoed[..4], b"echo");
        assert_eq!(echoed[4..], payload[..]);
        assert_eq!(exit, Some(u32::try_from(payload.len()).unwrap()));

        session
            .disconnect(glomar_ssh::Disconnect::ByApplication, "", "")
            .await
            .unwrap();
        session.await.unwrap();
        running.await.unwrap();
    });
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
}
