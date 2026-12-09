//! Interop with OpenSSH beyond the transport: `ssh-agent` and `ssh-add`,
//! `ssh-keygen`'s certificates, keyboard-interactive and host key rotation
//! with `ssh`, and certificates against `sshd -i`.
//!
//! Skipped when the binaries are missing; `sshd` is found as in
//! `tests/openssh.rs`, under `$GLOMAR_SSHD_ROOT`.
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
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};

use glomar_ssh::keys::agent::AgentIdentity;
use glomar_ssh::keys::agent::client::AgentClient;
use glomar_ssh::keys::ssh_key::rand_core::OsRng;
use glomar_ssh::keys::{
    self, Algorithm, Certificate, EcdsaCurve, Fingerprint, HashAlg, PrivateKey, PublicKey,
    PublicKeyOrCertificate,
};
use glomar_ssh::server::{Auth, ChannelOpenHandle, Msg, Response, Session, VerifiedPublicKey};
use glomar_ssh::{Channel, ChannelId, Error, Preferred, client, server};

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("glomar-ssh-{:016x}", rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        drop(std::fs::remove_dir_all(&self.0));
    }
}

fn binary(path: &str) -> Option<PathBuf> {
    Path::new(path).is_file().then(|| PathBuf::from(path))
}

fn run(program: &Path, args: &[&str]) -> std::process::Output {
    let output = std::process::Command::new(program)
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{} {args:?}: {}",
        program.display(),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

/// `ssh-keygen -t <args>` into `dir/name`; the path.
fn keygen(keygen: &Path, dir: &Path, name: &str, args: &[&str]) -> PathBuf {
    let path = dir.join(name);
    let path_str = path.to_str().unwrap();
    let mut all = vec!["-q", "-N", "", "-C", name, "-f", path_str];
    all.extend_from_slice(args);
    run(keygen, &all);
    path
}

fn same(a: &PublicKey, b: &PublicKey) -> bool {
    a.fingerprint(HashAlg::Sha256) == b.fingerprint(HashAlg::Sha256)
}

fn fresh(alg: Algorithm) -> PrivateKey {
    PrivateKey::random(&mut OsRng, alg).unwrap()
}

/// Accepts certificates from `ca` naming the user, keyboard-interactive
/// answers `answers`, and keys in `keys`; records every key whose signature
/// verified. `exec` exits 0.
#[derive(Clone, Default)]
struct Gate {
    ca: Option<Fingerprint>,
    answers: Vec<String>,
    keys: Vec<PublicKey>,
    verified: Arc<Mutex<Vec<PublicKey>>>,
    /// How long `exec` waits before exiting.
    linger: std::time::Duration,
}

impl server::Handler for Gate {
    type Error = Error;

    async fn auth_publickey(
        &mut self,
        _: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        self.verified.lock().unwrap().push(key.public_key.clone());
        Ok(if self.keys.iter().any(|k| same(k, key.public_key)) {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn auth_openssh_certificate(
        &mut self,
        user: &str,
        cert: &Certificate,
    ) -> Result<Auth, Self::Error> {
        let trusted = self.ca.iter().any(|ca| cert.validate([ca]).is_ok());
        Ok(
            if trusted && cert.valid_principals().iter().any(|p| p == user) {
                Auth::Accept
            } else {
                Auth::reject()
            },
        )
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        _: &str,
        _: &str,
        response: Option<Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        let Some(response) = response else {
            let prompts = vec![("Password: ".into(), false), ("Code: ".into(), true)];
            return Ok(Auth::Partial {
                name: "".into(),
                instructions: "".into(),
                prompts: Cow::Owned(prompts),
            });
        };
        let answers: Vec<String> = response
            .map(|r| String::from_utf8_lossy(&r).into_owned())
            .collect();
        Ok(if answers == self.answers {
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
        let (handle, linger) = (session.handle(), self.linger);
        tokio::spawn(async move {
            tokio::time::sleep(linger).await;
            handle.exit_status_request(channel, 0).await.ok();
            handle.eof(channel).await.ok();
            handle.close(channel).await.ok();
        });
        Ok(())
    }
}

/// Trusts host certificates from `ca` for `name`, or the key `host`.
struct Trust {
    ca: Option<Fingerprint>,
    name: String,
    host: Option<PublicKey>,
}

impl client::Handler for Trust {
    type Error = Error;

    async fn check_server_key(&mut self, key: &PublicKeyOrCertificate) -> Result<bool, Error> {
        Ok(match key {
            PublicKeyOrCertificate::Certificate(cert) => {
                self.ca.iter().any(|ca| cert.validate([ca]).is_ok())
                    && cert.valid_principals().contains(&self.name)
            }
            PublicKeyOrCertificate::PublicKey { key, .. } => {
                self.host.as_ref().is_some_and(|h| same(h, key))
            }
        })
    }
}

/// Serves one connection from `listener` with `config` and `gate`.
async fn serve_one(listener: tokio::net::TcpListener, config: Arc<server::Config>, gate: Gate) {
    let (stream, _) = listener.accept().await.unwrap();
    let running = server::run_stream(config, stream, gate).await.unwrap();
    drop(running.await);
}

/// `ssh` to `port` as `alice` running `echo`, with `options`; its output.
async fn ssh(
    ssh: &Path,
    port: u16,
    options: &[String],
    env: &[(&str, &Path)],
) -> std::process::Output {
    let mut command = tokio::process::Command::new(ssh);
    command
        .args(["-F", "/dev/null", "-p", &port.to_string()])
        .args(options.iter().flat_map(|o| ["-o", o]))
        .args(["alice@127.0.0.1", "echo"])
        .env_remove("SSH_AUTH_SOCK")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in env {
        command.env(k, v);
    }
    command.output().await.unwrap()
}

fn options(list: &[&str]) -> Vec<String> {
    list.iter().map(|&o| o.to_owned()).collect()
}

#[test]
fn openssh_agent_with_our_client() {
    runtime().block_on(async {
        let (Some(agent_bin), Some(kg)) =
            (binary("/usr/bin/ssh-agent"), binary("/usr/bin/ssh-keygen"))
        else {
            return;
        };
        let dir = TempDir::new();
        let rsa_path = keygen(&kg, &dir.0, "rsa", &["-t", "rsa", "-b", "3072"]);
        let rsa = keys::load_secret_key(&rsa_path, None).unwrap();
        let mut ecdsa = fresh(Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP521,
        });
        ecdsa.set_comment("ecdsa");
        let mut ed = fresh(Algorithm::Ed25519);
        ed.set_comment("ed");

        // OpenSSH's agent, our client.
        let socket = dir.0.join("agent.sock");
        let _agent = tokio::process::Command::new(&agent_bin)
            .arg("-D")
            .arg("-a")
            .arg(&socket)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        for _ in 0..100 {
            if socket.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let mut agent = AgentClient::connect_uds(&socket).await.unwrap();
        for key in [&rsa, &ecdsa, &ed] {
            agent.add_identity(key, &[]).await.unwrap();
        }
        let identities = agent.request_identities().await.unwrap();
        let comments: Vec<&str> = identities.iter().map(AgentIdentity::comment).collect();
        assert_eq!(comments, ["rsa", "ecdsa", "ed"]);

        // Each signs our server's authentication, verified there; RSA with
        // both hashes.
        let host = fresh(Algorithm::Ed25519);
        let config = Arc::new(server::Config {
            keys: vec![host.clone()],
            auth_rejection_time: std::time::Duration::ZERO,
            ..Default::default()
        });
        let gate = Gate::default();
        let verified = gate.verified.clone();
        let (a, b) = tokio::io::duplex(1 << 16);
        tokio::spawn(server::run_stream(config, b, gate).await.unwrap());
        let trust = Trust {
            ca: None,
            name: String::new(),
            host: Some(host.public_key().clone()),
        };
        let mut session = client::connect_stream(Arc::default(), a, trust)
            .await
            .unwrap();
        let mut attempts = Vec::new();
        for id in &identities {
            let key = id.public_key().into_owned();
            let hashes: &[Option<HashAlg>] = if key.algorithm().is_rsa() {
                &[None, Some(HashAlg::Sha512)]
            } else {
                &[None]
            };
            for &hash in hashes {
                let result = session
                    .authenticate_publickey_with("alice", key.clone(), hash, &mut agent)
                    .await
                    .unwrap();
                assert!(!result.success());
                attempts.push(key.clone());
            }
        }
        let verified = verified.lock().unwrap().clone();
        assert_eq!(verified.len(), attempts.len());
        assert!(verified.iter().zip(&attempts).all(|(v, a)| same(v, a)));

        // OpenSSH's agent checks the server's signature in the binding.
        let binding = session.agent_session_binding().unwrap().clone();
        agent.bind_session(&binding, false).await.unwrap();

        agent.lock(b"passphrase").await.unwrap();
        assert!(agent.request_identities().await.unwrap().is_empty());
        assert!(agent.unlock(b"wrong").await.is_err());
        agent.unlock(b"passphrase").await.unwrap();
        agent.remove_identity(ed.public_key()).await.unwrap();
        assert_eq!(agent.request_identities().await.unwrap().len(), 2);
        agent.remove_all_identities().await.unwrap();
        assert!(agent.request_identities().await.unwrap().is_empty());
    });
}

#[test]
fn our_agent_with_ssh_add() {
    runtime().block_on(async {
        let (Some(add), Some(kg)) = (binary("/usr/bin/ssh-add"), binary("/usr/bin/ssh-keygen"))
        else {
            return;
        };
        let dir = TempDir::new();
        let rsa_path = keygen(&kg, &dir.0, "rsa", &["-t", "rsa", "-b", "2048"]);
        let rsa = keys::load_public_key(rsa_path.with_extension("pub")).unwrap();
        let ours = dir.0.join("ours.sock");
        let listener = tokio::net::UnixListener::bind(&ours).unwrap();
        tokio::spawn(keys::agent::server::serve(Incoming(listener), ()));
        let ed_path = keygen(&kg, &dir.0, "ed", &["-t", "ed25519"]);
        let ssh_add = |args: &[&str]| {
            let output = std::process::Command::new(&add)
                .args(args)
                .env("SSH_AUTH_SOCK", &ours)
                .output()
                .unwrap();
            (
                output.status.code(),
                String::from_utf8_lossy(&output.stdout).into_owned(),
            )
        };
        let (rsa_str, ed_str) = (rsa_path.to_str().unwrap(), ed_path.to_str().unwrap());
        assert_eq!(ssh_add(&[rsa_str]).0, Some(0));
        assert_eq!(ssh_add(&["-t", "1", ed_str]).0, Some(0));
        let (status, listed) = ssh_add(&["-L"]);
        assert_eq!(status, Some(0));
        let ed_pub = keys::load_public_key(ed_path.with_extension("pub")).unwrap();
        assert!(listed.contains(&ed_pub.to_openssh().unwrap()));
        assert!(listed.contains(&rsa.to_openssh().unwrap()));
        // `-T` signs with each key and checks the signature.
        let ed_pub_path = ed_path.with_extension("pub");
        assert_eq!(ssh_add(&["-T", ed_pub_path.to_str().unwrap()]).0, Some(0));
        // The lifetime constraint.
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        let (_, listed) = ssh_add(&["-L"]);
        assert!(!listed.contains(&ed_pub.to_openssh().unwrap()));
        assert_eq!(ssh_add(&["-d", rsa_str]).0, Some(0));
        assert_eq!(ssh_add(&["-l"]).0, Some(1));
    });
}

/// A Unix listener's connections, for the agent server.
struct Incoming(tokio::net::UnixListener);

impl futures_core::Stream for Incoming {
    type Item = std::io::Result<tokio::net::UnixStream>;

    fn poll_next(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        self.0.poll_accept(cx).map(|r| Some(r.map(|(s, _)| s)))
    }
}

/// `ssh-keygen -s`: a certificate for `key`'s public key, by `ca`.
fn certify(kg: &Path, ca: &Path, key: &Path, host: bool, principals: &str) -> Certificate {
    let public = key.with_extension("pub");
    let mut args = vec![
        "-q",
        "-s",
        ca.to_str().unwrap(),
        "-I",
        "id",
        "-n",
        principals,
        "-V",
        "-5m:+1h",
    ];
    if host {
        args.push("-h");
    }
    args.push(public.to_str().unwrap());
    run(kg, &args);
    let name = format!("{}-cert.pub", key.file_name().unwrap().to_str().unwrap());
    keys::load_openssh_certificate(key.with_file_name(name)).unwrap()
}

#[test]
fn certificates_interop() {
    runtime().block_on(async {
        let (Some(kg), Some(ssh_bin)) = (binary("/usr/bin/ssh-keygen"), binary("/usr/bin/ssh"))
        else {
            return;
        };
        let dir = TempDir::new();
        let ca_path = keygen(&kg, &dir.0, "ca", &["-t", "ed25519"]);
        let rsa_ca_path = keygen(&kg, &dir.0, "rsa_ca", &["-t", "rsa", "-b", "2048"]);
        let ca = keys::load_public_key(ca_path.with_extension("pub")).unwrap();
        let ca_fp = ca.fingerprint(HashAlg::Sha256);
        let host_path = keygen(&kg, &dir.0, "host", &["-t", "ecdsa", "-b", "256"]);
        let host = keys::load_secret_key(&host_path, None).unwrap();
        let host_cert = certify(&kg, &ca_path, &host_path, true, "127.0.0.1,localhost");
        let user_path = keygen(&kg, &dir.0, "user", &["-t", "ed25519"]);
        let user = Arc::new(keys::load_secret_key(&user_path, None).unwrap());
        let user_cert = certify(&kg, &ca_path, &user_path, false, "alice");

        assert!(host_cert.cert_type().is_host() && user_cert.cert_type().is_user());
        assert!(same(host_cert.public_key(), host.public_key()));
        assert_eq!(user_cert.valid_principals(), ["alice"]);
        user_cert.validate([&ca_fp]).unwrap();
        // An RSA authority signs with `rsa-sha2-512`.
        let rsa_user = keygen(&kg, &dir.0, "rsa_user", &["-t", "ed25519"]);
        let by_rsa = certify(&kg, &rsa_ca_path, &rsa_user, false, "alice");
        let rsa_ca = keys::load_public_key(rsa_ca_path.with_extension("pub")).unwrap();
        by_rsa
            .validate([&rsa_ca.fingerprint(HashAlg::Sha256)])
            .unwrap();
        assert!(by_rsa.validate([&ca_fp]).is_err());

        let config = Arc::new(server::Config {
            keys: vec![host.clone()],
            certificates: vec![host_cert.clone()],
            auth_rejection_time: std::time::Duration::ZERO,
            ..Default::default()
        });
        let gate = Gate {
            ca: Some(ca_fp.clone()),
            ..Gate::default()
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        // OpenSSH's `ssh` trusts our host certificate, and signs in with its
        // user certificate.
        let known_hosts = dir.0.join("known_hosts");
        let ca_line = std::fs::read_to_string(ca_path.with_extension("pub")).unwrap();
        std::fs::write(
            &known_hosts,
            format!("@cert-authority [127.0.0.1]:{port} {ca_line}"),
        )
        .unwrap();
        let opts = [
            options(&[
                "BatchMode=yes",
                "StrictHostKeyChecking=yes",
                "IdentitiesOnly=yes",
                "LogLevel=ERROR",
                "PreferredAuthentications=publickey",
                "UpdateHostKeys=no",
            ]),
            vec![
                format!("UserKnownHostsFile={}", known_hosts.display()),
                format!("IdentityFile={}", user_path.display()),
                format!("CertificateFile={}", dir.0.join("user-cert.pub").display()),
            ],
        ]
        .concat();
        let server = tokio::spawn(serve_one(listener, config.clone(), gate.clone()));
        let output = ssh(&ssh_bin, port, &opts, &[]).await;
        server.await.unwrap();
        assert_eq!(
            output.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );

        // Our client does the same against our server.
        let (a, b) = tokio::io::duplex(1 << 16);
        tokio::spawn(server::run_stream(config, b, gate).await.unwrap());
        let client_config = Arc::new(client::Config {
            preferred: Preferred {
                host_key_certificates: vec![host.algorithm()].into(),
                ..Preferred::default()
            },
            ..Default::default()
        });
        let trust = Trust {
            ca: Some(ca_fp),
            name: "127.0.0.1".into(),
            host: None,
        };
        let mut session = client::connect_stream(client_config, a, trust)
            .await
            .unwrap();
        let wrong = session
            .authenticate_openssh_cert("bob", user.clone(), user_cert.clone())
            .await
            .unwrap();
        assert!(!wrong.success());
        let right = session
            .authenticate_openssh_cert("alice", user, user_cert)
            .await
            .unwrap();
        assert!(right.success());
    });
}

/// Our client against `sshd`, which checks principals against the login.
#[test]
fn certificates_with_sshd() {
    runtime().block_on(async {
        let (Some(kg), Some((sshd, root))) = (binary("/usr/bin/ssh-keygen"), sshd()) else {
            return;
        };
        let dir = TempDir::new();
        let ca_path = keygen(&kg, &dir.0, "ca", &["-t", "ed25519"]);
        let ca_fp = keys::load_public_key(ca_path.with_extension("pub"))
            .unwrap()
            .fingerprint(HashAlg::Sha256);
        let host_path = keygen(&kg, &dir.0, "host", &["-t", "ecdsa", "-b", "256"]);
        let host = keys::load_secret_key(&host_path, None).unwrap();
        certify(&kg, &ca_path, &host_path, true, "localhost");
        let user_path = keygen(&kg, &dir.0, "user", &["-t", "ed25519"]);
        let user = Arc::new(keys::load_secret_key(&user_path, None).unwrap());
        let login = std::env::var("USER").unwrap();
        let login_cert = certify(&kg, &ca_path, &user_path, false, &login);
        let sshd_config = dir.0.join("sshd_config");
        std::fs::write(
            &sshd_config,
            format!(
                "HostKey {}\nHostCertificate {}\nTrustedUserCAKeys {}\n\
                 AuthorizedKeysFile none\n{}\
                 StrictModes no\nPidFile none\nUsePAM no\nLogLevel ERROR\n",
                host_path.display(),
                dir.0.join("host-cert.pub").display(),
                ca_path.with_extension("pub").display(),
                libexec_options(&root),
            ),
        )
        .unwrap();
        let mut child = sshd_child(&sshd, &root, &sshd_config, &dir.0);
        let stream = tokio::io::join(child.stdout.take().unwrap(), child.stdin.take().unwrap());
        let trust = Trust {
            ca: Some(ca_fp),
            name: "localhost".into(),
            host: None,
        };
        let client_config = Arc::new(client::Config {
            preferred: Preferred {
                host_key_certificates: vec![host.algorithm()].into(),
                ..Preferred::default()
            },
            ..Default::default()
        });
        let mut session = client::connect_stream(client_config, stream, trust)
            .await
            .unwrap();
        let auth = session
            .authenticate_openssh_cert(&login, user, login_cert)
            .await
            .unwrap();
        assert!(auth.success(), "{}", sshd_log(&dir.0));

        // `sshd` proves its key.
        session
            .hostkeys_prove(vec![host.public_key().clone()])
            .await
            .unwrap();
        session
            .disconnect(glomar_ssh::Disconnect::ByApplication, "", "")
            .await
            .unwrap();
        drop(session.await);
        child.wait().await.unwrap();
    });
}

/// `sshd` and its root, if installed there.
/// `SshdSessionPath` and `SshdAuthPath` for the binaries `root` has:
/// OpenSSH 9.8 split off `sshd-session`, and 10.0 `sshd-auth`; older
/// releases reject the options.
fn libexec_options(root: &Path) -> String {
    use std::fmt::Write as _;
    let libexec = root.join("usr/lib/openssh");
    let mut options = String::new();
    for (option, file) in [
        ("SshdSessionPath", "sshd-session"),
        ("SshdAuthPath", "sshd-auth"),
    ] {
        if libexec.join(file).is_file() {
            writeln!(options, "{option} {}", libexec.join(file).display()).unwrap();
        }
    }
    options
}

fn sshd() -> Option<(PathBuf, PathBuf)> {
    let root = PathBuf::from(std::env::var_os("GLOMAR_SSHD_ROOT").unwrap_or_else(|| "/".into()));
    let sshd = root.join("usr/sbin/sshd");
    sshd.is_file().then(|| {
        (
            std::fs::canonicalize(sshd).unwrap(),
            std::fs::canonicalize(root).unwrap(),
        )
    })
}

fn sshd_child(sshd: &Path, root: &Path, config: &Path, dir: &Path) -> tokio::process::Child {
    tokio::process::Command::new(sshd)
        .args(["-i", "-f"])
        .arg(config)
        .arg("-E")
        .arg(dir.join("sshd.log"))
        .env(
            "LD_LIBRARY_PATH",
            root.join(format!("usr/lib/{}-linux-gnu", std::env::consts::ARCH)),
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap()
}

fn sshd_log(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("sshd.log")).unwrap_or_default()
}

#[test]
fn keyboard_interactive_and_host_key_rotation_with_ssh() {
    runtime().block_on(async {
        let Some(ssh_bin) = binary("/usr/bin/ssh") else {
            return;
        };
        let dir = TempDir::new();
        let (password, code) = (
            format!("{:016x}", rand::random::<u64>()),
            format!("{:06}", rand::random_range(0..1_000_000)),
        );
        // `ssh` asks this for each prompt.
        let askpass = dir.0.join("askpass");
        std::fs::write(
            &askpass,
            format!(
                "#!/bin/sh\ncase \"$1\" in *Password*) echo {password};; *Code*) echo {code};; esac\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(
            &askpass,
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .unwrap();

        let ed = fresh(Algorithm::Ed25519);
        let others = [
            fresh(Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP256,
            }),
            fresh(Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP521,
            }),
        ];
        let config = Arc::new(server::Config {
            keys: std::iter::once(ed.clone()).chain(others.clone()).collect(),
            auth_rejection_time: std::time::Duration::ZERO,
            ..Default::default()
        });
        let gate = Gate {
            answers: vec![password, code],
            // Time for `ssh`'s proof request after authentication.
            linger: std::time::Duration::from_millis(500),
            ..Gate::default()
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        // Only the Ed25519 key is known; `ssh` learns the others.
        let known_hosts = dir.0.join("known_hosts");
        let mut public = ed.public_key().clone();
        public.set_comment("");
        std::fs::write(
            &known_hosts,
            format!("[127.0.0.1]:{port} {}\n", public.to_openssh().unwrap()),
        )
        .unwrap();
        let opts = [
            options(&[
                "BatchMode=no",
                "StrictHostKeyChecking=yes",
                "LogLevel=ERROR",
                "PreferredAuthentications=keyboard-interactive",
                "NumberOfPasswordPrompts=1",
                "UpdateHostKeys=yes",
            ]),
            vec![format!("UserKnownHostsFile={}", known_hosts.display())],
        ]
        .concat();
        let env = [
            ("SSH_ASKPASS", askpass.as_path()),
            ("SSH_ASKPASS_REQUIRE", Path::new("force")),
            ("DISPLAY", Path::new(":0")),
        ];
        let server = tokio::spawn(serve_one(listener, config, gate));
        let output = ssh(&ssh_bin, port, &opts, &env).await;
        server.await.unwrap();
        assert_eq!(
            output.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let learned = keys::known_hosts::known_host_keys_path("127.0.0.1", port, &known_hosts)
            .unwrap()
            .into_iter()
            .map(|(_, k)| k)
            .collect::<Vec<_>>();
        for key in others.iter().map(PrivateKey::public_key) {
            assert!(learned.iter().any(|k| same(k, key)), "{learned:?}");
        }
    });
}

/// The OpenSSH root of [`sshd`] if its `ssh` lists `ssh-mldsa44-ed25519`
/// (10.6p2 and later), for the client tools too.
fn composite_root() -> Option<PathBuf> {
    let (_, root) = sshd()?;
    let ssh = root.join("usr/bin/ssh");
    let listed = ssh.is_file().then(|| run(&ssh, &["-Q", "key"]).stdout)?;
    let listed = String::from_utf8(listed).unwrap();
    listed
        .lines()
        .any(|l| l == "ssh-mldsa44-ed25519")
        .then_some(root)
}

fn write_private(path: &Path, pem: &str) {
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    std::io::Write::write_all(&mut file, pem.as_bytes()).unwrap();
}

/// `ssh-mldsa44-ed25519` both ways: `ssh-keygen`'s plain and encrypted
/// key files and composite-CA certificates read by us, ours by
/// `ssh-keygen`; `ssh` against our server, and our client against `sshd`,
/// so each side signs as host and as user.
#[test]
fn composite_keys_with_openssh() {
    runtime().block_on(async {
        let Some(root) = composite_root() else {
            return;
        };
        let kg = root.join("usr/bin/ssh-keygen");
        let dir = TempDir::new();
        let ours = composite_files(&kg, &dir.0);

        let composite = ["-t", "mldsa44-ed25519"];
        let ca_path = keygen(&kg, &dir.0, "ca", &composite);
        let host_path = keygen(&kg, &dir.0, "host", &composite);
        certify(&kg, &ca_path, &host_path, true, "localhost");
        let user_path = keygen(&kg, &dir.0, "user", &composite);
        let login = std::env::var("USER").unwrap();
        let user_cert = certify(&kg, &ca_path, &user_path, false, &login);
        assert_eq!(
            user_cert.signature_key().algorithm(),
            Algorithm::MlDsa44Ed25519
        );

        ssh_against_composite_server(&root, &dir.0, &host_path, &ours).await;
        let user = Arc::new(keys::load_secret_key(&user_path, None).unwrap());
        composite_client_against_sshd(&root, &dir.0, &ca_path, &host_path, &login, user, user_cert)
            .await;
    });
}

/// `ssh-keygen`'s encrypted composite key read by us, and ours by it; ours,
/// also written unencrypted to `dir/ours`.
fn composite_files(kg: &Path, dir: &Path) -> PrivateKey {
    let password = format!("{:016x}", rand::random::<u64>());
    let theirs = dir.join("theirs");
    run(
        kg,
        &[
            "-q",
            "-N",
            &password,
            "-f",
            theirs.to_str().unwrap(),
            "-t",
            "mldsa44-ed25519",
        ],
    );
    let read = keys::load_secret_key(&theirs, Some(&password)).unwrap();
    let public = keys::load_public_key(theirs.with_extension("pub")).unwrap();
    assert!(same(read.public_key(), &public));

    let ours = fresh(Algorithm::MlDsa44Ed25519);
    write_private(
        &dir.join("ours"),
        &ours.to_openssh(keys::LineEnding::LF).unwrap(),
    );
    let encrypted = dir.join("ours_encrypted");
    let pem = ours
        .to_openssh_encrypted(&password, keys::LineEnding::LF)
        .unwrap();
    write_private(&encrypted, &pem);
    let derived = run(
        kg,
        &["-y", "-P", &password, "-f", encrypted.to_str().unwrap()],
    );
    let derived = PublicKey::from_openssh(&String::from_utf8(derived.stdout).unwrap());
    assert!(same(&derived.unwrap(), ours.public_key()));
    ours
}

/// `ssh` against our server: our signature as host, its with our key file
/// `dir/ours` as user.
async fn ssh_against_composite_server(
    root: &Path,
    dir: &Path,
    host_path: &Path,
    ours: &PrivateKey,
) {
    let config = Arc::new(server::Config {
        keys: vec![keys::load_secret_key(host_path, None).unwrap()],
        auth_rejection_time: std::time::Duration::ZERO,
        ..Default::default()
    });
    let gate = Gate {
        keys: vec![ours.public_key().clone()],
        ..Gate::default()
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let known_hosts = dir.join("known_hosts");
    let host_line = std::fs::read_to_string(host_path.with_extension("pub")).unwrap();
    std::fs::write(&known_hosts, format!("[127.0.0.1]:{port} {host_line}")).unwrap();
    let opts = [
        options(&[
            "BatchMode=yes",
            "StrictHostKeyChecking=yes",
            "IdentitiesOnly=yes",
            "LogLevel=ERROR",
            "PreferredAuthentications=publickey",
            "UpdateHostKeys=no",
            "HostKeyAlgorithms=ssh-mldsa44-ed25519",
            "PubkeyAcceptedAlgorithms=ssh-mldsa44-ed25519",
        ]),
        vec![
            format!("UserKnownHostsFile={}", known_hosts.display()),
            format!("IdentityFile={}", dir.join("ours").display()),
        ],
    ]
    .concat();
    let server = tokio::spawn(serve_one(listener, config, gate.clone()));
    let output = ssh(&root.join("usr/bin/ssh"), port, &opts, &[]).await;
    server.await.unwrap();
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let verified = gate.verified.lock().unwrap().clone();
    assert!(verified.iter().any(|k| same(k, ours.public_key())));
}

/// Our client against `sshd`: its host certificate and proof, our user
/// certificate.
async fn composite_client_against_sshd(
    root: &Path,
    dir: &Path,
    ca_path: &Path,
    host_path: &Path,
    login: &str,
    user: Arc<PrivateKey>,
    user_cert: Certificate,
) {
    let (sshd, _) = sshd().unwrap();
    let sshd_config = dir.join("sshd_config");
    std::fs::write(
        &sshd_config,
        format!(
            "HostKey {}\nHostCertificate {}\nTrustedUserCAKeys {}\n\
             AuthorizedKeysFile none\n{}\
             StrictModes no\nPidFile none\nLogLevel ERROR\n",
            host_path.display(),
            dir.join("host-cert.pub").display(),
            ca_path.with_extension("pub").display(),
            libexec_options(root),
        ),
    )
    .unwrap();
    let mut child = sshd_child(&sshd, root, &sshd_config, dir);
    let stream = tokio::io::join(child.stdout.take().unwrap(), child.stdin.take().unwrap());
    let trust = Trust {
        ca: Some(
            keys::load_public_key(ca_path.with_extension("pub"))
                .unwrap()
                .fingerprint(HashAlg::Sha256),
        ),
        name: "localhost".into(),
        host: None,
    };
    let client_config = Arc::new(client::Config {
        preferred: Preferred {
            host_key_certificates: vec![Algorithm::MlDsa44Ed25519].into(),
            ..Preferred::default()
        },
        ..Default::default()
    });
    let mut session = client::connect_stream(client_config, stream, trust)
        .await
        .unwrap();
    let auth = session
        .authenticate_openssh_cert(login, user, user_cert)
        .await
        .unwrap();
    assert!(auth.success(), "{}", sshd_log(dir));
    let host = keys::load_public_key(host_path.with_extension("pub")).unwrap();
    session.hostkeys_prove(vec![host]).await.unwrap();
    session
        .disconnect(glomar_ssh::Disconnect::ByApplication, "", "")
        .await
        .unwrap();
    drop(session.await);
    child.wait().await.unwrap();
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
}
