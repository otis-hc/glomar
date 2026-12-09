//! Interop with OpenSSH, both ways: OpenSSH's `ssh` against glomar-ssh's
//! server, and glomar-ssh's client against `sshd -i`. Keys go both ways
//! too: `ssh-keygen`'s are read here, and ours are handed to OpenSSH.
//!
//! With the `zlib` feature, every other suite is compressed with
//! `zlib@openssh.com`, the one OpenSSH still offers.
//!
//! Skipped when the binaries are missing, and suites the local OpenSSH
//! lacks (`ssh -Q`; 9.6 has no ML-KEM) are skipped too. `sshd` is found
//! under `$GLOMAR_SSHD_ROOT` (default `/`), as `usr/sbin/sshd` beside
//! `usr/lib/openssh/sshd-session` and `sshd-auth`, and its libraries under
//! `usr/lib/<arch>-linux-gnu`, so an extracted package works without
//! installing it. `ssh -Q` is asked of `usr/bin/ssh` there, else of
//! `/usr/bin/ssh`.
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

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;

use glomar_ssh::compression::{self, Compression};
use glomar_ssh::keys::ssh_key::rand_core::OsRng;
use glomar_ssh::keys::{
    self, Algorithm, EcdsaCurve, HashAlg, LineEnding, PrivateKey, PrivateKeyWithHashAlg, PublicKey,
    PublicKeyOrCertificate,
};
use glomar_ssh::server::{Auth, ChannelOpenHandle, Msg, Session, VerifiedPublicKey};
use glomar_ssh::{
    Channel, ChannelId, ChannelMsg, Names, Preferred, cipher, client, kex, mac, server,
};
use tokio::io::AsyncWriteExt as _;

/// `(kex, cipher, mac, host key algorithm)`: every method, cipher and MAC
/// family, and each host key type.
const SUITES: &[(&str, &str, &str, &str)] = &[
    (
        "mlkem768x25519-sha256",
        "chacha20-poly1305@openssh.com",
        "hmac-sha2-256-etm@openssh.com",
        "ssh-ed25519",
    ),
    (
        "curve25519-sha256",
        "aes256-gcm@openssh.com",
        "hmac-sha2-256-etm@openssh.com",
        "ecdsa-sha2-nistp256",
    ),
    (
        "curve25519-sha256@libssh.org",
        "aes128-gcm@openssh.com",
        "hmac-sha2-256-etm@openssh.com",
        "rsa-sha2-512",
    ),
    (
        "ecdh-sha2-nistp256",
        "aes256-ctr",
        "hmac-sha2-512-etm@openssh.com",
        "rsa-sha2-256",
    ),
    (
        "ecdh-sha2-nistp384",
        "aes192-ctr",
        "hmac-sha2-256",
        "ecdsa-sha2-nistp384",
    ),
    (
        "ecdh-sha2-nistp521",
        "aes128-ctr",
        "hmac-sha2-512",
        "ssh-ed25519",
    ),
    (
        "sntrup761x25519-sha512",
        "chacha20-poly1305@openssh.com",
        "hmac-sha2-512-etm@openssh.com",
        "rsa-sha2-512",
    ),
    (
        "sntrup761x25519-sha512@openssh.com",
        "aes256-gcm@openssh.com",
        "hmac-sha2-256",
        "ecdsa-sha2-nistp384",
    ),
    (
        "curve25519-sha256",
        "aes256-ctr",
        "hmac-sha1-etm@openssh.com",
        "ecdsa-sha2-nistp521",
    ),
    // The legacy ones, in `ALL_*` only.
    (
        "curve25519-sha256",
        "aes128-cbc",
        "umac-64-etm@openssh.com",
        "ssh-ed25519",
    ),
    (
        "ecdh-sha2-nistp256",
        "3des-cbc",
        "umac-128@openssh.com",
        "ecdsa-sha2-nistp256",
    ),
    (
        "mlkem768x25519-sha256",
        "aes256-cbc",
        "hmac-md5-96-etm@openssh.com",
        "rsa-sha2-256",
    ),
    (
        "curve25519-sha256",
        "aes192-cbc",
        "hmac-sha1-96",
        "ecdsa-sha2-nistp384",
    ),
    (
        "ecdh-sha2-nistp384",
        "aes128-ctr",
        "umac-64@openssh.com",
        "rsa-sha2-512",
    ),
    (
        "curve25519-sha256",
        "aes256-gcm@openssh.com",
        "umac-128-etm@openssh.com",
        "ssh-ed25519",
    ),
    (
        "sntrup761x25519-sha512",
        "aes192-ctr",
        "hmac-md5",
        "ecdsa-sha2-nistp521",
    ),
    (
        "curve25519-sha256",
        "aes128-ctr",
        "hmac-sha1-96-etm@openssh.com",
        "ssh-ed25519",
    ),
    (
        "ecdh-sha2-nistp521",
        "3des-cbc",
        "hmac-md5-etm@openssh.com",
        "rsa-sha2-512",
    ),
];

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

fn binary(path: &Path) -> Option<PathBuf> {
    path.is_file().then(|| path.to_path_buf())
}

/// Whether `ssh`'s release implements every algorithm of `suite`.
fn supported(ssh: &Path, &(kex, cipher, mac, host_key): &(&str, &str, &str, &str)) -> bool {
    let query = |what: &str| {
        let output = std::process::Command::new(ssh)
            .args(["-Q", what])
            .output()
            .unwrap();
        String::from_utf8(output.stdout).unwrap()
    };
    [
        ("kex", kex),
        ("cipher", cipher),
        ("mac", mac),
        ("key-sig", host_key),
    ]
    .iter()
    .all(|&(what, name)| query(what).lines().any(|line| line == name))
}

/// A hung peer fails the test instead of stalling it.
async fn within<T>(what: &str, future: impl Future<Output = T>) -> T {
    tokio::time::timeout(std::time::Duration::from_secs(120), future)
        .await
        .unwrap_or_else(|_| panic!("{what}: no progress in 120 s"))
}

fn write_private(path: &Path, key: &PrivateKey) {
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    std::io::Write::write_all(
        &mut file,
        key.to_openssh(LineEnding::LF).unwrap().as_bytes(),
    )
    .unwrap();
}

/// `ssh-keygen`'s keys, read by us: Ed25519, ECDSA on each curve, RSA.
fn keygen_host_keys(dir: &Path) -> Option<Vec<PrivateKey>> {
    let keygen = binary(Path::new("/usr/bin/ssh-keygen"))?;
    let kinds: [&[&str]; 5] = [
        &["-t", "ed25519"],
        &["-t", "ecdsa", "-b", "256"],
        &["-t", "ecdsa", "-b", "384"],
        &["-t", "ecdsa", "-b", "521"],
        &["-t", "rsa", "-b", "3072"],
    ];
    let keys = kinds.iter().enumerate().map(|(i, args)| {
        let path = dir.join(format!("keygen{i}"));
        let status = std::process::Command::new(&keygen)
            .args(*args)
            .args(["-q", "-N", "", "-C", "comment", "-f"])
            .arg(&path)
            .status()
            .unwrap();
        assert!(status.success());
        let key = keys::load_secret_key(&path, None).unwrap();
        assert_eq!(key.comment(), "comment");
        let public = keys::load_public_key(path.with_extension("pub")).unwrap();
        assert_eq!(&public, key.public_key());
        // Our re-encoding reads back the same.
        let again = PrivateKey::from_openssh(&*key.to_openssh(LineEnding::LF).unwrap()).unwrap();
        assert_eq!(again.public_key(), key.public_key());
        key
    });
    Some(keys.collect())
}

/// Encrypted keys both ways: `ssh-keygen`'s under each cipher it writes
/// (`chacha20-poly1305@openssh.com` is refused), and ours read by
/// `ssh-keygen -y`.
#[test]
fn encrypted_keys_with_ssh_keygen() {
    let Some(keygen) = binary(Path::new("/usr/bin/ssh-keygen")) else {
        return;
    };
    let dir = TempDir::new();
    let password = format!("pass {:x}", rand::random::<u64>());
    let ciphers = [
        "aes128-ctr",
        "aes256-ctr",
        "aes192-cbc",
        "aes256-cbc",
        "aes128-gcm@openssh.com",
        "aes256-gcm@openssh.com",
        "chacha20-poly1305@openssh.com",
    ];
    let types = ["ed25519", "ecdsa", "rsa"];
    for (i, (cipher, kind)) in ciphers.iter().zip(types.iter().cycle()).enumerate() {
        let path = dir.0.join(format!("theirs{i}"));
        let rounds = rand::random_range(1..4).to_string();
        let status = std::process::Command::new(&keygen)
            .args(["-q", "-t", kind, "-N", &password])
            .args(["-Z", cipher, "-a", &rounds, "-f"])
            .arg(&path)
            .status()
            .unwrap();
        assert!(status.success());
        let read = keys::load_secret_key(&path, Some(&password));
        if cipher.starts_with("chacha20") {
            assert!(
                matches!(read, Err(keys::Error::UnsupportedKeyType { .. })),
                "{cipher}"
            );
            continue;
        }
        let public = keys::load_public_key(path.with_extension("pub")).unwrap();
        assert_eq!(read.unwrap().public_key(), &public, "{cipher}");
        assert!(
            matches!(
                keys::load_secret_key(&path, Some("wrong")),
                Err(keys::Error::KeyIsEncrypted)
            ),
            "{cipher}"
        );
    }

    let ours = PrivateKey::random(
        &mut OsRng,
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP256,
        },
    )
    .unwrap();
    let path = dir.0.join("ours");
    std::fs::write(
        &path,
        ours.to_openssh_encrypted(&password, LineEnding::LF)
            .unwrap()
            .as_bytes(),
    )
    .unwrap();
    std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    let derive = |password: &str| {
        std::process::Command::new(&keygen)
            .args(["-y", "-P", password, "-f"])
            .arg(&path)
            .output()
            .unwrap()
    };
    let output = derive(&password);
    assert!(output.status.success());
    let public = PublicKey::from_openssh(core::str::from_utf8(&output.stdout).unwrap()).unwrap();
    assert_eq!(&public, ours.public_key());
    assert!(!derive("wrong").status.success());
}

/// PKCS#8, PKCS#1 and RFC 5915 keys from `openssl`, plain and encrypted
/// with each PRF and AES key size, checked against `ssh-keygen -y`; and
/// ours read back by `ssh-keygen`.
#[test]
fn pkcs8_with_openssl() {
    let (Some(openssl), Some(keygen)) = (
        binary(Path::new("/usr/bin/openssl")),
        binary(Path::new("/usr/bin/ssh-keygen")),
    ) else {
        return;
    };
    let dir = TempDir::new();
    let password = format!("pass {:x}", rand::random::<u64>());
    let run = |program: &Path, args: &[&str]| {
        let output = std::process::Command::new(program)
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{args:?}");
        output.stdout
    };
    let derive = |path: &Path, password: &str| {
        let path = path.to_str().unwrap();
        let public = run(&keygen, &["-y", "-P", password, "-f", path]);
        PublicKey::from_openssh(core::str::from_utf8(&public).unwrap()).unwrap()
    };

    let kinds: [&[&str]; 3] = [
        &["-algorithm", "ed25519"],
        &["-algorithm", "ec", "-pkeyopt", "ec_paramgen_curve:P-384"],
        &["-algorithm", "rsa", "-pkeyopt", "rsa_keygen_bits:2048"],
    ];
    let schemes = [
        ("aes-128-cbc", "hmacWithSHA1"),
        ("aes-192-cbc", "hmacWithSHA512"),
        ("aes-256-cbc", "hmacWithSHA256"),
    ];
    for (i, (kind, (cipher, prf))) in kinds.iter().zip(schemes).enumerate() {
        let plain = dir.0.join(format!("plain{i}"));
        let plain_path = plain.to_str().unwrap();
        run(
            &openssl,
            &[&["genpkey", "-out", plain_path][..], kind].concat(),
        );
        std::fs::set_permissions(&plain, std::os::unix::fs::PermissionsExt::from_mode(0o600))
            .unwrap();
        // OpenSSH before 10.0 reads no PKCS#8 Ed25519 key.
        let readable = std::process::Command::new(&keygen)
            .args(["-y", "-P", "", "-f", plain_path])
            .output()
            .unwrap();
        if !readable.status.success() {
            continue;
        }
        let expected = derive(&plain, "");
        let pass_arg = format!("pass:{password}");
        let encrypted = run(
            &openssl,
            &[
                "pkcs8", "-topk8", "-in", plain_path, "-v2", cipher, "-v2prf", prf, "-passout",
                &pass_arg,
            ],
        );
        let mut pems = vec![
            (std::fs::read(&plain).unwrap(), None),
            (encrypted.clone(), Some(password.as_str())),
        ];
        // `RSA PRIVATE KEY` and `EC PRIVATE KEY`; Ed25519 has neither.
        if i > 0 {
            let traditional = run(&openssl, &["pkey", "-in", plain_path, "-traditional"]);
            pems.push((traditional, None));
        }
        for (pem, password) in pems {
            let pem = String::from_utf8(pem).unwrap();
            let key = keys::decode_secret_key(&pem, password).unwrap();
            assert_eq!(key.public_key(), &expected, "{pem}");
        }
        let encrypted = String::from_utf8(encrypted).unwrap();
        assert!(matches!(
            keys::decode_secret_key(&encrypted, Some("wrong")),
            Err(keys::Error::KeyIsEncrypted)
        ));
    }

    let ours = PrivateKey::random(
        &mut OsRng,
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP521,
        },
    )
    .unwrap();
    for (i, encrypt) in [false, true].into_iter().enumerate() {
        let path = dir.0.join(format!("ours{i}"));
        let mut pem = Vec::new();
        if encrypt {
            keys::encode_pkcs8_pem_encrypted(&ours, password.as_bytes(), 2048, &mut pem).unwrap();
        } else {
            keys::encode_pkcs8_pem(&ours, &mut pem).unwrap();
        }
        std::fs::write(&path, &pem).unwrap();
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600))
            .unwrap();
        assert_eq!(&derive(&path, &password), ours.public_key());
    }
}

/// Echoes `exec`'s command, then its data until EOF, and exits with the
/// data's length mod 256.
struct Echo {
    user_key: PublicKey,
    received: usize,
}

impl server::Handler for Echo {
    type Error = glomar_ssh::Error;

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
        session.exit_status_request(channel, u32::try_from(self.received & 0xff).unwrap())?;
        session.eof(channel)?;
        session.close(channel)
    }
}

fn random_bytes(len: usize) -> Vec<u8> {
    (0..len).map(|_| rand::random()).collect()
}

/// Whether suite `i` runs compressed.
const fn compressed(i: usize) -> bool {
    cfg!(feature = "zlib") && i.is_multiple_of(2)
}

/// Plain and compressed server configs that accept every key exchange,
/// cipher and MAC.
fn server_configs(keys: Vec<PrivateKey>) -> [Arc<server::Config>; 2] {
    let config = server::Config {
        keys,
        auth_rejection_time: std::time::Duration::ZERO,
        ..Default::default()
    };
    [Preferred::DEFAULT, Preferred::COMPRESSED].map(|preferred| {
        Arc::new(server::Config {
            preferred: Preferred {
                kex: kex::ALL_KEX_ALGORITHMS.iter().map(|&&n| n).collect(),
                cipher: cipher::ALL_CIPHERS.iter().map(|&&n| n).collect(),
                mac: mac::ALL_MAC_ALGORITHMS.iter().map(|&&n| n).collect(),
                ..preferred
            },
            ..config.clone()
        })
    })
}

#[test]
fn openssh_client_against_glomar_server() {
    runtime().block_on(async {
        let dir = TempDir::new();
        let (Some(ssh), Some(host_keys)) =
            (binary(Path::new("/usr/bin/ssh")), keygen_host_keys(&dir.0))
        else {
            return;
        };
        // Our key, read by `ssh`.
        let user = PrivateKey::random(
            &mut OsRng,
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP384,
            },
        )
        .unwrap();
        let identity = dir.0.join("identity");
        write_private(&identity, &user);

        let configs = server_configs(host_keys);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port().to_string();

        for (i, suite) in SUITES.iter().enumerate() {
            if !supported(&ssh, suite) {
                continue;
            }
            let &(kex, cipher, mac, host_key) = suite;
            let compressed = compressed(i);
            let payload = random_bytes(rand::random_range(1..300_000));
            let options = [
                "BatchMode=yes",
                "StrictHostKeyChecking=no",
                "UserKnownHostsFile=/dev/null",
                "IdentitiesOnly=yes",
                "LogLevel=ERROR",
                "PreferredAuthentications=publickey",
                "UpdateHostKeys=no",
                if compressed {
                    "Compression=yes"
                } else {
                    "Compression=no"
                },
            ]
            .map(str::to_owned)
            .into_iter()
            .chain([
                format!("KexAlgorithms={kex}"),
                format!("Ciphers={cipher}"),
                format!("MACs={mac}"),
                format!("HostKeyAlgorithms={host_key}"),
            ]);
            let mut child = tokio::process::Command::new(&ssh)
                .args(["-F", "/dev/null"])
                .args(options.flat_map(|o| ["-o".to_owned(), o]))
                .arg("-i")
                .arg(&identity)
                .args(["-p", &port, "alice@127.0.0.1", "echo"])
                .env_remove("SSH_AUTH_SOCK")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let (stream, _) = within(kex, listener.accept()).await.unwrap();
            let echo = Echo {
                user_key: user.public_key().clone(),
                received: 0,
            };
            let config = configs[usize::from(compressed)].clone();
            let running = server::run_stream(config, stream, echo).await.unwrap();
            let server = tokio::spawn(running);
            let mut stdin = child.stdin.take().unwrap();
            let sent = payload.clone();
            let feeder = tokio::spawn(async move {
                stdin.write_all(&sent).await.unwrap();
            });
            let output = within(kex, child.wait_with_output()).await.unwrap();
            feeder.await.unwrap();
            let suite = format!(
                "{kex} {cipher} {mac} {host_key} compressed={compressed}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(
                output.status.code(),
                Some(i32::try_from(payload.len() & 0xff).unwrap()),
                "{suite}"
            );
            assert_eq!(&output.stdout[..4], b"echo", "{suite}");
            assert!(output.stdout[4..] == payload[..], "{suite}");
            server.await.unwrap().unwrap();
        }
    });
}

struct Trusting {
    host_key: PublicKey,
    compression: Compression,
}

impl client::Handler for Trusting {
    type Error = glomar_ssh::Error;

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        // `==` compares comments too, as in `ssh-key`; keys off the wire have
        // none.
        Ok(matches!(key, PublicKeyOrCertificate::PublicKey { key, .. }
            if key.fingerprint(HashAlg::Sha256) == self.host_key.fingerprint(HashAlg::Sha256)))
    }

    async fn kex_done(
        &mut self,
        _: Option<&[u8]>,
        names: &Names,
        _: &mut client::Session,
    ) -> Result<(), Self::Error> {
        assert_eq!(names.client_compression, self.compression);
        assert_eq!(names.server_compression, self.compression);
        Ok(())
    }
}

/// An `sshd_config` for `sshd -i` as this user: our keys, no PAM.
fn write_sshd_config(
    dir: &Path,
    root: &Path,
    host_keys: &[PrivateKey],
    user: &PublicKey,
) -> PathBuf {
    use std::fmt::Write as _;
    let mut config = String::new();
    for (i, key) in host_keys.iter().enumerate() {
        let path = dir.join(format!("host{i}"));
        write_private(&path, key);
        writeln!(config, "HostKey {}", path.display()).unwrap();
    }
    let authorized = dir.join("authorized_keys");
    std::fs::write(&authorized, user.to_openssh().unwrap() + "\n").unwrap();
    writeln!(config, "AuthorizedKeysFile {}", authorized.display()).unwrap();
    // OpenSSH 9.8 split off `sshd-session`, and 10.0 `sshd-auth`; older
    // releases reject the options.
    let libexec = root.join("usr/lib/openssh");
    for (option, file) in [
        ("SshdSessionPath", "sshd-session"),
        ("SshdAuthPath", "sshd-auth"),
    ] {
        if libexec.join(file).is_file() {
            writeln!(config, "{option} {}", libexec.join(file).display()).unwrap();
        }
    }
    config += "StrictModes no\nPidFile none\nUsePAM no\nLogLevel ERROR\nKexAlgorithms +ecdh-sha2-nistp521\n";
    // The legacy ones SUITES tries, off in sshd by default.
    config += "Ciphers +3des-cbc,aes128-cbc,aes192-cbc,aes256-cbc\n";
    config += "MACs +hmac-md5,hmac-md5-96,hmac-sha1-96,hmac-md5-etm@openssh.com,hmac-md5-96-etm@openssh.com,hmac-sha1-96-etm@openssh.com\n";
    let path = dir.join("sshd_config");
    std::fs::write(&path, config).unwrap();
    path
}

/// Writes `payload` through the channel and shuts it down; what came back
/// and the exit status.
async fn round_trip(mut channel: Channel<client::Msg>, payload: Vec<u8>) -> (Vec<u8>, Option<u32>) {
    let mut writer = channel.make_writer();
    let feeder = tokio::spawn(async move {
        writer.write_all(&payload).await.unwrap();
        writer.shutdown().await.unwrap();
    });
    let (mut echoed, mut exit) = (Vec::new(), None);
    while let Some(msg) = channel.wait().await {
        match msg {
            ChannelMsg::Data { data } => echoed.extend_from_slice(&data),
            ChannelMsg::ExitStatus { exit_status } => exit = Some(exit_status),
            ChannelMsg::Close => break,
            _ => {}
        }
    }
    feeder.await.unwrap();
    (echoed, exit)
}

#[test]
fn glomar_client_against_openssh_sshd() {
    runtime().block_on(async {
        let root =
            PathBuf::from(std::env::var_os("GLOMAR_SSHD_ROOT").unwrap_or_else(|| "/".into()));
        let dir = TempDir::new();
        let (Some(sshd), Some(keygen_keys)) = (
            binary(&root.join("usr/sbin/sshd")),
            keygen_host_keys(&dir.0),
        ) else {
            return;
        };
        let root = std::fs::canonicalize(root).unwrap();
        let sshd = std::fs::canonicalize(sshd).unwrap();
        let Some(ssh) =
            binary(&root.join("usr/bin/ssh")).or_else(|| binary(Path::new("/usr/bin/ssh")))
        else {
            return;
        };
        let libraries = root.join(format!("usr/lib/{}-linux-gnu", std::env::consts::ARCH));
        let user_name = std::env::var("USER").unwrap();

        // `sshd` reads our Ed25519 and RSA host keys and ssh-keygen's ECDSA.
        let mut host_keys = vec![PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap()];
        host_keys.extend(
            keygen_keys
                .into_iter()
                .skip(1)
                .filter(|k| !k.algorithm().is_rsa()),
        );
        host_keys.push(PrivateKey::random(&mut OsRng, Algorithm::Rsa { hash: None }).unwrap());
        let user = Arc::new(PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap());
        let config_path = write_sshd_config(&dir.0, &root, &host_keys, user.public_key());

        for (i, suite) in SUITES.iter().enumerate() {
            if !supported(&ssh, suite) {
                continue;
            }
            let &(kex_name, cipher_name, mac_name, host_key) = suite;
            let compressed = compressed(i);
            let host_alg = Algorithm::new(host_key).unwrap();
            let expected_host = host_keys
                .iter()
                .find(|k| k.algorithm() == host_alg.with_hash_alg(None))
                .unwrap()
                .public_key()
                .clone();
            let mut child = tokio::process::Command::new(&sshd)
                .args(["-i", "-f"])
                .arg(&config_path)
                .arg("-E")
                .arg(dir.0.join("sshd.log"))
                // For an extracted package's libraries.
                .env("LD_LIBRARY_PATH", &libraries)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let stream = tokio::io::join(child.stdout.take().unwrap(), child.stdin.take().unwrap());
            let config = client_config(suite, host_alg, compressed);
            let suite = format!("{kex_name} {cipher_name} {mac_name} {host_key} {compressed}");
            let handler = Trusting {
                host_key: expected_host,
                compression: if compressed {
                    Compression::new(&compression::ZLIB_LEGACY)
                } else {
                    Compression::None
                },
            };
            let mut session =
                match within(&suite, client::connect_stream(config, stream, handler)).await {
                    Ok(session) => session,
                    Err(e) => panic!(
                        "{suite}: {e}\n{}",
                        std::fs::read_to_string(dir.0.join("sshd.log")).unwrap_or_default()
                    ),
                };
            let hash = session.best_supported_rsa_hash().await.unwrap();
            assert_eq!(hash, Some(Some(HashAlg::Sha512)), "{suite}");
            let auth = session
                .authenticate_publickey(&user_name, PrivateKeyWithHashAlg::new(user.clone(), None))
                .await
                .unwrap();
            assert!(auth.success(), "{suite}");

            let channel = session.channel_open_session().await.unwrap();
            channel.exec(true, "cat; exit 7").await.unwrap();
            let payload = random_bytes(rand::random_range(1..300_000));
            let (echoed, exit) = within(&suite, round_trip(channel, payload.clone())).await;
            assert!(echoed == payload, "{suite}");
            assert_eq!(exit, Some(7), "{suite}");
            session
                .disconnect(glomar_ssh::Disconnect::ByApplication, "", "")
                .await
                .unwrap();
            drop(session.await);
            child.wait().await.unwrap();
        }
    });
}

/// A client offering only `suite`'s algorithms, with `host_alg` its
/// host key's.
fn client_config(
    &(kex_name, cipher_name, mac_name, _): &(&str, &str, &str, &str),
    host_alg: Algorithm,
    compressed: bool,
) -> Arc<client::Config> {
    Arc::new(client::Config {
        preferred: Preferred {
            kex: vec![kex::Name::try_from(kex_name).unwrap()].into(),
            key: vec![host_alg].into(),
            cipher: vec![cipher::Name::try_from(cipher_name).unwrap()].into(),
            mac: vec![mac::Name::try_from(mac_name).unwrap()].into(),
            compression: if compressed {
                Preferred::COMPRESSED.compression
            } else {
                Preferred::DEFAULT.compression
            },
            ..Preferred::default()
        },
        ..Default::default()
    })
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
}
