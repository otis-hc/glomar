//! Handshakes with OpenSSL's `s_server` and `s_client`, and `GnuTLS`'s
//! `gnutls-serv` and `gnutls-cli`, both ways, for what rustls's AWS-LC
//! provider lacks: FFDHE and the `DHE` suites, Brainpool groups and
//! signatures (OpenSSL), ARIA-GCM (OpenSSL), and Camellia-GCM (`GnuTLS`; OpenSSL has none).
//! `openssl` mints every certificate, so our verifier checks an independent
//! signer, and the peer checks our signatures with keys we didn't encode.
//!
//! Skipped when a binary is missing. `openssl` is `/usr/bin/openssl`; the
//! `GnuTLS` tools are found under `$GLOMAR_GNUTLS_ROOT` (default `/`), as
//! `usr/bin/gnutls-serv` and `usr/bin/gnutls-cli` with their libraries in
//! `usr/lib/<arch>-linux-gnu`, so an extracted `gnutls-bin` package works
//! without installing it.
#![cfg(unix)]

use std::error::Error;
use std::io::{ErrorKind, Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use std::{env, fs, thread};

use glomar_rustls::{cipher_suite as cs, kx_group as kx};
use rustls::crypto::{CryptoProvider, SupportedKxGroup, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{
    ClientConfig, ClientConnection, ConnectionCommon, RootCertStore, ServerConfig,
    ServerConnection, StreamOwned, SupportedCipherSuite,
};

type Result<T = ()> = std::result::Result<T, Box<dyn Error>>;

/// Long enough for FFDHE-8192 in an unoptimized build.
const TIMEOUT: Duration = Duration::from_secs(120);

#[test]
fn interoperates_with_openssl() -> Result {
    let Some(openssl) = binary(Path::new("/usr/bin/openssl")) else {
        return Ok(());
    };
    let peer = Peer::OpenSsl(openssl.clone());
    let tls13 = |group, name: &str| Case {
        suite: cs::TLS13_AES_128_GCM_SHA256,
        group,
        key: Key::Rsa,
        flags: flags(&["-tls1_3", "-groups", name]),
    };
    let mut cases = vec![
        tls13(kx::FFDHE2048, "ffdhe2048"),
        tls13(kx::FFDHE3072, "ffdhe3072"),
        tls13(kx::FFDHE4096, "ffdhe4096"),
        tls13(kx::FFDHE6144, "ffdhe6144"),
        tls13(kx::FFDHE8192, "ffdhe8192"),
        tls13(kx::BRAINPOOLP256R1TLS13, "brainpoolP256r1tls13"),
        tls13(kx::BRAINPOOLP384R1TLS13, "brainpoolP384r1tls13"),
        tls13(kx::BRAINPOOLP512R1TLS13, "brainpoolP512r1tls13"),
    ];
    for (group, name) in [
        (kx::BRAINPOOLP256R1, "brainpoolP256r1"),
        (kx::BRAINPOOLP384R1, "brainpoolP384r1"),
        (kx::BRAINPOOLP512R1, "brainpoolP512r1"),
        (kx::SECP256K1, "secp256k1"),
    ] {
        let suite = cs::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256;
        cases.push(openssl_tls12(
            suite,
            group,
            name,
            "ECDHE-RSA-AES128-GCM-SHA256",
        ));
    }
    cases.extend(openssl_ecdhe_cases());
    cases.extend(openssl_dhe_cases());
    for (bits, sigalg) in [
        (256, "ecdsa_brainpoolP256r1tls13_sha256"),
        (384, "ecdsa_brainpoolP384r1tls13_sha384"),
        (512, "ecdsa_brainpoolP512r1tls13_sha512"),
    ] {
        cases.push(Case {
            key: Key::Brainpool(bits),
            flags: flags(&["-tls1_3", "-groups", "X25519", "-sigalgs", sigalg]),
            ..tls13(kx::X25519, "X25519")
        });
    }
    run(&openssl, &peer, &cases)
}

fn openssl_tls12(
    suite: SupportedCipherSuite,
    group: &'static dyn SupportedKxGroup,
    groups: &str,
    cipher: &str,
) -> Case {
    Case {
        suite,
        group,
        key: Key::Rsa,
        flags: flags(&["-tls1_2", "-groups", groups, "-cipher", cipher]),
    }
}

fn openssl_ecdhe_cases() -> Vec<Case> {
    let mut cases = Vec::new();
    for (suite, cipher) in [
        (
            cs::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384,
            "ECDHE-RSA-AES256-SHA384",
        ),
        (
            cs::TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384,
            "ECDHE-RSA-CAMELLIA256-SHA384",
        ),
        (
            cs::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
            "ECDHE-RSA-AES256-SHA",
        ),
        (
            cs::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
            "ECDHE-RSA-AES128-SHA",
        ),
        (
            cs::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256,
            "ECDHE-RSA-AES128-SHA256",
        ),
        (
            cs::TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256,
            "ECDHE-RSA-CAMELLIA128-SHA256",
        ),
        (
            cs::TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384,
            "ECDHE-ARIA256-GCM-SHA384",
        ),
        (
            cs::TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256,
            "ECDHE-ARIA128-GCM-SHA256",
        ),
    ] {
        cases.push(openssl_tls12(suite, kx::X25519, "X25519", cipher));
    }
    for (suite, cipher) in [
        (
            cs::TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384,
            "ECDHE-ECDSA-AES256-SHA384",
        ),
        (
            cs::TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384,
            "ECDHE-ECDSA-CAMELLIA256-SHA384",
        ),
        (
            cs::TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
            "ECDHE-ECDSA-AES256-SHA",
        ),
        (
            cs::TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
            "ECDHE-ECDSA-AES128-SHA",
        ),
        (
            cs::TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
            "ECDHE-ECDSA-AES128-SHA256",
        ),
        (
            cs::TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256,
            "ECDHE-ECDSA-CAMELLIA128-SHA256",
        ),
        (
            cs::TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384,
            "ECDHE-ECDSA-ARIA256-GCM-SHA384",
        ),
        (
            cs::TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256,
            "ECDHE-ECDSA-ARIA128-GCM-SHA256",
        ),
    ] {
        cases.push(Case {
            key: Key::P256,
            ..openssl_tls12(suite, kx::SECP256R1, "P-256", cipher)
        });
    }
    cases
}

fn openssl_dhe_cases() -> Vec<Case> {
    let mut cases = Vec::new();
    // OpenSSL's server takes its TLS 1.2 group from `-dhparam`, whatever the
    // client offers. Its default security level refuses 64-bit tags.
    for (suite, cipher) in [
        (
            cs::TLS_DHE_RSA_WITH_AES_256_GCM_SHA384,
            "DHE-RSA-AES256-GCM-SHA384",
        ),
        (
            cs::TLS_DHE_RSA_WITH_AES_128_GCM_SHA256,
            "DHE-RSA-AES128-GCM-SHA256",
        ),
        (
            cs::TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            "DHE-RSA-CHACHA20-POLY1305",
        ),
        (cs::TLS_DHE_RSA_WITH_AES_256_CCM, "DHE-RSA-AES256-CCM"),
        (cs::TLS_DHE_RSA_WITH_AES_128_CCM, "DHE-RSA-AES128-CCM"),
        (
            cs::TLS_DHE_RSA_WITH_AES_256_CCM_8,
            "DHE-RSA-AES256-CCM8:@SECLEVEL=0",
        ),
        (
            cs::TLS_DHE_RSA_WITH_AES_128_CCM_8,
            "DHE-RSA-AES128-CCM8:@SECLEVEL=0",
        ),
        (
            cs::TLS_DHE_RSA_WITH_AES_256_CBC_SHA256,
            "DHE-RSA-AES256-SHA256",
        ),
        (
            cs::TLS_DHE_RSA_WITH_AES_128_CBC_SHA256,
            "DHE-RSA-AES128-SHA256",
        ),
        (cs::TLS_DHE_RSA_WITH_AES_256_CBC_SHA, "DHE-RSA-AES256-SHA"),
        (cs::TLS_DHE_RSA_WITH_AES_128_CBC_SHA, "DHE-RSA-AES128-SHA"),
        (
            cs::TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256,
            "DHE-RSA-CAMELLIA256-SHA256",
        ),
        (
            cs::TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256,
            "DHE-RSA-CAMELLIA128-SHA256",
        ),
        (
            cs::TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA,
            "DHE-RSA-CAMELLIA256-SHA",
        ),
        (
            cs::TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA,
            "DHE-RSA-CAMELLIA128-SHA",
        ),
        (
            cs::TLS_DHE_RSA_WITH_ARIA_256_GCM_SHA384,
            "DHE-RSA-ARIA256-GCM-SHA384",
        ),
        (
            cs::TLS_DHE_RSA_WITH_ARIA_128_GCM_SHA256,
            "DHE-RSA-ARIA128-GCM-SHA256",
        ),
    ] {
        cases.push(openssl_tls12(suite, kx::FFDHE2048, "ffdhe2048", cipher));
    }
    cases
}

#[test]
fn interoperates_with_gnutls() -> Result {
    let (Some(openssl), Some(root)) = (binary(Path::new("/usr/bin/openssl")), gnutls_root()) else {
        return Ok(());
    };
    let peer = Peer::GnuTls(root);
    let case = |suite, group, key, kx, cipher, curve| {
        gnutls_case(suite, group, key, kx, cipher, "AEAD", curve)
    };
    let mut cases = vec![
        case(
            cs::TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_GCM_SHA384,
            kx::SECP256R1,
            Key::P256,
            "ECDHE-ECDSA",
            "CAMELLIA-256-GCM",
            "SECP256R1",
        ),
        case(
            cs::TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_GCM_SHA256,
            kx::X25519,
            Key::P256,
            "ECDHE-ECDSA",
            "CAMELLIA-128-GCM",
            "X25519",
        ),
        case(
            cs::TLS_ECDHE_RSA_WITH_CAMELLIA_256_GCM_SHA384,
            kx::SECP384R1,
            Key::Rsa,
            "ECDHE-RSA",
            "CAMELLIA-256-GCM",
            "SECP384R1",
        ),
        case(
            cs::TLS_ECDHE_RSA_WITH_CAMELLIA_128_GCM_SHA256,
            kx::X25519,
            Key::Rsa,
            "ECDHE-RSA",
            "CAMELLIA-128-GCM",
            "X25519",
        ),
        case(
            cs::TLS_DHE_RSA_WITH_CAMELLIA_256_GCM_SHA384,
            kx::FFDHE3072,
            Key::Rsa,
            "DHE-RSA",
            "CAMELLIA-256-GCM",
            "FFDHE3072",
        ),
        case(
            cs::TLS_DHE_RSA_WITH_CAMELLIA_128_GCM_SHA256,
            kx::FFDHE2048,
            Key::Rsa,
            "DHE-RSA",
            "CAMELLIA-128-GCM",
            "FFDHE2048",
        ),
    ];
    cases.extend(gnutls_cbc_cases());
    run(&openssl, &peer, &cases)
}

fn gnutls_case(
    suite: SupportedCipherSuite,
    group: &'static dyn SupportedKxGroup,
    key: Key,
    kx: &str,
    cipher: &str,
    mac: &str,
    curve: &str,
) -> Case {
    Case {
        suite,
        group,
        key,
        flags: vec![
            "--priority".to_owned(),
            format!("NONE:+VERS-TLS1.2:+{mac}:+SIGN-ALL:+COMP-NULL:+{kx}:+{cipher}:+GROUP-{curve}"),
        ],
    }
}

fn gnutls_cbc_cases() -> Vec<Case> {
    vec![
        // OpenSSL has no Triple DES left, so GnuTLS checks it.
        gnutls_case(
            cs::TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA,
            kx::SECP256R1,
            Key::P256,
            "ECDHE-ECDSA",
            "3DES-CBC",
            "SHA1",
            "SECP256R1",
        ),
        gnutls_case(
            cs::TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA,
            kx::X25519,
            Key::Rsa,
            "ECDHE-RSA",
            "3DES-CBC",
            "SHA1",
            "X25519",
        ),
        gnutls_case(
            cs::TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA,
            kx::FFDHE2048,
            Key::Rsa,
            "DHE-RSA",
            "3DES-CBC",
            "SHA1",
            "FFDHE2048",
        ),
        gnutls_case(
            cs::TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA,
            kx::FFDHE2048,
            Key::Rsa,
            "DHE-RSA",
            "CAMELLIA-256-CBC",
            "SHA1",
            "FFDHE2048",
        ),
        gnutls_case(
            cs::TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256,
            kx::X25519,
            Key::Rsa,
            "ECDHE-RSA",
            "CAMELLIA-128-CBC",
            "SHA256",
            "X25519",
        ),
        gnutls_case(
            cs::TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384,
            kx::SECP256R1,
            Key::P256,
            "ECDHE-ECDSA",
            "CAMELLIA-256-CBC",
            "SHA384",
            "SECP256R1",
        ),
        gnutls_case(
            cs::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384,
            kx::X25519,
            Key::Rsa,
            "ECDHE-RSA",
            "AES-256-CBC",
            "SHA384",
            "X25519",
        ),
    ]
}

/// RFC 8998's profile, ours at both ends (no OpenSSL or `GnuTLS` build
/// here speaks it), on an SM2 chain OpenSSL minted: so the certificate
/// signatures, with GM/T 0009's identifier, and the key encodings are an
/// independent implementation's.
#[test]
fn rfc8998_with_openssl_sm2_certificates() -> Result {
    let Some(openssl) = binary(Path::new("/usr/bin/openssl")) else {
        return Ok(());
    };
    let pki = Pki::new(&openssl, Key::Sm2)?;
    for (suite, group) in [
        (cs::TLS13_SM4_GCM_SM3, kx::CURVESM2),
        (cs::TLS13_SM4_CCM_SM3, kx::CURVESM2MLKEM768),
    ] {
        let case = Case {
            suite,
            group,
            key: Key::Sm2,
            flags: Vec::new(),
        };
        let (root, leaf, key) = pki.identity()?;
        let mut roots = RootCertStore::empty();
        roots.add(root)?;
        let client =
            ClientConfig::builder_with_provider(provider(&case, glomar_rustls::SUPPORTED_SIG_ALGS))
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .with_root_certificates(roots)
                .with_no_client_auth();
        let server =
            ServerConfig::builder_with_provider(provider(&case, glomar_rustls::SUPPORTED_SIG_ALGS))
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .with_no_client_auth()
                .with_single_cert(vec![leaf], key)?;
        let mut client = ClientConnection::new(Arc::new(client), "localhost".try_into()?)?;
        let mut server = ServerConnection::new(Arc::new(server))?;
        while client.is_handshaking() || server.is_handshaking() {
            let mut buf = Vec::new();
            client.write_tls(&mut buf)?;
            server.read_tls(&mut buf.as_slice())?;
            server.process_new_packets()?;
            buf.clear();
            server.write_tls(&mut buf)?;
            client.read_tls(&mut buf.as_slice())?;
            client.process_new_packets()?;
        }
        negotiated(&client, &case)?;
        negotiated(&server, &case)?;
    }
    Ok(())
}

/// TLS 1.2's SHA-1 signature schemes, from an OpenSSL server allowed
/// nothing else: verified with [`glomar_rustls::SUPPORTED_SIG_ALGS`] only.
/// Ours never sign them, so one way.
#[test]
fn verifies_openssl_sha1_signatures() -> Result {
    let Some(openssl) = binary(Path::new("/usr/bin/openssl")) else {
        return Ok(());
    };
    let peer = Peer::OpenSsl(openssl.clone());
    // RFC 8422 section 5.1: an ECDSA certificate's curve must be a
    // supported group.
    for (suite, key, sigalg) in [
        (
            cs::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            Key::Rsa,
            "rsa_pkcs1_sha1",
        ),
        (
            cs::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            Key::P256,
            "ecdsa_sha1",
        ),
    ] {
        let case = Case {
            suite,
            group: kx::SECP256R1,
            key,
            flags: flags(&[
                "-tls1_2",
                "-groups",
                "P-256",
                "-sigalgs",
                sigalg,
                "-cipher",
                "ALL:@SECLEVEL=0",
            ]),
        };
        let pki = Pki::new(&openssl, key)?;
        our_client(&peer, &case, &pki, glomar_rustls::SUPPORTED_SIG_ALGS)
            .map_err(|e| format!("{sigalg}: {e}"))?;
        let refused = our_client(&peer, &case, &pki, glomar_rustls::DEFAULT_SIG_ALGS);
        if refused.is_ok() {
            return Err(format!("{sigalg} accepted by the default set").into());
        }
    }
    Ok(())
}

/// One negotiation: our side offers only `suite` and `group`, the peer
/// gets `flags` at both ends.
struct Case {
    suite: SupportedCipherSuite,
    group: &'static dyn SupportedKxGroup,
    key: Key,
    flags: Vec<String>,
}

/// The server certificate's key.
#[derive(Clone, Copy, PartialEq)]
enum Key {
    Rsa,
    P256,
    Brainpool(u16),
    Sm2,
}

enum Peer {
    OpenSsl(PathBuf),
    /// The root the `GnuTLS` tools are under.
    GnuTls(PathBuf),
}

fn run(openssl: &Path, peer: &Peer, cases: &[Case]) -> Result {
    let mut pkis: Vec<(Key, Pki)> = Vec::new();
    for case in cases {
        if !pkis.iter().any(|(key, _)| *key == case.key) {
            pkis.push((case.key, Pki::new(openssl, case.key)?));
        }
        let pki = pkis
            .iter()
            .find_map(|(key, pki)| (*key == case.key).then_some(pki))
            .ok_or("no PKI")?;
        both_ways(peer, case, pki)
            .map_err(|e| format!("{:?} with {:?}: {e}", case.suite, case.group.name()))?;
    }
    Ok(())
}

/// Our client against the peer's server, then the peer's client against
/// ours; each of ours must negotiate the case's suite and group.
fn both_ways(peer: &Peer, case: &Case, pki: &Pki) -> Result {
    our_client(peer, case, pki, glomar_rustls::SUPPORTED_SIG_ALGS)?;
    our_server(peer, case, pki)
}

fn provider(case: &Case, sig_algs: WebPkiSupportedAlgorithms) -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        cipher_suites: vec![case.suite],
        kx_groups: vec![case.group],
        signature_verification_algorithms: sig_algs,
        ..glomar_rustls::default_provider()
    })
}

fn our_client(peer: &Peer, case: &Case, pki: &Pki, sig_algs: WebPkiSupportedAlgorithms) -> Result {
    let (root, _, _) = pki.identity()?;
    let port = TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
    let server = Running(peer.server(pki, port, &case.flags).spawn()?);
    let mut roots = RootCertStore::empty();
    roots.add(root)?;
    let config = ClientConfig::builder_with_provider(provider(case, sig_algs))
        .with_protocol_versions(rustls::ALL_VERSIONS)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let conn = ClientConnection::new(Arc::new(config), "localhost".try_into()?)?;
    let mut tls = StreamOwned::new(conn, connect(port)?);
    // A random length, so records and their CBC padding vary.
    let line: String = (0..rand::random_range(1..2000))
        .map(|_| char::from(rand::random_range(b'a'..=b'z')))
        .collect();
    tls.write_all(format!("{line}\n").as_bytes())?;
    let echoed = read_line(&mut tls)?;
    if echoed != line && !echoed.chars().eq(line.chars().rev()) {
        return Err(format!("server echoed {} bytes, not {}", echoed.len(), line.len()).into());
    }
    negotiated(&tls.conn, case)?;
    tls.conn.send_close_notify();
    tls.flush()?;
    drop(server);
    Ok(())
}

fn our_server(peer: &Peer, case: &Case, pki: &Pki) -> Result {
    let (_, leaf, key) = pki.identity()?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let client = Running(peer.client(pki, port, &case.flags).spawn()?);
    let config =
        ServerConfig::builder_with_provider(provider(case, glomar_rustls::SUPPORTED_SIG_ALGS))
            .with_protocol_versions(rustls::ALL_VERSIONS)?
            .with_no_client_auth()
            .with_single_cert(vec![leaf], key)?;
    let conn = ServerConnection::new(Arc::new(config))?;
    let mut tls = StreamOwned::new(conn, accept(&listener)?);
    tls.write_all(b"pong\n")?;
    negotiated(&tls.conn, case)?;
    tls.conn.send_close_notify();
    tls.flush()?;
    drop(tls);
    let output = client.finish()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    if !output.status.success() || !stdout.contains("pong") {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("client failed: {}\n{stdout}\n{stderr}", output.status).into());
    }
    Ok(())
}

fn negotiated<D>(conn: &ConnectionCommon<D>, case: &Case) -> Result {
    let suite = conn.negotiated_cipher_suite();
    let group = conn
        .negotiated_key_exchange_group()
        .map(SupportedKxGroup::name);
    if suite != Some(case.suite) || group != Some(case.group.name()) {
        return Err(format!("negotiated {suite:?} with {group:?}").into());
    }
    Ok(())
}

impl Peer {
    fn server(&self, pki: &Pki, port: u16, flags: &[String]) -> Command {
        match self {
            Self::OpenSsl(openssl) => {
                let mut cmd = Command::new(openssl);
                cmd.args(["s_server", "-rev", "-naccept", "1", "-accept"])
                    .arg(format!("127.0.0.1:{port}"))
                    .arg("-cert")
                    .arg(pki.path("leaf.pem"))
                    .arg("-key")
                    .arg(pki.path("leaf.key"))
                    .arg("-dhparam")
                    .arg(pki.path("ffdhe2048.pem"))
                    .args(flags);
                quiet(cmd)
            }
            Self::GnuTls(root) => {
                let mut cmd = gnutls(root, "gnutls-serv");
                cmd.args(["--echo", "--port", &port.to_string()])
                    .arg("--x509certfile")
                    .arg(pki.path("leaf.pem"))
                    .arg("--x509keyfile")
                    .arg(pki.path("leaf.key"))
                    .args(flags);
                quiet(cmd)
            }
        }
    }

    /// A client that verifies our chain and hostname, prints what it
    /// receives, and exits once we close.
    fn client(&self, pki: &Pki, port: u16, flags: &[String]) -> Command {
        let mut cmd = match self {
            Self::OpenSsl(openssl) => {
                let mut cmd = Command::new(openssl);
                cmd.args(["s_client", "-ign_eof", "-verify_return_error"])
                    .args(["-servername", "localhost", "-verify_hostname", "localhost"])
                    .arg("-connect")
                    .arg(format!("127.0.0.1:{port}"))
                    .arg("-CAfile")
                    .arg(pki.path("ca.pem"))
                    .args(flags);
                cmd
            }
            Self::GnuTls(root) => {
                let mut cmd = gnutls(root, "gnutls-cli");
                cmd.args(["--port", &port.to_string()])
                    .args([
                        "--sni-hostname",
                        "localhost",
                        "--verify-hostname",
                        "localhost",
                    ])
                    .arg("--x509cafile")
                    .arg(pki.path("ca.pem"))
                    .args(flags)
                    .arg("127.0.0.1");
                cmd
            }
        };
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd
    }
}

fn flags(args: &[&str]) -> Vec<String> {
    args.iter().map(|&arg| arg.to_owned()).collect()
}

fn quiet(mut cmd: Command) -> Command {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd
}

fn gnutls(root: &Path, tool: &str) -> Command {
    let mut cmd = Command::new(root.join("usr/bin").join(tool));
    if root != Path::new("/") {
        let arch = env::consts::ARCH;
        cmd.env(
            "LD_LIBRARY_PATH",
            root.join(format!("usr/lib/{arch}-linux-gnu")),
        );
    }
    cmd
}

fn gnutls_root() -> Option<PathBuf> {
    let root = PathBuf::from(env::var_os("GLOMAR_GNUTLS_ROOT").unwrap_or_else(|| "/".into()));
    ["usr/bin/gnutls-serv", "usr/bin/gnutls-cli"]
        .iter()
        .all(|tool| root.join(tool).is_file())
        .then_some(root)
}

fn binary(path: &Path) -> Option<PathBuf> {
    path.is_file().then(|| path.to_path_buf())
}

/// A peer process, killed if the test fails before it exits.
struct Running(Child);

impl Running {
    /// Closes its stdin, then waits for it to exit.
    fn finish(mut self) -> Result<Output> {
        drop(self.0.stdin.take());
        let start = Instant::now();
        while self.0.try_wait()?.is_none() {
            if start.elapsed() > TIMEOUT {
                return Err("peer client hung".into());
            }
            thread::sleep(Duration::from_millis(10));
        }
        let mut output = Output {
            status: self.0.wait()?,
            stdout: Vec::new(),
            stderr: Vec::new(),
        };
        if let Some(mut stdout) = self.0.stdout.take() {
            stdout.read_to_end(&mut output.stdout)?;
        }
        if let Some(mut stderr) = self.0.stderr.take() {
            stderr.read_to_end(&mut output.stderr)?;
        }
        Ok(output)
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        drop(self.0.kill());
        drop(self.0.wait());
    }
}

/// Retries until the peer's server listens.
fn connect(port: u16) -> Result<TcpStream> {
    let start = Instant::now();
    loop {
        match TcpStream::connect(("127.0.0.1", port)) {
            Ok(stream) => return timeouts(stream),
            Err(e) if e.kind() == ErrorKind::ConnectionRefused && start.elapsed() < TIMEOUT => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(e) => return Err(e.into()),
        }
    }
}

fn accept(listener: &TcpListener) -> Result<TcpStream> {
    listener.set_nonblocking(true)?;
    let start = Instant::now();
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false)?;
                return timeouts(stream);
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock && start.elapsed() < TIMEOUT => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(e) => return Err(e.into()),
        }
    }
}

fn timeouts(stream: TcpStream) -> Result<TcpStream> {
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    Ok(stream)
}

fn read_line(tls: &mut impl std::io::Read) -> Result<String> {
    let mut line = Vec::new();
    let mut byte = [0];
    while byte != *b"\n" {
        tls.read_exact(&mut byte)?;
        line.extend_from_slice(&byte);
    }
    Ok(String::from_utf8(line)?.trim_end().to_owned())
}

/// A CA and a "localhost" leaf it signed, both on `key`, minted by
/// `openssl` in a temporary directory removed on drop.
struct Pki(PathBuf);

impl Pki {
    fn new(openssl: &Path, key: Key) -> Result<Self> {
        let pki =
            Self(env::temp_dir().join(format!("glomar-rustls-{:016x}", rand::random::<u64>())));
        fs::create_dir(&pki.0)?;
        fs::write(
            pki.path("leaf.ext"),
            "subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\n",
        )?;
        // SM2 signs and checks with GM/T 0009's default identifier, spelled
        // out rather than left to OpenSSL's default.
        let sm2_id = ["-sigopt", "distid:1234567812345678"];
        let (new_key, hash) = match key {
            Key::Rsa => (flags(&["-newkey", "rsa:2048"]), flags(&["-sha256"])),
            Key::P256 => (
                flags(&["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"]),
                flags(&["-sha256"]),
            ),
            Key::Brainpool(bits) => (
                flags(&[
                    "-newkey",
                    "ec",
                    "-pkeyopt",
                    &format!("ec_paramgen_curve:brainpoolP{bits}r1"),
                ]),
                vec![format!("-sha{bits}")],
            ),
            Key::Sm2 => (
                flags(&["-newkey", "sm2"]),
                flags(&[&["-sm3"], &sm2_id[..]].concat()),
            ),
        };
        let new_key: Vec<&str> = new_key.iter().map(String::as_str).collect();
        let hash: Vec<&str> = hash.iter().map(String::as_str).collect();
        let verify_csr: &[&str] = if key == Key::Sm2 {
            &["-vfyopt", "distid:1234567812345678"]
        } else {
            &[]
        };
        let run = |args: &[&str]| -> Result {
            let output = Command::new(openssl)
                .current_dir(&pki.0)
                .args(args)
                .output()?;
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                return Err(format!("openssl {args:?}: {stderr}").into());
            }
            Ok(())
        };
        let ca = [
            "req",
            "-x509",
            "-nodes",
            "-days",
            "2",
            "-subj",
            "/CN=glomar test CA",
        ];
        run(&[
            &ca[..],
            &["-keyout", "ca.key", "-out", "ca.pem"],
            &hash,
            &new_key,
        ]
        .concat())?;
        let csr = ["req", "-new", "-nodes", "-subj", "/CN=localhost"];
        run(&[
            &csr[..],
            &["-keyout", "leaf.key", "-out", "leaf.csr"],
            &hash,
            &new_key,
        ]
        .concat())?;
        let sign = [
            "x509", "-req", "-days", "2", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
            "-extfile", "leaf.ext", "-out", "leaf.pem",
        ];
        run(&[&sign[..], &hash, verify_csr].concat())?;
        for (pem, der) in [("ca.pem", "ca.der"), ("leaf.pem", "leaf.der")] {
            run(&["x509", "-outform", "DER", "-in", pem, "-out", der])?;
        }
        // `pkey` would write RSA keys as PKCS #1.
        let pkcs8 = ["pkcs8", "-topk8", "-nocrypt", "-outform", "DER"];
        run(&[&pkcs8[..], &["-in", "leaf.key", "-out", "leaf.key.der"]].concat())?;
        // Else OpenSSL's TLS 1.2 server picks a group no RFC 7919 client knows.
        let dh = [
            "genpkey",
            "-genparam",
            "-algorithm",
            "DH",
            "-pkeyopt",
            "group:ffdhe2048",
        ];
        run(&[&dh[..], &["-out", "ffdhe2048.pem"]].concat())?;
        Ok(pki)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    /// The root, the leaf and its PKCS #8 key, DER.
    fn identity(
        &self,
    ) -> Result<(
        CertificateDer<'static>,
        CertificateDer<'static>,
        PrivateKeyDer<'static>,
    )> {
        Ok((
            fs::read(self.path("ca.der"))?.into(),
            fs::read(self.path("leaf.der"))?.into(),
            PrivatePkcs8KeyDer::from(fs::read(self.path("leaf.key.der"))?).into(),
        ))
    }
}

impl Drop for Pki {
    fn drop(&mut self) {
        drop(fs::remove_dir_all(&self.0));
    }
}
