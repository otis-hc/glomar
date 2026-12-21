//! An SSH client and server with [russh]'s API, on tokio, backed by
//! [`glomar`]. Interoperates with OpenSSH and reads and writes its key
//! formats.
//!
//! <div class="warning">
//!
//! Not independently audited. Any 0.x release may break the API.
//!
//! </div>
//!
//! Code written for russh 0.65 switches with a dependency rename, within the
//! [differences](#differences-from-russh) below:
//!
//! ```toml
//! russh = { package = "glomar-ssh", version = "0.6" }
//! ```
//!
//! # Example
//!
//! Run a command and print its output:
//!
//! ```no_run
//! use std::sync::Arc;
//!
//! use glomar_ssh::keys::{self, HashAlg, PrivateKeyWithHashAlg};
//! use glomar_ssh::{ChannelMsg, client};
//!
//! struct Client {
//!     known: keys::PublicKey,
//! }
//!
//! impl client::Handler for Client {
//!     type Error = glomar_ssh::Error;
//!
//!     async fn check_server_key(
//!         &mut self,
//!         key: &keys::PublicKeyOrCertificate,
//!     ) -> Result<bool, Self::Error> {
//!         let keys::PublicKeyOrCertificate::PublicKey { key, .. } = key else {
//!             return Ok(false);
//!         };
//!         Ok(key.fingerprint(HashAlg::Sha256) == self.known.fingerprint(HashAlg::Sha256))
//!     }
//! }
//!
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! let known = keys::parse_public_key_base64("AAAAC3NzaC1lZDI1NTE5AAAAI…")?;
//! let key = Arc::new(keys::load_secret_key("/home/me/.ssh/id_ed25519", None)?);
//! let config = Arc::new(client::Config::default());
//! let mut session = client::connect(config, ("example.com", 22), Client { known }).await?;
//! let auth = session
//!     .authenticate_publickey("me", PrivateKeyWithHashAlg::new(key, None))
//!     .await?;
//! assert!(auth.success());
//!
//! let mut channel = session.channel_open_session().await?;
//! channel.exec(true, "uname -a").await?;
//! while let Some(msg) = channel.wait().await {
//!     match msg {
//!         ChannelMsg::Data { data } => print!("{}", String::from_utf8_lossy(&data)),
//!         ChannelMsg::ExitStatus { exit_status } => println!("exit {exit_status}"),
//!         _ => {}
//!     }
//! }
//! # Ok(())
//! # }
//! ```
//!
//! Servers implement [`server::Handler`] and run with [`server::run_stream`]
//! or a [`server::Server`].
//!
//! # Supported algorithms
//!
//! ## Default
//!
//! [`Preferred::DEFAULT`] offers these, in this order:
//!
//! | Kind | Algorithms | Specification |
//! |---|---|---|
//! | Key exchange | `mlkem768x25519-sha256`, `mlkem1024nistp384-sha384`, `mlkem768nistp256-sha256` | RFC 10042 |
//! | | `sntrup761x25519-sha512`, `sntrup761x25519-sha512@openssh.com` | draft-ietf-sshm-ntruprime-ssh |
//! | Host and user keys | `ssh-ed25519`, `ssh-ed448` | RFC 8709 |
//! | | `ecdsa-sha2-nistp256`, `ecdsa-sha2-nistp384`, `ecdsa-sha2-nistp521` | RFC 5656 |
//! | | `rsa-sha2-512`, `rsa-sha2-256` (2048 to 8192 bits) | RFC 8332 |
//! | | `ssh-mldsa44-ed25519`, `ssh-mldsa87-p384` ¹ | draft-ietf-sshm-composite-sigs |
//! | Ciphers | `chacha20-poly1305@openssh.com` | OpenSSH `PROTOCOL.chacha20poly1305` |
//! | | `aes256-gcm@openssh.com`, `aes128-gcm@openssh.com` | RFC 5647 |
//! | | `aes256-ctr`, `aes192-ctr`, `aes128-ctr` | RFC 4344 |
//! | MACs ² | `hmac-sha2-512-etm@openssh.com`, `hmac-sha2-256-etm@openssh.com` | OpenSSH `PROTOCOL` §1.5 |
//! | | `hmac-sha2-512`, `hmac-sha2-256` | RFC 6668 |
//! | | `hmac-sha1-etm@openssh.com`, `hmac-sha1` | RFC 4253 |
//! | Compression | `none` | RFC 4253 |
//!
//! - ¹ ML-DSA composites come last so they don't displace known host keys.
//! - ² MACs apply to CTR ciphers only.
//! - Key exchange is post-quantum only. Every OpenSSH since 9.0 offers
//!   `sntrup761x25519-sha512@openssh.com`. A peer with only classical methods
//!   fails with [`Error::NoCommonAlgo`]; add them to [`Preferred::kex`] to
//!   accept it.
//!
//! ## Opt-in
//!
//! These negotiate only when added to [`Preferred`]. [`kex::ALL_KEX_ALGORITHMS`],
//! [`cipher::ALL_CIPHERS`] and [`mac::ALL_MAC_ALGORITHMS`] list everything.
//! [`cipher`] and [`mac`] say what is weak about each.
//!
//! | Kind | Algorithms | Specification |
//! |---|---|---|
//! | Key exchange | `curve25519-sha256`, `curve25519-sha256@libssh.org`, `curve448-sha512` | RFC 8731 |
//! | | `ecdh-sha2-nistp256`, `ecdh-sha2-nistp384`, `ecdh-sha2-nistp521` | RFC 5656 |
//! | | `mlkem1024-sha384`, `mlkem768-sha256`, `mlkem512-sha256` (ML-KEM alone) | draft-harrison-sshm-mlkem |
//! | Host and user keys | `ssh-rsa` (SHA-1), `ssh-dss`: verify only | RFC 4253 |
//! | Ciphers | `AEAD_AES_256_GCM`, `AEAD_AES_128_GCM` | RFC 5647 |
//! | | `aes256-cbc`, `rijndael-cbc@lysator.liu.se`, `aes192-cbc`, `aes128-cbc` | RFC 4253 |
//! | | `twofish256-ctr`, `twofish192-ctr`, `twofish128-ctr`, `3des-ctr`, `blowfish-ctr`, `cast128-ctr`, `idea-ctr` | RFC 4344 |
//! | | `twofish256-cbc`, `twofish-cbc`, `twofish192-cbc`, `twofish128-cbc`, `3des-cbc`, `blowfish-cbc`, `cast128-cbc`, `idea-cbc`, `des-cbc` | RFC 4253 |
//! | MACs | `umac-128-etm@openssh.com`, `umac-64-etm@openssh.com`, `umac-128@openssh.com`, `umac-64@openssh.com` | RFC 4418, OpenSSH `PROTOCOL` §1.6 |
//! | | `hmac-sha1-96`, `hmac-md5`, `hmac-md5-96`, `hmac-ripemd160`, `hmac-ripemd160@openssh.com`; each also as `-etm@openssh.com` | RFC 4253 |
//! | Compression | `zlib@openssh.com`, `zlib` ³ | OpenSSH `PROTOCOL` §1.2, RFC 4253 |
//!
//! - ³ Needs the `zlib` feature and [`Preferred::COMPRESSED`]. See
//!   [`compression`] for the risks.
//!
//! ## Protocol features
//!
//! - Strict key exchange (OpenSSH `PROTOCOL` §1.10; Terrapin,
//!   CVE-2023-48795) whenever the peer offers it, as every OpenSSH since 9.6
//!   does. A peer without it is refused if the negotiated cipher is one
//!   Terrapin affects, unless [`Preferred::allow_terrapin_vulnerable`].
//! - Servers send `server-sig-algs` (RFC 8308); clients read it for
//!   [`client::Handle::best_supported_rsa_hash`].
//! - As in russh: OpenSSH certificates, `known_hosts`, the agent protocol
//!   (client and server), keyboard-interactive, client GSS-API (with a
//!   caller-supplied [`GssapiAuthenticator`]), host key rotation
//!   (`hostkeys-00@openssh.com`).
//!
//! ## Key formats
//!
//! | Format | Read | Write |
//! |---|:---:|:---:|
//! | OpenSSH `openssh-key-v1`, plain or encrypted ([`keys::decode_secret_key`]) | ✓ | ✓ |
//! | PKCS#8, plain or PBES2 ([`keys::pkcs8`]) | ✓ | ✓ |
//! | PKCS#1, RFC 5915; also with OpenSSL's legacy `Proc-Type: 4,ENCRYPTED` | ✓ | |
//! | `PuTTY` `.ppk` versions 2 and 3 | ✓ | |
//! | `authorized_keys` public keys | ✓ | ✓ |
//!
//! [`keys::PrivateKey::random`] generates every key type; RSA at 4096 bits.
//!
//! # Feature flags
//!
//! | Feature | Effect |
//! |---|---|
//! | `zlib` | Builds `zlib@openssh.com` and `zlib` compression (off by default). Offer it with [`Preferred::COMPRESSED`]. |
//!
//! # Limits
//!
//! Enforced against peers that try to exhaust resources:
//!
//! | Resource | Limit |
//! |---|---|
//! | Channels per connection | 1024, counting closed ones whose reader is still owed messages. Further opens get `SSH_OPEN_RESOURCE_SHORTAGE`. |
//! | Application writes | Wait (not queue) while 1 MiB is unsent, a key exchange runs, or 32 MiB waits for the peer's windows and confirmations |
//! | Pending channel data and messages held for confirmation | 64 MiB per connection including queue overhead |
//! | Global requests awaiting replies | 1024 per connection, including keepalives |
//! | Peer input | Waits while 4 MiB is unsent; past 64 MiB the session ends |
//! | Channel window | Refills only for data the reader took, and not while the handler's answers (past a window or 1 MiB) are unsent |
//! | Lagging reader | 1024 messages and 1 MiB besides data are kept |
//! | Re-key | Must finish within 120 s. Before authentication, only the packet count starts one. |
//! | Unauthenticated server session | Ends after [`server::Config::login_grace_time`] or 1024 authentication requests |
//! | `none` auth requests | All but the first count toward [`server::Config::max_auth_attempts`] |
//! | `EXT_INFO` | Accepted only where RFC 8308 §2.4 allows |
//! | Key file KDF cost | At most 4096 bcrypt rounds, 10 million PBKDF2 iterations, Argon2 at 256 MiB or 1024 passes |
//!
//! Left to the application:
//!
//! - **Memory for received data.** `window_size` bounds each channel, so a
//!   connection with unread channels may hold 1024 × window (2 GiB with the
//!   default window). Lower the window, or accept fewer channels.
//! - **Peer text** (banners, prompts, disconnect messages) arrives as sent.
//!   Strip control characters before printing it to a terminal, as OpenSSH
//!   does.
//! - **Connection count**, as OpenSSH's `MaxStartups` does.
//! - **Client connect timeout.** Wrap [`client::connect`] in a timeout to
//!   bound connecting and the first key exchange.
//!
//! # Differences from russh
//!
//! ## Left out on purpose
//!
//! - **SHA-1 and DSA signing** (`ssh-rsa`, `ssh-dss`; SP 800-131A disallows
//!   both). An RSA [`keys::PrivateKeyWithHashAlg`] with no hash signs with
//!   `rsa-sha2-256`; russh falls back to SHA-1. Peers' `ssh-rsa` and
//!   `ssh-dss` keys verify when [`Preferred::key`] lists
//!   `Algorithm::Rsa { hash: None }` or [`keys::Algorithm::Dsa`]. DSA private
//!   keys return [`keys::Error::UnsupportedKeyType`].
//! - **Compression by default.** [`Preferred::DEFAULT`] offers only `none`;
//!   russh's accepts zlib if the peer asks. The feature is `zlib` (not
//!   `flate2`) and is off by default.
//! - **Shared secret export.** `kex_done` always gets `None`.
//! - **Caller-supplied randomness.** [`keys::PrivateKey::random`] takes only
//!   [`keys::ssh_key::rand_core::OsRng`], which stands for glomar's system
//!   RNG.
//! - **Names that would be ignored** fail to compile: the finite-field DH key
//!   exchange names, `client::Config::anonymous`, and `query_extension`'s
//!   contents.
//! - **Other crates' types** (ssh-key, ssh-encoding, flate2, pkcs8, zeroize)
//!   and the internals behind them. [`client::Msg`] and [`server::Msg`] are
//!   opaque; one [`client::ChannelOpenHandle`] serves both sides.
//!
//! ## Not supported
//!
//! - Finite-field DH key exchange (`diffie-hellman-group*`) and group
//!   exchange.
//! - `chacha20-poly1305@openssh.com`-encrypted OpenSSH keys.
//! - `PuTTY` version 1 keys; writing `.ppk` or legacy PEM.
//!
//! ## Beyond russh
//!
//! - Key exchange: `sntrup761x25519-sha512`, `mlkem*nistp*`, ML-KEM alone,
//!   `curve448-sha512`.
//! - Keys: `ssh-ed448`; `ssh-mldsa44-ed25519`, `ssh-mldsa87-p384` and their
//!   `-cert` certificates; `.ppk` and legacy PEM import;
//!   [`keys::PrivateKey::to_openssh_encrypted`].
//! - Ciphers and MACs: UMAC, RFC 5647's `AEAD_AES_*_GCM`, Twofish, Blowfish,
//!   CAST-128, IDEA, DES; truncated, MD5 and RIPEMD-160 MACs.
//! - The [limits](#limits) above.
//!
//! [russh]: https://docs.rs/russh/0.65
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        reason = "tests report failure by panicking"
    )
)]

use std::borrow::Cow;
use std::fmt;

mod auth;
mod base64;
mod channels;
pub mod cipher;
pub mod client;
pub mod compression;
mod cryptovec;
mod error;
mod hostkeys;
mod io;
pub mod kex;
pub mod keys;
pub mod mac;
mod msg;
mod names;
mod negotiation;
mod open;
mod packet;
mod pty;
pub mod server;
mod session;
mod transport;
mod wire;

pub use auth::{
    AgentAuthError, GssapiAuthenticator, GssapiError, GssapiStep, MethodKind, MethodSet, Signer,
};
pub use bytes::Bytes;
pub use channels::{Channel, ChannelMsg, ChannelReadHalf, ChannelStream, ChannelWriteHalf};
pub use cryptovec::CryptoVec;
pub use error::{AlgorithmKind, Error, SendError};
pub use negotiation::{Names, Preferred};
pub use pty::Pty;

/// The default version string.
pub(crate) const DEFAULT_ID: &str = concat!("SSH-2.0-glomar_ssh_", env!("CARGO_PKG_VERSION"));

/// Our version string (RFC 4253 §4.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshId {
    /// A version line such as `SSH-2.0-name_1.0`, sent with CR LF.
    Standard(Cow<'static, str>),
    /// Sent as is; it must end in CR LF.
    Raw(Cow<'static, str>),
}

impl SshId {
    /// The line without CR LF, as the exchange hash takes it.
    pub(crate) fn bytes(&self) -> Vec<u8> {
        match self {
            Self::Standard(id) => id.as_bytes().to_vec(),
            Self::Raw(id) => id.trim_end_matches(['\r', '\n']).as_bytes().to_vec(),
        }
    }
}

/// Why the peer refused to open a channel (RFC 4254 §5.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChannelOpenFailure {
    /// `SSH_OPEN_ADMINISTRATIVELY_PROHIBITED`.
    AdministrativelyProhibited,
    /// `SSH_OPEN_CONNECT_FAILED`.
    ConnectFailed,
    /// `SSH_OPEN_UNKNOWN_CHANNEL_TYPE`.
    UnknownChannelType,
    /// `SSH_OPEN_RESOURCE_SHORTAGE`.
    ResourceShortage,
    /// Any other code.
    Other {
        /// The reason code.
        code: u32,
        /// The description.
        reason: String,
    },
}

impl ChannelOpenFailure {
    /// The reason code.
    #[must_use]
    pub const fn code(&self) -> u32 {
        match self {
            Self::AdministrativelyProhibited => 1,
            Self::ConnectFailed => 2,
            Self::UnknownChannelType => 3,
            Self::ResourceShortage => 4,
            Self::Other { code, .. } => *code,
        }
    }

    /// A description of the reason.
    #[must_use]
    pub fn description(&self) -> &str {
        match self {
            Self::AdministrativelyProhibited => "administratively prohibited",
            Self::ConnectFailed => "connect failed",
            Self::UnknownChannelType => "unknown channel type",
            Self::ResourceShortage => "resource shortage",
            Self::Other { reason, .. } => reason,
        }
    }

    pub(crate) fn from_code(code: u32, reason: &str) -> Self {
        match code {
            1 => Self::AdministrativelyProhibited,
            2 => Self::ConnectFailed,
            3 => Self::UnknownChannelType,
            4 => Self::ResourceShortage,
            _ => Self::Other {
                code,
                reason: reason.to_owned(),
            },
        }
    }
}

/// A channel's local number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ChannelId(pub(crate) u32);

impl ChannelId {
    /// The channel number.
    #[must_use]
    pub const fn number(&self) -> u32 {
        self.0
    }
}

impl From<ChannelId> for u32 {
    fn from(id: ChannelId) -> Self {
        id.0
    }
}

impl fmt::Display for ChannelId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// A disconnect reason code (RFC 4253 §11.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(missing_docs, reason = "named as in RFC 4253 §11.1")]
pub enum Disconnect {
    HostNotAllowedToConnect = 1,
    ProtocolError = 2,
    KeyExchangeFailed = 3,
    Reserved = 4,
    MACError = 5,
    CompressionError = 6,
    ServiceNotAvailable = 7,
    ProtocolVersionNotSupported = 8,
    HostKeyNotVerifiable = 9,
    ConnectionLost = 10,
    ByApplication = 11,
    TooManyConnections = 12,
    AuthCancelledByUser = 13,
    NoMoreAuthMethodsAvailable = 14,
    IllegalUserName = 15,
}

impl TryFrom<u32> for Disconnect {
    type Error = Error;

    fn try_from(code: u32) -> Result<Self, Error> {
        Ok(match code {
            1 => Self::HostNotAllowedToConnect,
            2 => Self::ProtocolError,
            3 => Self::KeyExchangeFailed,
            4 => Self::Reserved,
            5 => Self::MACError,
            6 => Self::CompressionError,
            7 => Self::ServiceNotAvailable,
            8 => Self::ProtocolVersionNotSupported,
            9 => Self::HostKeyNotVerifiable,
            10 => Self::ConnectionLost,
            11 => Self::ByApplication,
            12 => Self::TooManyConnections,
            13 => Self::AuthCancelledByUser,
            14 => Self::NoMoreAuthMethodsAvailable,
            15 => Self::IllegalUserName,
            _ => return Err(Error::Inconsistent),
        })
    }
}

impl Disconnect {
    pub(crate) const fn code(self) -> u32 {
        match self {
            Self::HostNotAllowedToConnect => 1,
            Self::ProtocolError => 2,
            Self::KeyExchangeFailed => 3,
            Self::Reserved => 4,
            Self::MACError => 5,
            Self::CompressionError => 6,
            Self::ServiceNotAvailable => 7,
            Self::ProtocolVersionNotSupported => 8,
            Self::HostKeyNotVerifiable => 9,
            Self::ConnectionLost => 10,
            Self::ByApplication => 11,
            Self::TooManyConnections => 12,
            Self::AuthCancelledByUser => 13,
            Self::NoMoreAuthMethodsAvailable => 14,
            Self::IllegalUserName => 15,
        }
    }
}

/// A signal name (RFC 4254 §6.10).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[allow(missing_docs, reason = "POSIX signal names")]
pub enum Sig {
    ABRT,
    ALRM,
    FPE,
    HUP,
    ILL,
    INT,
    KILL,
    PIPE,
    QUIT,
    SEGV,
    TERM,
    USR1,
    /// Any other signal, by name without `SIG`.
    Custom(String),
}

impl Sig {
    pub(crate) fn name(&self) -> &str {
        match self {
            Self::ABRT => "ABRT",
            Self::ALRM => "ALRM",
            Self::FPE => "FPE",
            Self::HUP => "HUP",
            Self::ILL => "ILL",
            Self::INT => "INT",
            Self::KILL => "KILL",
            Self::PIPE => "PIPE",
            Self::QUIT => "QUIT",
            Self::SEGV => "SEGV",
            Self::TERM => "TERM",
            Self::USR1 => "USR1",
            Self::Custom(name) => name,
        }
    }

    pub(crate) fn from_name(name: &str) -> Self {
        match name {
            "ABRT" => Self::ABRT,
            "ALRM" => Self::ALRM,
            "FPE" => Self::FPE,
            "HUP" => Self::HUP,
            "ILL" => Self::ILL,
            "INT" => Self::INT,
            "KILL" => Self::KILL,
            "PIPE" => Self::PIPE,
            "QUIT" => Self::QUIT,
            "SEGV" => Self::SEGV,
            "TERM" => Self::TERM,
            "USR1" => Self::USR1,
            other => Self::Custom(other.to_owned()),
        }
    }
}

/// When to rekey: after this many bytes in either direction, or this long.
#[derive(Debug, Clone)]
pub struct Limits {
    /// Bytes sent before rekeying.
    pub rekey_write_limit: usize,
    /// Bytes received before rekeying.
    pub rekey_read_limit: usize,
    /// Time before rekeying.
    pub rekey_time_limit: std::time::Duration,
}

impl Limits {
    /// Limits of `write_limit` and `read_limit` bytes and `time_limit`.
    #[must_use]
    pub const fn new(
        write_limit: usize,
        read_limit: usize,
        time_limit: std::time::Duration,
    ) -> Self {
        Self {
            rekey_write_limit: write_limit,
            rekey_read_limit: read_limit,
            rekey_time_limit: time_limit,
        }
    }
}

impl Default for Limits {
    /// 1 GiB each way or one hour, as RFC 4253 §9 recommends.
    fn default() -> Self {
        Self::new(1 << 30, 1 << 30, std::time::Duration::from_secs(3600))
    }
}
