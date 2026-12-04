//! A client for SSH agents such as OpenSSH's `ssh-agent`.

use std::future::Future;

use glomar::zeroize::{Zeroize as _, Zeroizing};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

use super::{AgentIdentity, AgentSessionBinding, Constraint, MAX_FRAME_LEN, msg};
use crate::keys::certificate::SUFFIX;
use crate::keys::{Algorithm, Certificate, Error, HashAlg, PrivateKey, PublicKey, Signature};
use crate::wire::{Reader, Writer as _};

/// A stream to an agent.
pub trait AgentStream: AsyncRead + AsyncWrite {}

impl<S: AsyncRead + AsyncWrite> AgentStream for S {}

/// A connection to an agent. Requests take turns: each waits for its
/// answer, and after one is cancelled or fails on the stream the rest fail
/// with [`Error::AgentProtocolError`].
pub struct AgentClient<S: AgentStream> {
    stream: S,
    /// Requests can carry private keys and passphrases.
    buf: Zeroizing<Vec<u8>>,
    /// An exchange was cut short, so the stream's next answer may be
    /// another request's.
    desynced: bool,
}

impl<S: AgentStream> core::fmt::Debug for AgentClient<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AgentClient").finish_non_exhaustive()
    }
}

impl<S: AgentStream + Send + Unpin> AgentClient<S> {
    /// The client over a boxed stream, so clients of different streams
    /// share a type.
    pub fn dynamic<'a>(self) -> AgentClient<Box<dyn AgentStream + Send + Unpin + 'a>>
    where
        S: 'a,
    {
        AgentClient {
            stream: Box::new(self.stream),
            buf: self.buf,
            desynced: self.desynced,
        }
    }

    /// The stream, boxed.
    pub fn into_inner<'a>(self) -> Box<dyn AgentStream + Send + Unpin + 'a>
    where
        S: 'a,
    {
        Box::new(self.stream)
    }
}

impl<S: AgentStream + Unpin> AgentClient<S> {
    /// A client over `stream`, such as a Unix socket to the agent.
    pub const fn connect(stream: S) -> Self {
        Self {
            stream,
            buf: Zeroizing::new(Vec::new()),
            desynced: false,
        }
    }
}

#[cfg(unix)]
impl AgentClient<tokio::net::UnixStream> {
    /// Connects to the agent's Unix socket at `path`.
    ///
    /// # Errors
    ///
    /// [`Error::IO`] if connecting fails.
    pub async fn connect_uds<P: AsRef<std::path::Path>>(path: P) -> Result<Self, Error> {
        Ok(Self::connect(tokio::net::UnixStream::connect(path).await?))
    }

    /// Connects to the agent `$SSH_AUTH_SOCK` names.
    ///
    /// # Errors
    ///
    /// [`Error::EnvVar`] without the variable, [`Error::BadAuthSock`] if
    /// its socket doesn't exist, or [`Error::IO`].
    pub async fn connect_env() -> Result<Self, Error> {
        let path = std::env::var_os("SSH_AUTH_SOCK").ok_or(Error::EnvVar("SSH_AUTH_SOCK"))?;
        match Self::connect_uds(path).await {
            Err(Error::IO(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                Err(Error::BadAuthSock)
            }
            other => other,
        }
    }
}

#[cfg(windows)]
impl AgentClient<tokio::net::windows::named_pipe::NamedPipeClient> {
    /// Connects to the agent's named pipe at `path`, such as
    /// `\\.\pipe\openssh-ssh-agent`.
    ///
    /// # Errors
    ///
    /// [`Error::IO`] if connecting fails.
    pub async fn connect_named_pipe<P: AsRef<std::ffi::OsStr>>(path: P) -> Result<Self, Error> {
        const ERROR_PIPE_BUSY: i32 = 231;
        loop {
            match tokio::net::windows::named_pipe::ClientOptions::new().open(path.as_ref()) {
                Ok(client) => return Ok(Self::connect(client)),
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
                Err(e) => return Err(e.into()),
            }
        }
    }
}

/// The flags asking for an RSA hash; SHA-256 when `None`, never SHA-1.
fn sign_flags(algorithm: Algorithm, hash_alg: Option<HashAlg>) -> (u32, Algorithm) {
    match algorithm {
        Algorithm::Rsa { .. } => match hash_alg.unwrap_or_default() {
            HashAlg::Sha256 => (
                msg::RSA_SHA2_256,
                Algorithm::Rsa {
                    hash: Some(HashAlg::Sha256),
                },
            ),
            HashAlg::Sha512 => (
                msg::RSA_SHA2_512,
                Algorithm::Rsa {
                    hash: Some(HashAlg::Sha512),
                },
            ),
        },
        other => (0, other),
    }
}

fn encode_constraints(constraints: &[Constraint]) -> Vec<u8> {
    let mut out = Vec::new();
    for constraint in constraints {
        match constraint {
            Constraint::KeyLifetime { seconds } => {
                out.put_u8(msg::CONSTRAIN_LIFETIME);
                out.put_u32(*seconds);
            }
            Constraint::Confirm => out.put_u8(msg::CONSTRAIN_CONFIRM),
            Constraint::Extensions { name, details } => {
                out.put_u8(msg::CONSTRAIN_EXTENSION);
                out.put_string(name);
                out.put_bytes(details);
            }
        }
    }
    out
}

impl<S: AgentStream + Unpin> AgentClient<S> {
    /// Starts a request of type `number`.
    fn begin(&mut self, number: u8) {
        self.begin_secret(number, 0);
    }

    /// [`Self::begin`] for a request of at most `len` bytes after its type:
    /// secrets in it mustn't be left behind by the buffer growing.
    fn begin_secret(&mut self, number: u8, len: usize) {
        self.buf.zeroize();
        self.buf.reserve(len.saturating_add(5));
        self.buf.extend_from_slice(&[0; 4]);
        self.buf.push(number);
    }

    /// Sends the request and reads the answer into the buffer.
    async fn exchange(&mut self) -> Result<(), Error> {
        if core::mem::replace(&mut self.desynced, true) {
            return Err(Error::AgentProtocolError);
        }
        let len = u32::try_from(self.buf.len().saturating_sub(4))
            .map_err(|_| Error::AgentProtocolError)?;
        if let Some(prefix) = self.buf.get_mut(..4) {
            prefix.copy_from_slice(&len.to_be_bytes());
        }
        self.stream.write_all(&self.buf).await?;
        self.stream.flush().await?;
        let mut len = [0; 4];
        self.stream.read_exact(&mut len).await?;
        let len =
            usize::try_from(u32::from_be_bytes(len)).map_err(|_| Error::AgentProtocolError)?;
        if len == 0 || len > MAX_FRAME_LEN {
            return Err(Error::AgentProtocolError);
        }
        self.buf.zeroize();
        self.buf.resize(len, 0);
        self.stream.read_exact(&mut self.buf).await?;
        self.desynced = false;
        Ok(())
    }

    /// The answer's type and contents.
    fn answer(&self) -> (u8, Reader<'_>) {
        let (number, rest) = self.buf.split_first().unwrap_or((&0, &[]));
        (*number, Reader::new(rest))
    }

    async fn expect_success(&mut self) -> Result<(), Error> {
        self.exchange().await?;
        match self.answer().0 {
            msg::SUCCESS => Ok(()),
            _ => Err(Error::AgentFailure),
        }
    }

    /// Binds the connection to a server session, as OpenSSH's agent
    /// requires before using destination-constrained keys; see
    /// [`client::Handle::agent_session_binding`](crate::client::Handle::agent_session_binding).
    /// `forwarding` is `true` when relaying a forwarded agent.
    ///
    /// # Errors
    ///
    /// [`Error::AgentFailure`] if refused, or [`Error::IO`].
    pub async fn bind_session(
        &mut self,
        binding: &AgentSessionBinding,
        forwarding: bool,
    ) -> Result<(), Error> {
        self.begin(msg::EXTENSION);
        self.buf.put_string("session-bind@openssh.com");
        self.buf.put_string(&binding.host_key);
        self.buf.put_string(&*binding.session_id);
        self.buf.put_string(&binding.signature);
        self.buf.put_bool(forwarding);
        self.expect_success().await
    }

    /// Adds `key`, with its comment, under `constraints`.
    ///
    /// # Errors
    ///
    /// [`Error::AgentFailure`] if refused, or [`Error::IO`].
    pub async fn add_identity(
        &mut self,
        key: &PrivateKey,
        constraints: &[Constraint],
    ) -> Result<(), Error> {
        let number = if constraints.is_empty() {
            msg::ADD_IDENTITY
        } else {
            msg::ADD_ID_CONSTRAINED
        };
        let constraints = encode_constraints(constraints);
        self.begin_secret(number, key.private_len().saturating_add(constraints.len()));
        key.put_private(&mut self.buf)?;
        self.buf.put_string(key.comment());
        self.buf.put_bytes(&constraints);
        self.expect_success().await
    }

    /// Adds the keys of smart card `id`, unlocked with `pin`.
    ///
    /// # Errors
    ///
    /// [`Error::AgentFailure`] if refused, or [`Error::IO`].
    pub async fn add_smartcard_key(
        &mut self,
        id: &str,
        pin: &[u8],
        constraints: &[Constraint],
    ) -> Result<(), Error> {
        let number = if constraints.is_empty() {
            msg::ADD_SMARTCARD_KEY
        } else {
            msg::ADD_SMARTCARD_KEY_CONSTRAINED
        };
        let constraints = encode_constraints(constraints);
        let len = [id.len(), pin.len(), constraints.len(), 8].iter().sum();
        self.begin_secret(number, len);
        self.buf.put_string(id);
        self.buf.put_string(pin);
        self.buf.put_bytes(&constraints);
        self.expect_success().await
    }

    /// Locks the agent with `passphrase`: it refuses everything else until
    /// unlocked.
    ///
    /// # Errors
    ///
    /// [`Error::AgentFailure`] if refused, or [`Error::IO`].
    pub async fn lock(&mut self, passphrase: &[u8]) -> Result<(), Error> {
        self.begin_secret(msg::LOCK, passphrase.len().saturating_add(4));
        self.buf.put_string(passphrase);
        self.expect_success().await
    }

    /// Unlocks the agent.
    ///
    /// # Errors
    ///
    /// [`Error::AgentFailure`] for a wrong passphrase, or [`Error::IO`].
    pub async fn unlock(&mut self, passphrase: &[u8]) -> Result<(), Error> {
        self.begin_secret(msg::UNLOCK, passphrase.len().saturating_add(4));
        self.buf.put_string(passphrase);
        self.expect_success().await
    }

    /// The agent's keys and certificates. Ones of types not supported here,
    /// such as FIDO keys, are left out.
    ///
    /// # Errors
    ///
    /// [`Error::AgentProtocolError`] for a malformed answer, or
    /// [`Error::IO`].
    pub async fn request_identities(&mut self) -> Result<Vec<AgentIdentity>, Error> {
        self.begin(msg::REQUEST_IDENTITIES);
        self.exchange().await?;
        let (number, mut r) = self.answer();
        if number != msg::IDENTITIES_ANSWER {
            return Err(Error::AgentFailure);
        }
        let bad = |_| Error::AgentProtocolError;
        let mut identities = Vec::new();
        for _ in 0..r.u32().map_err(bad)? {
            let blob = r.string().map_err(bad)?;
            let comment = String::from_utf8_lossy(r.string().map_err(bad)?).into_owned();
            let certificate = Reader::new(blob)
                .string()
                .is_ok_and(|name| name.ends_with(SUFFIX.as_bytes()));
            let identity = if certificate {
                Certificate::from_bytes(blob).map(|certificate| AgentIdentity::Certificate {
                    certificate,
                    comment,
                })
            } else {
                PublicKey::from_bytes(blob).map(|key| AgentIdentity::PublicKey { key, comment })
            };
            identities.extend(identity.ok());
        }
        r.finish().map_err(bad)?;
        Ok(identities)
    }

    /// Asks for `identity`'s signature over `data`, the blob the answer
    /// carries.
    async fn sign_blob(
        &mut self,
        identity: &AgentIdentity,
        hash_alg: Option<HashAlg>,
        data: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let (flags, expected) = sign_flags(identity.public_key().algorithm(), hash_alg);
        self.begin(msg::SIGN_REQUEST);
        self.buf.put_string(identity.blob());
        self.buf.put_string(data);
        self.buf.put_u32(flags);
        self.exchange().await?;
        let (number, mut r) = self.answer();
        match number {
            msg::SIGN_RESPONSE => {}
            msg::FAILURE => return Err(Error::AgentFailure),
            _ => return Err(Error::AgentProtocolError),
        }
        let blob = r.string().map_err(|_| Error::AgentProtocolError)?;
        // A signature of another algorithm, such as SHA-1's `ssh-rsa`, isn't
        // what was asked for.
        let name = Reader::new(blob)
            .string()
            .map_err(|_| Error::AgentProtocolError)?;
        if name != expected.as_str().as_bytes() {
            return Err(Error::AgentProtocolError);
        }
        Ok(blob.to_vec())
    }

    /// Signs `data` with `identity`: `data` followed by the SSH signature
    /// blob as a `string`, as [`Signer`](crate::Signer) wants. RSA signs
    /// with `hash_alg`, SHA-256 if `None`; never SHA-1.
    ///
    /// # Errors
    ///
    /// [`Error::AgentFailure`] if refused, [`Error::AgentProtocolError`]
    /// for a malformed or other-algorithm signature, or [`Error::IO`].
    pub async fn sign_request(
        &mut self,
        identity: &AgentIdentity,
        hash_alg: Option<HashAlg>,
        mut data: Vec<u8>,
    ) -> Result<Vec<u8>, Error> {
        let blob = self.sign_blob(identity, hash_alg, &data).await?;
        data.put_string(blob);
        Ok(data)
    }

    /// Signs `data` with `public`: the base64 of the signature blob as a
    /// `string`. Takes and gives back the client, as russh's.
    pub fn sign_request_base64(
        mut self,
        public: &PublicKey,
        hash_alg: Option<HashAlg>,
        data: &[u8],
    ) -> impl Future<Output = (Self, Result<String, Error>)> {
        let identity = AgentIdentity::from(public.clone());
        let data = data.to_vec();
        async move {
            let result = self
                .sign_blob(&identity, hash_alg, &data)
                .await
                .map(|blob| {
                    let mut encoded = Vec::new();
                    encoded.put_string(blob);
                    crate::base64::encode(&encoded)
                        .trim_end_matches('=')
                        .to_owned()
                });
            (self, result)
        }
    }

    /// Signs `data` with `public`.
    ///
    /// # Errors
    ///
    /// As [`Self::sign_request`].
    pub async fn sign_request_signature(
        &mut self,
        public: &PublicKey,
        hash_alg: Option<HashAlg>,
        data: &[u8],
    ) -> Result<Signature, Error> {
        let identity = AgentIdentity::from(public.clone());
        let blob = self.sign_blob(&identity, hash_alg, data).await?;
        Signature::from_blob(&blob)
    }

    /// Removes `public`'s key.
    ///
    /// # Errors
    ///
    /// [`Error::AgentFailure`] if refused, or [`Error::IO`].
    pub async fn remove_identity(&mut self, public: &PublicKey) -> Result<(), Error> {
        self.begin(msg::REMOVE_IDENTITY);
        self.buf.put_string(public.blob());
        self.expect_success().await
    }

    /// Removes smart card `id`'s keys.
    ///
    /// # Errors
    ///
    /// [`Error::AgentFailure`] if refused, or [`Error::IO`].
    pub async fn remove_smartcard_key(&mut self, id: &str, pin: &[u8]) -> Result<(), Error> {
        let len = [id.len(), pin.len(), 8].iter().sum();
        self.begin_secret(msg::REMOVE_SMARTCARD_KEY, len);
        self.buf.put_string(id);
        self.buf.put_string(pin);
        self.expect_success().await
    }

    /// Removes every key.
    ///
    /// # Errors
    ///
    /// [`Error::AgentFailure`] if refused, or [`Error::IO`].
    pub async fn remove_all_identities(&mut self) -> Result<(), Error> {
        self.begin(msg::REMOVE_ALL_IDENTITIES);
        self.expect_success().await
    }

    /// Sends extension request `typ` with its encoded contents `ext`.
    ///
    /// # Errors
    ///
    /// [`Error::AgentFailure`] if the agent doesn't support it, or
    /// [`Error::IO`].
    pub async fn extension(&mut self, typ: &[u8], ext: &[u8]) -> Result<(), Error> {
        self.begin(msg::EXTENSION);
        self.buf.put_string(typ);
        self.buf.put_bytes(ext);
        self.exchange().await?;
        match self.answer().0 {
            msg::SUCCESS | msg::EXTENSION_RESPONSE => Ok(()),
            _ => Err(Error::AgentFailure),
        }
    }

    /// Whether the agent supports extension `typ`, asked with no contents.
    ///
    /// # Errors
    ///
    /// [`Error::IO`].
    pub async fn query_extension(&mut self, typ: &[u8]) -> Result<bool, Error> {
        self.begin(msg::EXTENSION);
        self.buf.put_string(typ);
        self.exchange().await?;
        Ok(matches!(
            self.answer().0,
            msg::SUCCESS | msg::EXTENSION_RESPONSE
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An answer left behind by a cancelled request isn't taken as the
    /// next one's.
    #[test]
    fn cancelled_request_desyncs() {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let (a, mut agent) = tokio::io::duplex(1 << 16);
                let mut client = AgentClient::connect(a);
                let cancelled = tokio::time::timeout(
                    std::time::Duration::from_millis(50),
                    client.request_identities(),
                );
                assert!(cancelled.await.is_err());
                let mut request = [0; 5];
                agent.read_exact(&mut request).await.unwrap();
                assert_eq!(request, [0, 0, 0, 1, msg::REQUEST_IDENTITIES]);
                agent.write_all(&[0, 0, 0, 1, msg::SUCCESS]).await.unwrap();
                let lock = client.lock(&rand::random::<[u8; 16]>()).await;
                assert!(matches!(lock, Err(Error::AgentProtocolError)), "{lock:?}");
            });
    }
}
