//! An SSH agent: keys held in memory, served to clients over a stream of
//! connections such as a Unix socket's.

use std::collections::HashMap;
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use futures_core::Stream;
use glomar::zeroize::Zeroizing;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

use super::{MAX_FRAME_LEN, msg};
use crate::keys::{Algorithm, Error, HashAlg, PrivateKey};
use crate::wire::{Reader, Writer as _};

/// An agent server's error: the [`Agent`]'s, or the protocol's.
#[derive(Debug)]
#[allow(missing_docs, reason = "named as in russh")]
pub enum ServerError<E> {
    E(E),
    Error(Error),
}

/// A request type, for [`Agent::confirm_request`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageType {
    /// Listing the keys.
    RequestKeys,
    /// Adding a key.
    AddKeys,
    /// Removing a key.
    RemoveKeys,
    /// Removing every key.
    RemoveAllKeys,
    /// Signing.
    Sign,
    /// Locking.
    Lock,
    /// Unlocking.
    Unlock,
}

/// Policy for an agent [`serve`]s: by default everything is allowed.
pub trait Agent: Clone + Send + 'static {
    /// Whether to sign with `pk`, a key added with
    /// [`Constraint::Confirm`](super::Constraint::Confirm).
    fn confirm(self, pk: Arc<PrivateKey>) -> Box<dyn Future<Output = (Self, bool)> + Unpin + Send> {
        drop(pk);
        Box::new(std::future::ready((self, true)))
    }

    /// Whether to answer a request of type `msg` at all.
    fn confirm_request(&self, msg: MessageType) -> impl Future<Output = bool> + Send {
        let _ = msg;
        async { true }
    }
}

impl Agent for () {}

struct Entry {
    key: Arc<PrivateKey>,
    /// `None` for never, or past `Instant`'s range.
    expires: Option<Instant>,
    confirm: bool,
}

/// Keys by public key blob, the lock's passphrase, and failed unlocks.
#[derive(Clone, Default)]
struct State {
    keys: Arc<RwLock<HashMap<Vec<u8>, Entry>>>,
    lock: Arc<RwLock<Option<Zeroizing<Vec<u8>>>>>,
    unlock_failures: Arc<tokio::sync::Mutex<u32>>,
}

impl State {
    fn locked(&self) -> bool {
        self.lock.read().map_or(true, |lock| lock.is_some())
    }

    /// Forgets keys past their lifetime: checked on use, as OpenSSH's
    /// reaper, not a task per key that re-adding would pile up.
    fn forget_expired(&self) {
        let now = Instant::now();
        if let Ok(mut keys) = self.keys.write() {
            keys.retain(|_, entry| entry.expires.is_none_or(|at| at > now));
        }
    }
}

/// Serves `agent` to each connection `listener` yields, until it ends or
/// fails. Connections share the keys.
///
/// # Errors
///
/// None yet; the `Result` matches russh.
pub async fn serve<S, L, A>(mut listener: L, agent: A) -> Result<(), Error>
where
    S: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static,
    L: Stream<Item = tokio::io::Result<S>> + Unpin,
    A: Agent + Send + Sync + 'static,
{
    let state = State::default();
    while let Some(Ok(stream)) = poll_fn(|cx| Pin::new(&mut listener).poll_next(cx)).await {
        let connection = Connection {
            state: state.clone(),
            agent: Some(agent.clone()),
            stream,
            buf: Zeroizing::new(Vec::new()),
        };
        tokio::spawn(connection.run());
    }
    Ok(())
}

struct Connection<S, A> {
    state: State,
    agent: Option<A>,
    stream: S,
    buf: Zeroizing<Vec<u8>>,
}

impl<S: AsyncRead + AsyncWrite + Send + Unpin, A: Agent + Sync> Connection<S, A> {
    async fn run(mut self) -> Result<(), Error> {
        loop {
            let mut len = [0; 4];
            self.stream.read_exact(&mut len).await?;
            let len =
                usize::try_from(u32::from_be_bytes(len)).map_err(|_| Error::AgentProtocolError)?;
            if len == 0 || len > MAX_FRAME_LEN {
                return Err(Error::AgentProtocolError);
            }
            self.buf.clear();
            self.buf.resize(len, 0);
            self.stream.read_exact(&mut self.buf).await?;
            let mut reply = Zeroizing::new(vec![0; 4]);
            if !self.respond(&mut reply).await {
                reply.truncate(4);
                reply.push(msg::FAILURE);
            }
            let len = u32::try_from(reply.len().saturating_sub(4))
                .map_err(|_| Error::AgentProtocolError)?;
            if let Some(prefix) = reply.get_mut(..4) {
                prefix.copy_from_slice(&len.to_be_bytes());
            }
            self.stream.write_all(&reply).await?;
            self.stream.flush().await?;
        }
    }

    /// Answers the request in the buffer into `reply`; `false` for
    /// `SSH_AGENT_FAILURE`.
    async fn respond(&mut self, reply: &mut Vec<u8>) -> bool {
        let request = core::mem::take(&mut self.buf);
        let Some((&number, rest)) = request.split_first() else {
            return false;
        };
        let mut r = Reader::new(rest);
        self.state.forget_expired();
        let locked = self.state.locked();
        let kind = match number {
            msg::REQUEST_IDENTITIES => MessageType::RequestKeys,
            msg::SIGN_REQUEST => MessageType::Sign,
            msg::ADD_IDENTITY | msg::ADD_ID_CONSTRAINED => MessageType::AddKeys,
            msg::REMOVE_IDENTITY => MessageType::RemoveKeys,
            msg::REMOVE_ALL_IDENTITIES => MessageType::RemoveAllKeys,
            msg::LOCK => MessageType::Lock,
            msg::UNLOCK => MessageType::Unlock,
            _ => return false,
        };
        if locked != (kind == MessageType::Unlock) {
            return false;
        }
        let Some(agent) = &self.agent else {
            return false;
        };
        if !agent.confirm_request(kind).await {
            return false;
        }
        let done = match kind {
            MessageType::RequestKeys => self.identities(reply),
            MessageType::Sign => self.sign(&mut r, reply).await,
            MessageType::AddKeys => self.add(&mut r, number == msg::ADD_ID_CONSTRAINED),
            MessageType::RemoveKeys => r.string().is_ok_and(|blob| {
                self.state
                    .keys
                    .write()
                    .is_ok_and(|mut keys| keys.remove(blob).is_some())
            }),
            MessageType::RemoveAllKeys => self.state.keys.write().map(|mut k| k.clear()).is_ok(),
            MessageType::Lock => r.string().is_ok_and(|passphrase| {
                self.state.lock.write().is_ok_and(|mut lock| {
                    *lock = Some(Zeroizing::new(passphrase.to_vec()));
                    true
                })
            }),
            MessageType::Unlock => unlock(&self.state, &mut r).await,
        };
        if done && kind != MessageType::RequestKeys && kind != MessageType::Sign {
            reply.push(msg::SUCCESS);
        }
        done
    }

    fn identities(&self, reply: &mut Vec<u8>) -> bool {
        let Ok(keys) = self.state.keys.read() else {
            return false;
        };
        reply.push(msg::IDENTITIES_ANSWER);
        reply.put_u32(crate::wire::len_u32(keys.len()));
        for (blob, entry) in keys.iter() {
            reply.put_string(blob);
            reply.put_string(entry.key.comment());
        }
        true
    }

    fn add(&self, r: &mut Reader<'_>, constrained: bool) -> bool {
        let Ok(mut key) = PrivateKey::read_private(r) else {
            return false;
        };
        let Ok(comment) = r.string() else {
            return false;
        };
        key.set_comment(String::from_utf8_lossy(comment));
        let (mut lifetime, mut confirm) = (None, false);
        while constrained && !r.rest().is_empty() {
            match r.u8() {
                Ok(msg::CONSTRAIN_LIFETIME) if lifetime.is_none() => match r.u32() {
                    Ok(seconds) => lifetime = Some(seconds),
                    Err(_) => return false,
                },
                Ok(msg::CONSTRAIN_CONFIRM) => confirm = true,
                // Unknown extensions, as OpenSSH's agent.
                _ => return false,
            }
        }
        let blob = key.public_key().blob();
        let expires =
            lifetime.and_then(|s| Instant::now().checked_add(Duration::from_secs(u64::from(s))));
        let entry = Entry {
            key: Arc::new(key),
            expires,
            confirm,
        };
        let Ok(mut keys) = self.state.keys.write() else {
            return false;
        };
        // No more keys than one identities answer can list.
        let listed = keys
            .iter()
            .filter(|(kept, _)| **kept != blob)
            .chain([(&blob, &entry)])
            .map(|(blob, entry)| blob.len().saturating_add(entry.key.comment().len()))
            .fold(5_usize, |sum, len| {
                sum.saturating_add(len).saturating_add(8)
            });
        if listed > MAX_FRAME_LEN {
            return false;
        }
        keys.insert(blob, entry);
        true
    }

    async fn sign(&mut self, r: &mut Reader<'_>, reply: &mut Vec<u8>) -> bool {
        let (Ok(blob), Ok(data), Ok(flags)) = (r.string(), r.string(), r.u32()) else {
            return false;
        };
        let found = self.state.keys.read().ok().and_then(|keys| {
            keys.get(blob)
                .map(|entry| (entry.key.clone(), entry.confirm))
        });
        let Some((key, confirm)) = found else {
            return false;
        };
        if confirm {
            let Some(agent) = self.agent.take() else {
                return false;
            };
            let (agent, ok) = agent.confirm(key.clone()).await;
            self.agent = Some(agent);
            // The agent may have been locked, or the key removed or expired,
            // meanwhile.
            self.state.forget_expired();
            let present = self
                .state
                .keys
                .read()
                .is_ok_and(|keys| keys.contains_key(blob));
            if !ok || self.state.locked() || !present {
                return false;
            }
        }
        let hash = match key.algorithm() {
            Algorithm::Rsa { .. } if flags & msg::RSA_SHA2_512 != 0 => Some(HashAlg::Sha512),
            Algorithm::Rsa { .. } if flags & msg::RSA_SHA2_256 != 0 => Some(HashAlg::Sha256),
            // SHA-1 `ssh-rsa` signatures are never made.
            Algorithm::Rsa { .. } => return false,
            _ => None,
        };
        let Ok(signature) = key.sign(hash, data) else {
            return false;
        };
        reply.push(msg::SIGN_RESPONSE);
        reply.put_string(signature);
        true
    }
}

/// As OpenSSH's agent, each failure delays by 100 ms more, up to 10 s, and
/// guesses wait their turn across connections rather than run in parallel.
async fn unlock(state: &State, r: &mut Reader<'_>) -> bool {
    let Ok(passphrase) = r.string() else {
        return false;
    };
    let mut failures = state.unlock_failures.lock().await;
    let right = {
        let Ok(mut lock) = state.lock.write() else {
            return false;
        };
        let Some(expected) = lock.as_ref() else {
            // Unlocked by another connection meanwhile.
            return false;
        };
        let right = glomar::constant_time::verify_slices_are_equal(expected, passphrase).is_ok();
        if right {
            *lock = None;
        }
        right
    };
    if right {
        *failures = 0;
    } else {
        *failures = failures.saturating_add(1).min(100);
        tokio::time::sleep(Duration::from_millis(100).saturating_mul(*failures)).await;
    }
    // Held through the delay, so that guesses take turns.
    drop(failures);
    right
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::agent::client::AgentClient;
    use crate::keys::agent::{AgentIdentity, Constraint};
    use crate::keys::ssh_key::rand_core::OsRng;

    /// One connection's stream, as a listener.
    struct Once(Option<tokio::io::DuplexStream>);

    impl Stream for Once {
        type Item = tokio::io::Result<tokio::io::DuplexStream>;

        fn poll_next(
            mut self: Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Self::Item>> {
            std::task::Poll::Ready(self.0.take().map(Ok))
        }
    }

    #[test]
    fn client_and_server() {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let (a, b) = tokio::io::duplex(1 << 16);
                tokio::spawn(serve(Once(Some(b)), ()));
                let mut client = AgentClient::connect(a);

                let mut key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
                key.set_comment("held");
                client.add_identity(&key, &[]).await.unwrap();
                let identities = client.request_identities().await.unwrap();
                assert_eq!(identities.len(), 1);
                assert_eq!(identities[0].comment(), "held");
                // `==` compares comments too; the agent's is `comment()`.
                assert!(identities[0].public_key().same_key(key.public_key()));

                let data: Vec<u8> = (0..rand::random_range(1..512))
                    .map(|_| rand::random())
                    .collect();
                let identity = AgentIdentity::from(key.public_key().clone());
                let signed = client
                    .sign_request(&identity, None, data.clone())
                    .await
                    .unwrap();
                let mut r = Reader::new(signed.strip_prefix(&data[..]).unwrap());
                key.public_key().verify(&data, r.string().unwrap()).unwrap();

                // Locked, it refuses, and a wrong passphrase doesn't unlock.
                client.lock(b"secret").await.unwrap();
                assert!(client.request_identities().await.is_err());
                assert!(client.unlock(b"wrong").await.is_err());
                client.unlock(b"secret").await.unwrap();

                client.remove_identity(key.public_key()).await.unwrap();
                assert!(client.request_identities().await.unwrap().is_empty());
                assert!(client.sign_request(&identity, None, data).await.is_err());
            });
    }

    /// Lifetimes expire on use: re-adding a key leaves no timer task behind.
    #[test]
    fn lifetimes_spawn_nothing() {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let (a, b) = tokio::io::duplex(1 << 16);
                tokio::spawn(serve(Once(Some(b)), ()));
                let mut client = AgentClient::connect(a);
                let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
                let forever = [Constraint::KeyLifetime { seconds: u32::MAX }];
                client.add_identity(&key, &forever).await.unwrap();
                let tasks = tokio::runtime::Handle::current()
                    .metrics()
                    .num_alive_tasks();
                for _ in 0..rand::random_range(64..256) {
                    client.add_identity(&key, &forever).await.unwrap();
                }
                let now = tokio::runtime::Handle::current()
                    .metrics()
                    .num_alive_tasks();
                assert_eq!(now, tasks);
                assert_eq!(client.request_identities().await.unwrap().len(), 1);

                let gone = [Constraint::KeyLifetime { seconds: 0 }];
                client.add_identity(&key, &gone).await.unwrap();
                assert!(client.request_identities().await.unwrap().is_empty());
            });
    }

    /// Keys stop being added before their list would outgrow a frame.
    #[test]
    fn keys_fit_one_answer() {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let (a, b) = tokio::io::duplex(1 << 20);
                tokio::spawn(serve(Once(Some(b)), ()));
                let mut client = AgentClient::connect(a);
                let mut added = 0;
                loop {
                    let mut key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
                    key.set_comment("c".repeat(rand::random_range(1 << 14..1 << 16)));
                    if client.add_identity(&key, &[]).await.is_err() {
                        break;
                    }
                    added += 1;
                }
                assert!(added > 0);
                assert_eq!(client.request_identities().await.unwrap().len(), added);
            });
    }
}
