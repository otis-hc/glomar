//! The client's side of user authentication (RFC 4252), with
//! keyboard-interactive (RFC 4256) and `gssapi-with-mic` (RFC 4462).

use std::collections::VecDeque;

use glomar::zeroize::Zeroizing;
use tokio::sync::oneshot;

use super::Prompt;
use crate::auth::{AuthResult, GssapiError, MethodSet};
use crate::keys::{Certificate, PrivateKeyWithHashAlg};
use crate::session::Connection;
use crate::wire::{Reader, Writer as _};
use crate::{Error, msg};

pub(crate) enum AuthRequest {
    None {
        user: String,
    },
    Password {
        user: String,
        password: Zeroizing<String>,
    },
    PublicKey {
        user: String,
        key: PrivateKeyWithHashAlg,
        certificate: Option<Box<Certificate>>,
    },
    /// A key signed for by the caller: probed first, then
    /// [`AuthEvent::Sign`] asks for the signature.
    Probe {
        user: String,
        algorithm: String,
        blob: Vec<u8>,
    },
    KeyboardInteractive {
        user: String,
        submethods: String,
    },
    Gssapi {
        user: String,
        mechanisms: Vec<Vec<u8>>,
    },
}

/// The caller's next move in a multi-step method.
pub(crate) enum AuthStep {
    /// The SSH signature blob for [`AuthEvent::Sign`].
    Signature(Vec<u8>),
    Responses(Vec<Zeroizing<String>>),
    GssapiToken(Vec<u8>),
    GssapiDone {
        token: Option<Vec<u8>>,
        mic: Option<Vec<u8>>,
    },
    /// Nothing to send; the next event.
    Wait,
}

pub(crate) enum AuthEvent {
    Done(AuthResult),
    /// RFC 4252 §7's signed data.
    Sign(Vec<u8>),
    Info {
        name: String,
        instructions: String,
        prompts: Vec<Prompt>,
    },
    GssapiResponse {
        mechanism: Vec<u8>,
        mic_data: Vec<u8>,
    },
    GssapiToken {
        token: Vec<u8>,
        mic_data: Vec<u8>,
    },
    GssapiError(GssapiError),
}

pub(crate) type Reply = oneshot::Sender<Result<AuthEvent, Error>>;

/// What messages 60 to 79 mean, from the method in progress.
enum Method {
    Idle,
    Plain,
    Probe {
        user: String,
        algorithm: String,
        blob: Vec<u8>,
    },
    /// The request, signed except for its signature.
    Signing(Zeroizing<Vec<u8>>),
    Keyboard,
    Gssapi {
        user: String,
    },
}

/// Events nobody waits for yet; an honest server queues a few at most.
const MAX_EVENTS: usize = 16;

pub(crate) struct ClientAuth {
    service_requested: bool,
    service_accepted: bool,
    queued: Option<(AuthRequest, Reply)>,
    method: Method,
    waiter: Option<Reply>,
    events: VecDeque<AuthEvent>,
}

impl ClientAuth {
    pub(crate) const fn new() -> Self {
        Self {
            service_requested: false,
            service_accepted: false,
            queued: None,
            method: Method::Idle,
            waiter: None,
            events: VecDeque::new(),
        }
    }

    /// Starts an attempt, after the `ssh-userauth` service if needed.
    pub(crate) fn request(
        &mut self,
        conn: &mut Connection,
        request: AuthRequest,
        reply: Reply,
    ) -> Result<(), Error> {
        // The server ignores requests from here on (RFC 4252 §5.1).
        if conn.transport.is_authenticated() {
            drop(reply.send(Err(Error::Inconsistent)));
            return Ok(());
        }
        if self.waiter.is_some() || self.queued.is_some() {
            drop(reply.send(Err(Error::Pending)));
            return Ok(());
        }
        if self.service_accepted {
            return self.start(conn, request, reply);
        }
        self.queued = Some((request, reply));
        if !core::mem::replace(&mut self.service_requested, true) {
            let mut p = vec![msg::SERVICE_REQUEST];
            p.put_string("ssh-userauth");
            conn.transport.send(p)?;
        }
        Ok(())
    }

    pub(crate) fn service_accept(&mut self, conn: &mut Connection) -> Result<(), Error> {
        if self.service_accepted {
            return Err(Error::Inconsistent);
        }
        self.service_accepted = true;
        match self.queued.take() {
            Some((request, reply)) => self.start(conn, request, reply),
            None => Ok(()),
        }
    }

    fn start(
        &mut self,
        conn: &mut Connection,
        request: AuthRequest,
        reply: Reply,
    ) -> Result<(), Error> {
        self.events.clear();
        let mut p = Zeroizing::new(vec![msg::USERAUTH_REQUEST]);
        let header = |p: &mut Vec<u8>, user: &str, method: &str| {
            p.put_string(user);
            p.put_string("ssh-connection");
            p.put_string(method);
        };
        self.method = match request {
            AuthRequest::None { user } => {
                header(&mut p, &user, "none");
                Method::Plain
            }
            AuthRequest::Password { user, password } => {
                header(&mut p, &user, "password");
                // Up front: growing would leave copies of the password.
                p.reserve(password.len().saturating_add(5));
                p.put_bool(false);
                p.put_string(password.as_bytes());
                Method::Plain
            }
            AuthRequest::PublicKey {
                user,
                key,
                certificate,
            } => {
                header(&mut p, &user, "publickey");
                p.put_bool(true);
                if let Some(cert) = &certificate {
                    p.put_string(key.algorithm().to_certificate_type());
                    p.put_string(cert.blob());
                } else {
                    p.put_string(key.algorithm().as_str());
                    p.put_string(key.public_key().blob());
                }
                let signature = key.sign(key.hash_alg(), &signed_data(conn, &p))?;
                p.put_string(signature);
                Method::Plain
            }
            AuthRequest::Probe {
                user,
                algorithm,
                blob,
            } => {
                header(&mut p, &user, "publickey");
                p.put_bool(false);
                p.put_string(&algorithm);
                p.put_string(&blob);
                Method::Probe {
                    user,
                    algorithm,
                    blob,
                }
            }
            AuthRequest::KeyboardInteractive { user, submethods } => {
                header(&mut p, &user, "keyboard-interactive");
                p.put_string("");
                p.put_string(submethods);
                Method::Keyboard
            }
            AuthRequest::Gssapi { user, mechanisms } => {
                header(&mut p, &user, "gssapi-with-mic");
                p.put_u32(crate::wire::len_u32(mechanisms.len()));
                for oid in &mechanisms {
                    p.put_string(oid);
                }
                Method::Gssapi { user }
            }
        };
        conn.transport.send(core::mem::take(&mut *p))?;
        self.wait(reply);
        Ok(())
    }

    /// Sends the caller's step and waits for the next event.
    pub(crate) fn step(
        &mut self,
        conn: &mut Connection,
        step: AuthStep,
        reply: Reply,
    ) -> Result<(), Error> {
        let packet = match (&mut self.method, step) {
            (_, AuthStep::Wait) => None,
            // The server ended the method before hearing this step.
            (Method::Idle, _) if !self.events.is_empty() => None,
            (Method::Signing(request), AuthStep::Signature(signature)) => {
                let mut p = core::mem::take(request);
                p.put_string(signature);
                self.method = Method::Plain;
                Some(p)
            }
            (Method::Keyboard, AuthStep::Responses(responses)) => {
                let mut p = Zeroizing::new(vec![msg::USERAUTH_INFO_RESPONSE]);
                let len = responses
                    .iter()
                    .fold(4_usize, |n, r| n.saturating_add(r.len()).saturating_add(4));
                p.reserve(len);
                p.put_u32(crate::wire::len_u32(responses.len()));
                for response in &responses {
                    p.put_string(response.as_bytes());
                }
                Some(p)
            }
            (Method::Gssapi { .. }, AuthStep::GssapiToken(token)) => {
                let mut p = vec![msg::USERAUTH_GSSAPI_TOKEN];
                p.put_string(token);
                Some(Zeroizing::new(p))
            }
            (Method::Gssapi { .. }, AuthStep::GssapiDone { token, mic }) => {
                if let Some(token) = token {
                    let mut p = vec![msg::USERAUTH_GSSAPI_TOKEN];
                    p.put_string(token);
                    conn.transport.send(p)?;
                }
                let p = mic.map_or_else(
                    || vec![msg::USERAUTH_GSSAPI_EXCHANGE_COMPLETE],
                    |mic| {
                        let mut p = vec![msg::USERAUTH_GSSAPI_MIC];
                        p.put_string(mic);
                        p
                    },
                );
                Some(Zeroizing::new(p))
            }
            _ => {
                drop(reply.send(Err(Error::Inconsistent)));
                return Ok(());
            }
        };
        if let Some(mut p) = packet {
            conn.transport.send(core::mem::take(&mut *p))?;
        }
        self.wait(reply);
        Ok(())
    }

    fn wait(&mut self, reply: Reply) {
        match self.events.pop_front() {
            Some(event) => drop(reply.send(Ok(event))),
            None => self.waiter = Some(reply),
        }
    }

    /// # Errors
    ///
    /// [`Error::Inconsistent`] past [`MAX_EVENTS`]: dropping one could be
    /// the verdict, and leave the caller waiting on an authenticated
    /// session.
    fn emit(&mut self, event: AuthEvent) -> Result<(), Error> {
        match self.waiter.take() {
            Some(reply) => drop(reply.send(Ok(event))),
            None if self.events.len() < MAX_EVENTS => self.events.push_back(event),
            None => return Err(Error::Inconsistent),
        }
        Ok(())
    }

    /// Handles `USERAUTH_SUCCESS`, `USERAUTH_FAILURE` and messages 60 to 79.
    pub(crate) fn message(&mut self, conn: &Connection, payload: &[u8]) -> Result<(), Error> {
        let (&number, rest) = payload.split_first().ok_or(Error::Inconsistent)?;
        let mut r = Reader::new(rest);
        let event = match (number, &self.method) {
            // Only answers to a request.
            (msg::USERAUTH_SUCCESS | msg::USERAUTH_FAILURE, Method::Idle) => {
                return Err(Error::Inconsistent);
            }
            (msg::USERAUTH_SUCCESS, _) => {
                self.method = Method::Idle;
                AuthEvent::Done(AuthResult::Success)
            }
            (msg::USERAUTH_FAILURE, _) => {
                let methods = r.name_list()?;
                let partial_success = r.bool()?;
                self.method = Method::Idle;
                AuthEvent::Done(AuthResult::Failure {
                    remaining_methods: MethodSet::from_names(&methods),
                    partial_success,
                })
            }
            (
                msg::USERAUTH_PK_OK,
                Method::Probe {
                    user,
                    algorithm,
                    blob,
                },
            ) => {
                if r.string()? != algorithm.as_bytes() || r.string()? != blob.as_slice() {
                    return Err(Error::Inconsistent);
                }
                let mut p = Zeroizing::new(vec![msg::USERAUTH_REQUEST]);
                p.put_string(user);
                p.put_string("ssh-connection");
                p.put_string("publickey");
                p.put_bool(true);
                p.put_string(algorithm);
                p.put_string(blob);
                let event = AuthEvent::Sign(signed_data(conn, &p));
                self.method = Method::Signing(p);
                event
            }
            (msg::USERAUTH_INFO_REQUEST, Method::Keyboard) => {
                let name = utf8(r.string()?);
                let instructions = utf8(r.string()?);
                let _language = r.string()?;
                let mut prompts = Vec::new();
                for _ in 0..r.u32()? {
                    let prompt = utf8(r.string()?);
                    prompts.push(Prompt {
                        prompt,
                        echo: r.bool()?,
                    });
                }
                AuthEvent::Info {
                    name,
                    instructions,
                    prompts,
                }
            }
            (msg::USERAUTH_GSSAPI_RESPONSE, Method::Gssapi { user }) => AuthEvent::GssapiResponse {
                mechanism: r.string()?.to_vec(),
                mic_data: mic_data(conn, user),
            },
            (msg::USERAUTH_GSSAPI_TOKEN, Method::Gssapi { user }) => AuthEvent::GssapiToken {
                token: r.string()?.to_vec(),
                mic_data: mic_data(conn, user),
            },
            (msg::USERAUTH_GSSAPI_ERROR, Method::Gssapi { .. }) => {
                AuthEvent::GssapiError(GssapiError::Status {
                    major_status: r.u32()?,
                    minor_status: r.u32()?,
                    message: utf8(r.string()?),
                })
            }
            (msg::USERAUTH_GSSAPI_ERRTOK, Method::Gssapi { .. }) => {
                AuthEvent::GssapiError(GssapiError::ErrorToken(r.string()?.to_vec()))
            }
            _ => return Ok(()),
        };
        self.emit(event)
    }

    /// Ends what's pending, as when the session ends.
    pub(crate) fn close(&mut self) {
        self.waiter = None;
        self.queued = None;
    }
}

fn utf8(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// RFC 4252 §7: the session identifier, then the request.
fn signed_data(conn: &Connection, request: &[u8]) -> Vec<u8> {
    let mut signed = Vec::new();
    signed.put_string(conn.transport.session_id());
    signed.put_bytes(request);
    signed
}

/// RFC 4462 §3.5: what the MIC covers.
fn mic_data(conn: &Connection, user: &str) -> Vec<u8> {
    let mut data = Vec::new();
    data.put_string(conn.transport.session_id());
    data.put_u8(msg::USERAUTH_REQUEST);
    data.put_string(user);
    data.put_string("ssh-connection");
    data.put_string("gssapi-with-mic");
    data
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::Transport;
    use crate::{Limits, Preferred};

    #[test]
    fn unread_events_past_the_cap_end_the_session() {
        let transport = Transport::new(
            b"SSH-2.0-x".to_vec(),
            Preferred::DEFAULT,
            Limits::default(),
            None,
        )
        .unwrap();
        let (conn, _drained) = Connection::new(transport, 1 << 20, 1 << 15, 1);
        let mut auth = ClientAuth::new();
        auth.method = Method::Keyboard;
        let mut info = vec![msg::USERAUTH_INFO_REQUEST];
        for _ in 0..3 {
            info.put_string("");
        }
        let prompts = rand::random_range(0..4);
        info.put_u32(prompts);
        for _ in 0..prompts {
            info.put_string("?");
            info.put_bool(rand::random());
        }
        for _ in 0..MAX_EVENTS {
            auth.message(&conn, &info).unwrap();
        }
        // Dropped, the verdict would leave the caller waiting for good.
        assert!(auth.message(&conn, &[msg::USERAUTH_SUCCESS]).is_err());
    }
}
