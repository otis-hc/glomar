//! The server's side of user authentication (RFC 4252), with
//! keyboard-interactive (RFC 4256) and OpenSSH certificates.

use bytes::Bytes;
use glomar::zeroize::Zeroizing;

use super::run::{Flow, State};
use super::{Auth, Handler, PublicKeyOffer, Response, VerifiedPublicKey};
use crate::auth::MethodKind;
use crate::keys::certificate::SUFFIX;
use crate::keys::{Algorithm, Certificate, PrivateKey, PublicKey};
use crate::wire::{Reader, Writer as _};
use crate::{Disconnect, Error, hostkeys, msg};

/// As OpenSSH, the most requests before authentication, counted or not:
/// probes of keys and prompts are free otherwise.
const MAX_AUTH_REQUESTS: usize = 1024;

/// The key a `publickey` request offers: plain or certified.
enum Offered {
    Key(PublicKey),
    Certificate(Box<Certificate>),
}

impl Offered {
    fn public_key(&self) -> &PublicKey {
        match self {
            Self::Key(key) => key,
            Self::Certificate(cert) => cert.public_key(),
        }
    }
}

impl<H: Handler + Send> State<H> {
    fn out_of_attempts(&self) -> bool {
        let max = self.session.config.max_auth_attempts;
        (max != 0 && self.failures >= max) || self.requests >= MAX_AUTH_REQUESTS
    }

    fn refuse(&mut self, reason: Disconnect, description: &str) -> Result<Flow, H::Error> {
        self.conn().transport.disconnect(reason, description, "")?;
        Ok(Flow::Stop)
    }

    pub(super) async fn userauth(&mut self, payload: &[u8]) -> Result<Flow, H::Error> {
        // Checked first: a guess past the limit mustn't be evaluated.
        if self.out_of_attempts() {
            return self.refuse(
                Disconnect::NoMoreAuthMethodsAvailable,
                "too many authentication failures",
            );
        }
        if !core::mem::replace(&mut self.banner_sent, true)
            && let Some(banner) = self.handler.authentication_banner().await?
        {
            let mut p = vec![msg::USERAUTH_BANNER];
            p.put_string(banner);
            p.put_string("");
            self.conn().transport.send(p)?;
        }
        // A new request ends any keyboard-interactive exchange.
        self.keyboard = None;
        self.requests = self.requests.saturating_add(1);
        let mut r = Reader::new(payload.get(1..).unwrap_or_default());
        let user = r.utf8()?.to_owned();
        let service = r.string()?;
        let method = r.utf8()?.to_owned();
        if self.partial_user.as_ref().is_some_and(|u| *u != user) {
            return self.refuse(
                Disconnect::ProtocolError,
                "change of user after partial success",
            );
        }
        let config = self.session.config.clone();
        let offered = |kind| config.methods.contains(&kind);
        let auth = match method.as_str() {
            _ if service != b"ssh-connection" => Auth::reject(),
            "none" if offered(MethodKind::None) => self.handler.auth_none(&user).await?,
            "password" if offered(MethodKind::Password) => {
                let change = r.bool()?;
                let password = Zeroizing::new(r.utf8()?.to_owned());
                if change {
                    Auth::UnsupportedMethod
                } else {
                    self.handler.auth_password(&user, &password).await?
                }
            }
            "publickey" if offered(MethodKind::PublicKey) => {
                match self.publickey(&user, payload, &mut r).await? {
                    Some(auth) => auth,
                    None => return Ok(Flow::Continue),
                }
            }
            "keyboard-interactive" if offered(MethodKind::KeyboardInteractive) => {
                let _language = r.string()?;
                let submethods = r.utf8()?.to_owned();
                let auth = self
                    .handler
                    .auth_keyboard_interactive(&user, &submethods, None)
                    .await?;
                return self.keyboard_verdict(auth, user, submethods).await;
            }
            _ => Auth::UnsupportedMethod,
        };
        // As OpenSSH, only a first request of `none` is a free probe.
        self.auth_verdict(auth, &user, method == "none" && self.requests == 1)
            .await
    }

    /// A `publickey` request's verdict, or `None` after `USERAUTH_PK_OK`.
    async fn publickey(
        &mut self,
        user: &str,
        payload: &[u8],
        r: &mut Reader<'_>,
    ) -> Result<Option<Auth>, H::Error> {
        let config = self.session.config.clone();
        let signed = r.bool()?;
        let name = r.string()?;
        let blob = r.string()?;
        let certified = name.ends_with(SUFFIX.as_bytes());
        let algorithm = core::str::from_utf8(name)
            .ok()
            .and_then(|name| {
                if certified {
                    Algorithm::new_certificate(name).ok()
                } else {
                    Algorithm::new(name).ok()
                }
            })
            // Only algorithms we'd negotiate: no SHA-1 RSA signatures.
            .filter(|a| config.preferred.key.contains(a));
        let offered = if certified {
            // A user's certificate, valid now, its authority's signature
            // checked; the handler decides on the authority.
            Certificate::from_bytes(blob)
                .ok()
                .filter(|c| c.cert_type().is_user() && c.valid_now())
                .map(|c| Offered::Certificate(Box::new(c)))
        } else {
            PublicKey::from_bytes(blob).ok().map(Offered::Key)
        };
        let (Some(algorithm), Some(offered)) = (algorithm, offered) else {
            return Ok(Some(Auth::reject()));
        };
        if algorithm.key_type() != offered.public_key().algorithm() {
            return Ok(Some(Auth::reject()));
        }
        if signed {
            // RFC 4252 §7: the request up to its signature is signed.
            let unsigned = payload
                .get(..payload.len().saturating_sub(r.rest().len()))
                .unwrap_or_default();
            let signature = r.string()?;
            r.finish()?;
            return self
                .verified_publickey(user, unsigned, signature, &offered, algorithm)
                .await
                .map(Some);
        }
        r.finish()?;
        let offer = PublicKeyOffer {
            public_key: offered.public_key(),
            algorithm: &algorithm,
        };
        let auth = self.handler.auth_publickey_offered(user, offer).await?;
        if auth != Auth::Accept {
            return Ok(Some(auth));
        }
        let mut p = vec![msg::USERAUTH_PK_OK];
        p.put_string(name);
        p.put_string(blob);
        self.conn().transport.send(p)?;
        Ok(None)
    }

    async fn verified_publickey(
        &mut self,
        user: &str,
        unsigned: &[u8],
        signature: &[u8],
        offered: &Offered,
        algorithm: Algorithm,
    ) -> Result<Auth, H::Error> {
        let mut signed = Vec::new();
        signed.put_string(self.session.conn.transport.session_id());
        signed.put_bytes(unsigned);
        let key = offered.public_key();
        if key.verify_as(algorithm, &signed, signature).is_err() {
            return Ok(Auth::reject());
        }
        match offered {
            Offered::Key(key) => {
                let verified = VerifiedPublicKey {
                    public_key: key,
                    algorithm: &algorithm,
                };
                self.handler.auth_publickey(user, verified).await
            }
            Offered::Certificate(cert) => self.handler.auth_openssh_certificate(user, cert).await,
        }
    }

    /// `USERAUTH_INFO_RESPONSE`: the answers to the last prompts.
    pub(super) async fn info_response(&mut self, payload: &[u8]) -> Result<Flow, H::Error> {
        let Some((user, submethods, prompts)) = self.keyboard.take() else {
            return Err(Error::Inconsistent.into());
        };
        if self.out_of_attempts() {
            return self.refuse(
                Disconnect::NoMoreAuthMethodsAvailable,
                "too many authentication failures",
            );
        }
        self.requests = self.requests.saturating_add(1);
        let mut r = Reader::new(payload.get(1..).unwrap_or_default());
        let count = usize::try_from(r.u32()?).map_err(|_| Error::Inconsistent)?;
        // RFC 4256 §3.4: one response per prompt.
        if count != prompts {
            return Err(Error::Inconsistent.into());
        }
        let mut responses = Vec::with_capacity(count);
        for _ in 0..count {
            let response = Zeroizing::new(r.string()?.to_vec());
            responses.push(Some(Bytes::from_owner(response)));
        }
        r.finish()?;
        let mut responses = responses.into_iter();
        let auth = self
            .handler
            .auth_keyboard_interactive(&user, &submethods, Some(Response(&mut responses)))
            .await?;
        self.keyboard_verdict(auth, user, submethods).await
    }

    /// Prompts again for [`Auth::Partial`]; otherwise as
    /// [`Self::auth_verdict`].
    async fn keyboard_verdict(
        &mut self,
        auth: Auth,
        user: String,
        submethods: String,
    ) -> Result<Flow, H::Error> {
        let Auth::Partial {
            name,
            instructions,
            prompts,
        } = auth
        else {
            return self.auth_verdict(auth, &user, false).await;
        };
        let mut p = vec![msg::USERAUTH_INFO_REQUEST];
        p.put_string(name.as_bytes());
        p.put_string(instructions.as_bytes());
        p.put_string("");
        p.put_u32(crate::wire::len_u32(prompts.len()));
        for (prompt, echo) in prompts.iter() {
            p.put_string(prompt.as_bytes());
            p.put_bool(*echo);
        }
        self.conn().transport.send(p)?;
        self.keyboard = Some((user, submethods, prompts.len()));
        Ok(Flow::Continue)
    }

    async fn auth_verdict(
        &mut self,
        auth: Auth,
        user: &str,
        probe: bool,
    ) -> Result<Flow, H::Error> {
        let config = self.session.config.clone();
        let (methods, partial) = match auth {
            Auth::Accept => {
                self.authenticated = true;
                self.conn().transport.send(vec![msg::USERAUTH_SUCCESS])?;
                // OpenSSH's host key rotation: announce every host key.
                let body = hostkeys::blobs(config.keys.iter().map(PrivateKey::public_key));
                self.conn()
                    .global_request(hostkeys::ANNOUNCE, &body, None)?;
                self.handler.auth_succeeded(&mut self.session).await?;
                return Ok(Flow::Continue);
            }
            Auth::UnsupportedMethod | Auth::Partial { .. } => (config.methods.clone(), false),
            Auth::Reject {
                proceed_with_methods,
                partial_success,
            } => {
                // As OpenSSH, a factor that passed isn't delayed: the reply
                // says it passed anyway.
                if !partial_success {
                    let delay = match (probe, config.auth_rejection_time_initial) {
                        (true, Some(initial)) if self.failures == 0 => initial,
                        _ => config.auth_rejection_time,
                    };
                    tokio::time::sleep(delay).await;
                }
                (
                    proceed_with_methods.unwrap_or_else(|| config.methods.clone()),
                    partial_success,
                )
            }
        };
        if partial {
            self.partial_user = Some(user.to_owned());
        } else if !probe {
            self.failures = self.failures.saturating_add(1);
        }
        let mut p = vec![msg::USERAUTH_FAILURE];
        let mut names = methods.names();
        names.retain(|&n| n != "none");
        p.put_name_list(&names);
        p.put_bool(partial);
        self.conn().transport.send(p)?;
        Ok(Flow::Continue)
    }
}
