use std::fmt;

use glomar::dhe;
use glomar::rand::SystemRandom;
use rustls::crypto::{ActiveKeyExchange, GetRandomFailed, SharedSecret, SupportedKxGroup};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion, SupportedProtocolVersion};

/// Ephemeral finite-field DH over `ffdhe2048` (RFC 7919).
pub static FFDHE2048: &dyn SupportedKxGroup = &Ffdhe::new(NamedGroup::FFDHE2048, &dhe::FFDHE2048);

/// Ephemeral finite-field DH over `ffdhe3072` (RFC 7919).
pub static FFDHE3072: &dyn SupportedKxGroup = &Ffdhe::new(NamedGroup::FFDHE3072, &dhe::FFDHE3072);

/// Ephemeral finite-field DH over `ffdhe4096` (RFC 7919).
pub static FFDHE4096: &dyn SupportedKxGroup = &Ffdhe::new(NamedGroup::FFDHE4096, &dhe::FFDHE4096);

/// Ephemeral finite-field DH over `ffdhe6144` (RFC 7919).
pub static FFDHE6144: &dyn SupportedKxGroup = &Ffdhe::new(NamedGroup::FFDHE6144, &dhe::FFDHE6144);

/// Ephemeral finite-field DH over `ffdhe8192` (RFC 7919).
pub static FFDHE8192: &dyn SupportedKxGroup = &Ffdhe::new(NamedGroup::FFDHE8192, &dhe::FFDHE8192);

#[derive(Clone, Copy)]
struct Ffdhe {
    name: NamedGroup,
    group: &'static dhe::Group,
}

impl Ffdhe {
    const fn new(name: NamedGroup, group: &'static dhe::Group) -> Self {
        Self { name, group }
    }

    const fn params(self) -> FfdheGroup<'static> {
        FfdheGroup {
            p: self.group.prime(),
            g: &[2],
        }
    }
}

impl fmt::Debug for Ffdhe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.name.fmt(f)
    }
}

impl SupportedKxGroup for Ffdhe {
    /// A fresh exponent per handshake: TLS 1.2's stripped shared secret
    /// leaks timing (Raccoon) only across reuses of one.
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let priv_key = dhe::PrivateKey::generate(self.group, &SystemRandom::new())
            .map_err(|_| GetRandomFailed)?;
        let pub_key = priv_key.compute_public_key().map_err(|_| GetRandomFailed)?;
        Ok(Box::new(KeyExchange {
            group: *self,
            priv_key,
            pub_key,
        }))
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        Some(self.params())
    }

    fn name(&self) -> NamedGroup {
        self.name
    }
}

struct KeyExchange {
    group: Ffdhe,
    priv_key: dhe::PrivateKey,
    pub_key: dhe::PublicKey,
}

impl KeyExchange {
    /// `Z` without its leading zero bytes when `strip`. glomar checks the
    /// peer is in `[2, p - 2]`.
    fn agree(&self, peer: &[u8], strip: bool) -> Result<SharedSecret, Error> {
        self.priv_key
            .agree(peer, |z| {
                let start = if strip {
                    z.iter().position(|&b| b != 0).unwrap_or(z.len())
                } else {
                    0
                };
                SharedSecret::from(z.get(start..).unwrap_or_default())
            })
            .map_err(|_| PeerMisbehaved::InvalidKeyShare.into())
    }
}

impl ActiveKeyExchange for KeyExchange {
    /// RFC 8446 section 4.2.8.1: TLS 1.3 shares are padded to `p`'s length.
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        if peer.len() != self.group.group.len() {
            return Err(PeerMisbehaved::InvalidKeyShare.into());
        }
        self.agree(peer, false)
    }

    /// RFC 5246 section 8.1.2: TLS 1.2 strips `Z`'s leading zeros, and its
    /// `dh_Y` may come without its own.
    fn complete_for_tls_version(
        self: Box<Self>,
        peer: &[u8],
        version: &SupportedProtocolVersion,
    ) -> Result<SharedSecret, Error> {
        if version.version != ProtocolVersion::TLSv1_2 {
            return self.complete(peer);
        }
        self.agree(peer, true)
    }

    fn pub_key(&self) -> &[u8] {
        self.pub_key.as_ref()
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        Some(self.group.params())
    }

    fn group(&self) -> NamedGroup {
        self.group.name
    }
}

#[cfg(test)]
mod tests {
    use rustls::ffdhe_groups;

    /// glomar's primes against rustls's own copy of RFC 7919's.
    #[test]
    fn params_match_rustls() {
        for (ours, theirs) in [
            (super::FFDHE2048, ffdhe_groups::FFDHE2048),
            (super::FFDHE3072, ffdhe_groups::FFDHE3072),
            (super::FFDHE4096, ffdhe_groups::FFDHE4096),
            (super::FFDHE6144, ffdhe_groups::FFDHE6144),
            (super::FFDHE8192, ffdhe_groups::FFDHE8192),
        ] {
            assert_eq!(ours.ffdhe_group(), Some(theirs), "{:?}", ours.name());
        }
    }
}
