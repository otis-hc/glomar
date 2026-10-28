use std::fmt;

use rustls::crypto::{ActiveKeyExchange, GetRandomFailed, SharedSecret, SupportedKxGroup};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error, NamedGroup, PeerMisbehaved};
use tachyon_crypto::agreement;
use tachyon_crypto::rand::SystemRandom;

/// Ephemeral X25519 (RFC 7748).
pub static X25519: &dyn SupportedKxGroup = &KxGroup {
    name: NamedGroup::X25519,
    alg: &agreement::X25519,
    peer_key_shape_ok: |key| key.len() == 32,
};

/// Ephemeral X448 (RFC 7748).
pub static X448: &dyn SupportedKxGroup = &KxGroup {
    name: NamedGroup::X448,
    alg: &agreement::X448,
    peer_key_shape_ok: |key| key.len() == 56,
};

/// Ephemeral ECDH on P-256.
pub static SECP256R1: &dyn SupportedKxGroup = &KxGroup {
    name: NamedGroup::secp256r1,
    alg: &agreement::ECDH_P256,
    peer_key_shape_ok: uncompressed_point,
};

/// Ephemeral ECDH on P-384.
pub static SECP384R1: &dyn SupportedKxGroup = &KxGroup {
    name: NamedGroup::secp384r1,
    alg: &agreement::ECDH_P384,
    peer_key_shape_ok: uncompressed_point,
};

/// Ephemeral ECDH on P-521.
pub static SECP521R1: &dyn SupportedKxGroup = &KxGroup {
    name: NamedGroup::secp521r1,
    alg: &agreement::ECDH_P521,
    peer_key_shape_ok: uncompressed_point,
};

/// TLS 1.3 allows only the uncompressed form (RFC 8446 section 4.2.8.2);
/// the curve check is tachyon's.
fn uncompressed_point(key: &[u8]) -> bool {
    key.first() == Some(&0x04)
}

#[derive(Clone, Copy)]
struct KxGroup {
    name: NamedGroup,
    alg: &'static agreement::Algorithm,
    peer_key_shape_ok: fn(&[u8]) -> bool,
}

impl fmt::Debug for KxGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.name.fmt(f)
    }
}

impl SupportedKxGroup for KxGroup {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let priv_key = agreement::EphemeralPrivateKey::generate(self.alg, &SystemRandom::new())
            .map_err(|_| GetRandomFailed)?;
        let pub_key = priv_key.compute_public_key().map_err(|_| GetRandomFailed)?;
        Ok(Box::new(KeyExchange {
            group: *self,
            priv_key,
            pub_key,
        }))
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        self.name
    }
}

struct KeyExchange {
    group: KxGroup,
    priv_key: agreement::EphemeralPrivateKey,
    pub_key: agreement::PublicKey,
}

impl ActiveKeyExchange for KeyExchange {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        if !(self.group.peer_key_shape_ok)(peer) {
            return Err(PeerMisbehaved::InvalidKeyShare.into());
        }
        let peer = agreement::UnparsedPublicKey::new(self.group.alg, peer);
        agreement::agree_ephemeral(self.priv_key, &peer, |secret| SharedSecret::from(secret))
            .map_err(|_| PeerMisbehaved::InvalidKeyShare.into())
    }

    fn pub_key(&self) -> &[u8] {
        self.pub_key.as_ref()
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        self.group.name
    }
}
