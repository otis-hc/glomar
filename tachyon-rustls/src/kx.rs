use std::fmt;

use rustls::crypto::{ActiveKeyExchange, GetRandomFailed, SharedSecret, SupportedKxGroup};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error, NamedGroup, PeerMisbehaved};
use tachyon_crypto::agreement;
use tachyon_crypto::rand::SystemRandom;

/// Ephemeral X25519 (RFC 7748).
pub static X25519: &dyn SupportedKxGroup = &X25519_GROUP;
pub(crate) static X25519_GROUP: KxGroup = KxGroup::new(NamedGroup::X25519, &agreement::X25519);

/// Ephemeral X448 (RFC 7748).
pub static X448: &dyn SupportedKxGroup = &X448_GROUP;
pub(crate) static X448_GROUP: KxGroup = KxGroup::new(NamedGroup::X448, &agreement::X448);

/// Ephemeral ECDH on P-256.
pub static SECP256R1: &dyn SupportedKxGroup = &SECP256R1_GROUP;
pub(crate) static SECP256R1_GROUP: KxGroup =
    KxGroup::new(NamedGroup::secp256r1, &agreement::ECDH_P256);

/// Ephemeral ECDH on P-384.
pub static SECP384R1: &dyn SupportedKxGroup = &SECP384R1_GROUP;
pub(crate) static SECP384R1_GROUP: KxGroup =
    KxGroup::new(NamedGroup::secp384r1, &agreement::ECDH_P384);

/// Ephemeral ECDH on P-521.
pub static SECP521R1: &dyn SupportedKxGroup =
    &KxGroup::new(NamedGroup::secp521r1, &agreement::ECDH_P521);

#[derive(Clone, Copy)]
pub(crate) struct KxGroup {
    name: NamedGroup,
    alg: &'static agreement::Algorithm,
}

impl KxGroup {
    const fn new(name: NamedGroup, alg: &'static agreement::Algorithm) -> Self {
        Self { name, alg }
    }

    /// The length of a key share, ours or the peer's.
    pub(crate) const fn share_len(&self) -> usize {
        self.alg.public_key_len()
    }

    /// A u-coordinate, or a point in the uncompressed form, the only one
    /// TLS 1.3 allows (RFC 8446 section 4.2.8.2); the curve check is
    /// tachyon's.
    fn peer_key_shape_ok(&self, key: &[u8]) -> bool {
        let u_coordinate = matches!(self.name, NamedGroup::X25519 | NamedGroup::X448);
        key.len() == self.share_len() && (u_coordinate || key.first() == Some(&0x04))
    }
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
        if !self.group.peer_key_shape_ok(peer) {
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
