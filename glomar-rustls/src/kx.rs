use std::fmt;

use glomar::agreement;
use glomar::rand::SystemRandom;
use rustls::crypto::{ActiveKeyExchange, GetRandomFailed, SharedSecret, SupportedKxGroup};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};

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

/// Ephemeral ECDH on brainpoolP256r1, TLS 1.3 only (RFC 8734).
pub static BRAINPOOLP256R1TLS13: &dyn SupportedKxGroup = &KxGroup::new(
    NamedGroup::Unknown(0x001f),
    &agreement::ECDH_BRAINPOOLP256R1,
)
.only(ProtocolVersion::TLSv1_3);

/// Ephemeral ECDH on brainpoolP384r1, TLS 1.3 only (RFC 8734).
pub static BRAINPOOLP384R1TLS13: &dyn SupportedKxGroup = &KxGroup::new(
    NamedGroup::Unknown(0x0020),
    &agreement::ECDH_BRAINPOOLP384R1,
)
.only(ProtocolVersion::TLSv1_3);

/// Ephemeral ECDH on brainpoolP512r1, TLS 1.3 only (RFC 8734).
pub static BRAINPOOLP512R1TLS13: &dyn SupportedKxGroup = &KxGroup::new(
    NamedGroup::Unknown(0x0021),
    &agreement::ECDH_BRAINPOOLP512R1,
)
.only(ProtocolVersion::TLSv1_3);

/// Ephemeral ECDH on brainpoolP256r1, TLS 1.2 only (RFC 7027).
pub static BRAINPOOLP256R1: &dyn SupportedKxGroup = &KxGroup::new(
    NamedGroup::Unknown(0x001a),
    &agreement::ECDH_BRAINPOOLP256R1,
)
.only(ProtocolVersion::TLSv1_2);

/// Ephemeral ECDH on brainpoolP384r1, TLS 1.2 only (RFC 7027).
pub static BRAINPOOLP384R1: &dyn SupportedKxGroup = &KxGroup::new(
    NamedGroup::Unknown(0x001b),
    &agreement::ECDH_BRAINPOOLP384R1,
)
.only(ProtocolVersion::TLSv1_2);

/// Ephemeral ECDH on brainpoolP512r1, TLS 1.2 only (RFC 7027).
pub static BRAINPOOLP512R1: &dyn SupportedKxGroup = &KxGroup::new(
    NamedGroup::Unknown(0x001c),
    &agreement::ECDH_BRAINPOOLP512R1,
)
.only(ProtocolVersion::TLSv1_2);

/// Ephemeral ECDH on SM2's curve, TLS 1.3 only (RFC 8998).
pub static CURVESM2: &dyn SupportedKxGroup = &CURVESM2_GROUP;
pub(crate) static CURVESM2_GROUP: KxGroup =
    KxGroup::new(NamedGroup::Unknown(0x0029), &agreement::ECDH_SM2).only(ProtocolVersion::TLSv1_3);

/// Ephemeral ECDH on GOST R 34.10-2012's `id-tc26-gost-3410-2012-256-paramSetA`,
/// TLS 1.3 only (RFC 9367).
pub static GC256A: &dyn SupportedKxGroup =
    &KxGroup::new(NamedGroup::Unknown(0x0022), &agreement::ECDH_GC256A)
        .only(ProtocolVersion::TLSv1_3);

/// Ephemeral ECDH on GOST R 34.10-2012's `id-GostR3410-2001-CryptoPro-A-ParamSet`,
/// TLS 1.3 only (RFC 9367).
pub static GC256B: &dyn SupportedKxGroup =
    &KxGroup::new(NamedGroup::Unknown(0x0023), &agreement::ECDH_GC256B)
        .only(ProtocolVersion::TLSv1_3);

/// Ephemeral ECDH on GOST R 34.10-2012's `id-GostR3410-2001-CryptoPro-B-ParamSet`,
/// TLS 1.3 only (RFC 9367).
pub static GC256C: &dyn SupportedKxGroup =
    &KxGroup::new(NamedGroup::Unknown(0x0024), &agreement::ECDH_GC256C)
        .only(ProtocolVersion::TLSv1_3);

/// Ephemeral ECDH on GOST R 34.10-2012's `id-GostR3410-2001-CryptoPro-C-ParamSet`,
/// TLS 1.3 only (RFC 9367).
pub static GC256D: &dyn SupportedKxGroup =
    &KxGroup::new(NamedGroup::Unknown(0x0025), &agreement::ECDH_GC256D)
        .only(ProtocolVersion::TLSv1_3);

/// Ephemeral ECDH on GOST R 34.10-2012's `id-tc26-gost-3410-12-512-paramSetA`,
/// TLS 1.3 only (RFC 9367).
pub static GC512A: &dyn SupportedKxGroup =
    &KxGroup::new(NamedGroup::Unknown(0x0026), &agreement::ECDH_GC512A)
        .only(ProtocolVersion::TLSv1_3);

/// Ephemeral ECDH on GOST R 34.10-2012's `id-tc26-gost-3410-12-512-paramSetB`,
/// TLS 1.3 only (RFC 9367).
pub static GC512B: &dyn SupportedKxGroup =
    &KxGroup::new(NamedGroup::Unknown(0x0027), &agreement::ECDH_GC512B)
        .only(ProtocolVersion::TLSv1_3);

/// Ephemeral ECDH on GOST R 34.10-2012's `id-tc26-gost-3410-2012-512-paramSetC`,
/// TLS 1.3 only (RFC 9367).
pub static GC512C: &dyn SupportedKxGroup =
    &KxGroup::new(NamedGroup::Unknown(0x0028), &agreement::ECDH_GC512C)
        .only(ProtocolVersion::TLSv1_3);

/// Ephemeral ECDH on secp256k1, TLS 1.2 only: RFC 8422 deprecates it and
/// TLS 1.3 never defined it.
pub static SECP256K1: &dyn SupportedKxGroup =
    &KxGroup::new(NamedGroup::Unknown(0x0016), &agreement::ECDH_P256K1)
        .only(ProtocolVersion::TLSv1_2);

#[derive(Clone, Copy)]
pub(crate) struct KxGroup {
    name: NamedGroup,
    alg: &'static agreement::Algorithm,
    /// The one version whose registry has this code point, if not both.
    only: Option<ProtocolVersion>,
}

impl KxGroup {
    const fn new(name: NamedGroup, alg: &'static agreement::Algorithm) -> Self {
        Self {
            name,
            alg,
            only: None,
        }
    }

    const fn only(self, version: ProtocolVersion) -> Self {
        Self {
            only: Some(version),
            ..self
        }
    }

    /// The length of a key share, ours or the peer's.
    pub(crate) const fn share_len(&self) -> usize {
        self.alg.public_key_len()
    }

    /// A u-coordinate, GOST's `X || Y`, or a point in the uncompressed form,
    /// the only one TLS 1.3 allows (RFC 8446 section 4.2.8.2) and the only
    /// one here of odd length; the curve check is glomar's.
    const fn peer_key_shape_ok(&self, key: &[u8]) -> bool {
        key.len() == self.share_len() && (key.len().is_multiple_of(2) || matches!(key, [0x04, ..]))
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

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        self.only.is_none_or(|only| only == version)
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
