use std::fmt;

use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};

use crate::{kx, mlkem};

/// X25519 with ML-KEM-768 (RFC 10024).
pub static X25519MLKEM768: &dyn SupportedKxGroup = &Hybrid {
    name: NamedGroup::X25519MLKEM768,
    classical: &kx::X25519_GROUP,
    post_quantum: mlkem::MLKEM768,
    post_quantum_first: true,
};

/// P-256 with ML-KEM-768 (RFC 10024).
pub static SECP256R1MLKEM768: &dyn SupportedKxGroup = &Hybrid {
    name: NamedGroup::secp256r1MLKEM768,
    classical: &kx::SECP256R1_GROUP,
    post_quantum: mlkem::MLKEM768,
    post_quantum_first: false,
};

/// P-384 with ML-KEM-1024 (RFC 10024).
pub static SECP384R1MLKEM1024: &dyn SupportedKxGroup = &Hybrid {
    name: NamedGroup::secp384r1MLKEM1024,
    classical: &kx::SECP384R1_GROUP,
    post_quantum: mlkem::MLKEM1024,
    post_quantum_first: false,
};

/// P-256 with ML-KEM-512 (draft-rosomakho-tls-ecdhe-mlkem512).
pub static SECP256R1MLKEM512: &dyn SupportedKxGroup = &Hybrid {
    name: NamedGroup::Unknown(0x11e9),
    classical: &kx::SECP256R1_GROUP,
    post_quantum: mlkem::MLKEM512,
    post_quantum_first: false,
};

/// ML-KEM-512 with X25519 (draft-rosomakho-tls-ecdhe-mlkem512).
pub static MLKEM512X25519: &dyn SupportedKxGroup = &Hybrid {
    name: NamedGroup::Unknown(0x11ea),
    classical: &kx::X25519_GROUP,
    post_quantum: mlkem::MLKEM512,
    post_quantum_first: true,
};

/// ML-KEM-1024 with X448 (draft-preussmattsson-tls-mlkem1024-x448).
pub static MLKEM1024X448: &dyn SupportedKxGroup = &Hybrid {
    name: NamedGroup::Unknown(0x11ef),
    classical: &kx::X448_GROUP,
    post_quantum: mlkem::MLKEM1024,
    post_quantum_first: true,
};

/// SM2's curve with ML-KEM-768 (draft-yang-tls-hybrid-sm2-mlkem).
pub static CURVESM2MLKEM768: &dyn SupportedKxGroup = &Hybrid {
    name: NamedGroup::Unknown(0x11ee),
    classical: &kx::CURVESM2_GROUP,
    post_quantum: mlkem::MLKEM768,
    post_quantum_first: false,
};

/// Shares and secrets are the two components' concatenated in the same
/// order (draft-ietf-tls-hybrid-design section 3.2); each component checks
/// its own part.
#[derive(Clone, Copy)]
struct Hybrid {
    name: NamedGroup,
    classical: &'static kx::KxGroup,
    post_quantum: &'static dyn SupportedKxGroup,
    post_quantum_first: bool,
}

impl Hybrid {
    /// A peer's share, as `(classical, post_quantum)`.
    fn split<'a>(&self, share: &'a [u8]) -> Result<(&'a [u8], &'a [u8]), Error> {
        let split = if self.post_quantum_first {
            share
                .len()
                .checked_sub(self.classical.share_len())
                .and_then(|mid| share.split_at_checked(mid))
                .map(|(post_quantum, classical)| (classical, post_quantum))
        } else {
            share.split_at_checked(self.classical.share_len())
        };
        split.ok_or_else(|| PeerMisbehaved::InvalidKeyShare.into())
    }

    fn concat(&self, classical: &[u8], post_quantum: &[u8]) -> Vec<u8> {
        if self.post_quantum_first {
            [post_quantum, classical].concat()
        } else {
            [classical, post_quantum].concat()
        }
    }
}

impl fmt::Debug for Hybrid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.name.fmt(f)
    }
}

impl SupportedKxGroup for Hybrid {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let classical = self.classical.start()?;
        let post_quantum = self.post_quantum.start()?;
        let pub_key = self.concat(classical.pub_key(), post_quantum.pub_key());
        Ok(Box::new(KeyExchange {
            group: *self,
            classical,
            post_quantum,
            pub_key,
        }))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let (classical, post_quantum) = self.split(client_share)?;
        let classical = self.classical.start_and_complete(classical)?;
        let post_quantum = self.post_quantum.start_and_complete(post_quantum)?;
        Ok(CompletedKeyExchange {
            group: self.name,
            pub_key: self.concat(&classical.pub_key, &post_quantum.pub_key),
            secret: SharedSecret::from(self.concat(
                classical.secret.secret_bytes(),
                post_quantum.secret.secret_bytes(),
            )),
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        self.name
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct KeyExchange {
    group: Hybrid,
    classical: Box<dyn ActiveKeyExchange>,
    post_quantum: Box<dyn ActiveKeyExchange>,
    pub_key: Vec<u8>,
}

impl ActiveKeyExchange for KeyExchange {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        let (classical, post_quantum) = self.group.split(peer)?;
        let classical = self.classical.complete(classical)?;
        let post_quantum = self.post_quantum.complete(post_quantum)?;
        Ok(SharedSecret::from(self.group.concat(
            classical.secret_bytes(),
            post_quantum.secret_bytes(),
        )))
    }

    /// Lets rustls also offer the classical group, sharing this key.
    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((self.classical.group(), self.classical.pub_key()))
    }

    fn complete_hybrid_component(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        self.classical.complete(peer)
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_key
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        self.group.name
    }
}

#[cfg(test)]
mod tests {
    use rustls::{Error, PeerMisbehaved};

    type Result = std::result::Result<(), Box<dyn std::error::Error>>;

    fn is_invalid_share<T>(result: &std::result::Result<T, Error>) -> bool {
        matches!(
            result,
            Err(Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))
        )
    }

    /// Shorter or longer by a random amount.
    fn resized(share: &[u8]) -> Vec<u8> {
        let mut share = share.to_vec();
        if rand::random() {
            share.truncate(rand::random_range(0..share.len()));
        } else {
            share.extend((0..rand::random_range(1..64)).map(|_| rand::random::<u8>()));
        }
        share
    }

    #[test]
    fn rejects_malformed_shares() -> Result {
        for group in [
            super::X25519MLKEM768,
            super::SECP256R1MLKEM768,
            super::SECP384R1MLKEM1024,
            super::SECP256R1MLKEM512,
            super::MLKEM512X25519,
            super::MLKEM1024X448,
            super::CURVESM2MLKEM768,
        ] {
            let client = group.start()?;
            let share = client.pub_key().to_vec();
            let server_share = group.start_and_complete(&share)?.pub_key;
            assert!(
                is_invalid_share(&group.start_and_complete(&resized(&share))),
                "{group:?}"
            );
            assert!(
                is_invalid_share(&client.complete(&resized(&server_share))),
                "{group:?}"
            );

            // The first coefficient of the encapsulation key becomes
            // 0xfff, past q (FIPS 203 §7.2).
            let client = group.start()?;
            let (_, classical) = client.hybrid_component().ok_or("not a hybrid")?;
            let mut share = client.pub_key().to_vec();
            let ek = if share.starts_with(classical) {
                classical.len()
            } else {
                0
            };
            *share.get_mut(ek).ok_or("short share")? = 0xff;
            *share.get_mut(ek + 1).ok_or("short share")? |= 0x0f;
            assert!(
                is_invalid_share(&group.start_and_complete(&share)),
                "{group:?}"
            );
        }
        Ok(())
    }
}
