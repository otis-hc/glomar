use std::fmt;

use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, GetRandomFailed, SharedSecret, SupportedKxGroup,
};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};
use tachyon_crypto::kem::{self, Ciphertext, DecapsulationKey, EncapsulationKey};

/// Pure ML-KEM-512 (draft-ietf-tls-mlkem).
pub static MLKEM512: &dyn SupportedKxGroup = &MlKem {
    name: NamedGroup::MLKEM512,
    alg: &kem::ML_KEM_512,
};

/// Pure ML-KEM-768 (draft-ietf-tls-mlkem).
pub static MLKEM768: &dyn SupportedKxGroup = &MlKem {
    name: NamedGroup::MLKEM768,
    alg: &kem::ML_KEM_768,
};

/// Pure ML-KEM-1024 (draft-ietf-tls-mlkem).
pub static MLKEM1024: &dyn SupportedKxGroup = &MlKem {
    name: NamedGroup::MLKEM1024,
    alg: &kem::ML_KEM_1024,
};

/// The client's share is the encapsulation key, the server's the ciphertext.
/// tachyon checks the key's moduli (FIPS 203 §7.2) and the ciphertext's length.
struct MlKem {
    name: NamedGroup,
    alg: &'static kem::Algorithm,
}

impl fmt::Debug for MlKem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.name.fmt(f)
    }
}

impl SupportedKxGroup for MlKem {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let decapsulation_key =
            DecapsulationKey::generate(self.alg).map_err(|_| GetRandomFailed)?;
        let pub_key = decapsulation_key
            .encapsulation_key()
            .and_then(|key| key.key_bytes())
            .map_err(|_| GetRandomFailed)?
            .as_ref()
            .to_vec();
        Ok(Box::new(KeyExchange {
            name: self.name,
            decapsulation_key,
            pub_key,
        }))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let (ciphertext, secret) = EncapsulationKey::new(self.alg, client_share)
            .map_err(|_| PeerMisbehaved::InvalidKeyShare)?
            .encapsulate()
            .map_err(|_| GetRandomFailed)?;
        Ok(CompletedKeyExchange {
            group: self.name,
            pub_key: ciphertext.as_ref().to_vec(),
            secret: SharedSecret::from(secret.as_ref()),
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
    name: NamedGroup,
    decapsulation_key: DecapsulationKey,
    pub_key: Vec<u8>,
}

impl ActiveKeyExchange for KeyExchange {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        self.decapsulation_key
            .decapsulate(Ciphertext::from(peer))
            .map(|secret| SharedSecret::from(secret.as_ref()))
            .map_err(|_| PeerMisbehaved::InvalidKeyShare.into())
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_key
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        self.name
    }
}
