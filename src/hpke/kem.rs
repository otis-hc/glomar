//! HPKE's KEMs: DHKEM (RFC 9180 §4.1), and ML-KEM and its hybrids
//! (draft-ietf-hpke-pq-05 §3, §4), which are tachyon's KEMs as they are.

use super::key_schedule::{into_prk, labeled_expand, labeled_extract};
use super::{Bytes, EncapsulatedKey, Kem, MAX_NH, PrivateKey, PublicKey};
use crate::encoding::{AsBigEndian as _, EcPrivateKeyBin};
use crate::error::Unspecified;
use crate::hkdf::{self, KeyType as _};
use crate::kem::{self as pq, Ciphertext, DecapsulationKey, EncapsulationKey};
use crate::{agreement, rand};

/// The KEM's shared secret: `Nsecret` bytes.
pub(super) type SharedSecret = Bytes<MAX_NH>;

/// How a [`Kem`] runs.
enum Scheme {
    Dh(&'static DhKem),
    /// The private key is the KEM's seed, the public key its encapsulation
    /// key, `enc` its ciphertext.
    Pq(&'static pq::Algorithm),
}

impl Kem {
    /// The IANA HPKE KEM identifier.
    #[must_use]
    pub const fn id(self) -> u16 {
        match self {
            Self::DhKemP256 => 0x0010,
            Self::DhKemP384 => 0x0011,
            Self::DhKemP521 => 0x0012,
            Self::DhKemX25519 => 0x0020,
            Self::DhKemX448 => 0x0021,
            Self::MlKem512 => 0x0040,
            Self::MlKem768 => 0x0041,
            Self::MlKem1024 => 0x0042,
            Self::MlKem768P256 => 0x0050,
            Self::MlKem1024P384 => 0x0051,
            Self::MlKem768X25519 => 0x647a,
        }
    }

    const fn scheme(self) -> Scheme {
        match self {
            Self::DhKemP256 => Scheme::Dh(&DHKEM_P256),
            Self::DhKemP384 => Scheme::Dh(&DHKEM_P384),
            Self::DhKemP521 => Scheme::Dh(&DHKEM_P521),
            Self::DhKemX25519 => Scheme::Dh(&DHKEM_X25519),
            Self::DhKemX448 => Scheme::Dh(&DHKEM_X448),
            Self::MlKem512 => Scheme::Pq(&pq::ML_KEM_512),
            Self::MlKem768 => Scheme::Pq(&pq::ML_KEM_768),
            Self::MlKem1024 => Scheme::Pq(&pq::ML_KEM_1024),
            Self::MlKem768P256 => Scheme::Pq(&pq::ML_KEM_768_P256),
            Self::MlKem1024P384 => Scheme::Pq(&pq::ML_KEM_1024_P384),
            Self::MlKem768X25519 => Scheme::Pq(&pq::X_WING),
        }
    }

    pub(super) fn generate_key_pair(self) -> Result<(PublicKey, PrivateKey), Unspecified> {
        match self.scheme() {
            Scheme::Dh(kem) => kem.generate_key_pair(),
            Scheme::Pq(alg) => {
                let key = DecapsulationKey::generate(alg)?;
                let public_key = key.encapsulation_key()?.key_bytes()?;
                Ok((
                    PublicKey(Bytes::from_slice(public_key.as_ref())?),
                    PrivateKey(Bytes::from_slice(key.seed_bytes()?.as_ref())?),
                ))
            }
        }
    }

    pub(super) fn encap(
        self,
        recipient: &[u8],
    ) -> Result<(SharedSecret, EncapsulatedKey), Unspecified> {
        match self.scheme() {
            Scheme::Dh(kem) => kem.encap(recipient),
            Scheme::Pq(alg) => {
                let (enc, shared_secret) = EncapsulationKey::new(alg, recipient)?.encapsulate()?;
                Ok((
                    Bytes::from_slice(shared_secret.as_ref())?,
                    EncapsulatedKey(Bytes::from_slice(enc.as_ref())?),
                ))
            }
        }
    }

    pub(super) fn decap(self, enc: &[u8], recipient: &[u8]) -> Result<SharedSecret, Unspecified> {
        match self.scheme() {
            Scheme::Dh(kem) => kem.decap(enc, recipient),
            Scheme::Pq(alg) => {
                let shared_secret = DecapsulationKey::from_seed(alg, recipient)?
                    .decapsulate(Ciphertext::from(enc))?;
                Bytes::from_slice(shared_secret.as_ref())
            }
        }
    }
}

/// DHKEM (RFC 9180 §4.1). Its shared secret is as long as its KDF's hash,
/// and keys are serialized as tachyon's agreement module takes them.
struct DhKem {
    id: u16,
    alg: &'static agreement::Algorithm,
    kdf: hkdf::Algorithm,
    /// For X25519 and X448 a private key is any random string of this
    /// length (RFC 7748 §5); ECDH scalars are drawn by tachyon.
    random_private_key_len: Option<usize>,
}

static DHKEM_P256: DhKem = DhKem {
    id: Kem::DhKemP256.id(),
    alg: &agreement::ECDH_P256,
    kdf: hkdf::HKDF_SHA256,
    random_private_key_len: None,
};

static DHKEM_P384: DhKem = DhKem {
    id: Kem::DhKemP384.id(),
    alg: &agreement::ECDH_P384,
    kdf: hkdf::HKDF_SHA384,
    random_private_key_len: None,
};

static DHKEM_P521: DhKem = DhKem {
    id: Kem::DhKemP521.id(),
    alg: &agreement::ECDH_P521,
    kdf: hkdf::HKDF_SHA512,
    random_private_key_len: None,
};

static DHKEM_X25519: DhKem = DhKem {
    id: Kem::DhKemX25519.id(),
    alg: &agreement::X25519,
    kdf: hkdf::HKDF_SHA256,
    random_private_key_len: Some(32),
};

static DHKEM_X448: DhKem = DhKem {
    id: Kem::DhKemX448.id(),
    alg: &agreement::X448,
    kdf: hkdf::HKDF_SHA512,
    random_private_key_len: Some(56),
};

impl DhKem {
    fn generate_key_pair(&self) -> Result<(PublicKey, PrivateKey), Unspecified> {
        let private_key = if let Some(len) = self.random_private_key_len {
            let mut bytes = Bytes::zeroed(len)?;
            rand::fill(bytes.as_mut())?;
            bytes
        } else {
            let key = agreement::PrivateKey::generate(self.alg)?;
            let bytes: EcPrivateKeyBin<'_> = key.as_be_bytes()?;
            Bytes::from_slice(bytes.as_ref())?
        };
        let public_key = agreement::PrivateKey::from_private_key(self.alg, private_key.as_ref())?
            .compute_public_key()?;
        Ok((
            PublicKey(Bytes::from_slice(public_key.as_ref())?),
            PrivateKey(private_key),
        ))
    }

    fn encap(&self, recipient: &[u8]) -> Result<(SharedSecret, EncapsulatedKey), Unspecified> {
        let ephemeral = agreement::PrivateKey::generate(self.alg)?;
        let enc = ephemeral.compute_public_key()?;
        let shared_secret = self.agree(&ephemeral, recipient, [enc.as_ref(), recipient])?;
        Ok((
            shared_secret,
            EncapsulatedKey(Bytes::from_slice(enc.as_ref())?),
        ))
    }

    fn decap(&self, enc: &[u8], recipient: &[u8]) -> Result<SharedSecret, Unspecified> {
        let recipient = agreement::PrivateKey::from_private_key(self.alg, recipient)?;
        let recipient_public = recipient.compute_public_key()?;
        self.agree(&recipient, enc, [enc, recipient_public.as_ref()])
    }

    /// `ExtractAndExpand(DH(private_key, peer), kem_context)`, `kem_context`
    /// being the concatenation of its parts. tachyon rejects peer points off
    /// the curve and all-zero X25519 and X448 secrets (RFC 9180 §7.1.4).
    fn agree(
        &self,
        private_key: &agreement::PrivateKey,
        peer: &[u8],
        kem_context: [&[u8]; 2],
    ) -> Result<SharedSecret, Unspecified> {
        let [id0, id1] = self.id.to_be_bytes();
        let suite_id = [b'K', b'E', b'M', id0, id1];
        let peer = agreement::UnparsedPublicKey::new(self.alg, peer);
        agreement::agree(private_key, peer, Unspecified, |dh| {
            let eae_prk = into_prk(
                self.kdf,
                labeled_extract(self.kdf, &[], &suite_id, b"eae_prk", dh),
            );
            let mut shared_secret = SharedSecret::zeroed(self.kdf.len())?;
            let [enc, recipient] = kem_context;
            labeled_expand(
                &eae_prk,
                &suite_id,
                b"shared_secret",
                [enc, recipient, &[]],
                shared_secret.as_mut(),
            )?;
            Ok(shared_secret)
        })
    }
}
