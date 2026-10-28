//! HPKE's KEMs: DHKEM (RFC 9180 §4.1), and ML-KEM and its hybrids
//! (draft-ietf-hpke-pq-05 §3, §4), which are tachyon's KEMs as they are.

use rustls::Error;
use rustls::crypto::GetRandomFailed;
use rustls::crypto::hpke::{HpkePrivateKey, HpkePublicKey};
use tachyon_crypto::encoding::{AsBigEndian as _, EcPrivateKeyBin};
use tachyon_crypto::hkdf::{self, KeyType as _};
use tachyon_crypto::kem::{self as tachyon_kem, Ciphertext, DecapsulationKey, EncapsulationKey};
use tachyon_crypto::{agreement, rand};
use zeroize::Zeroizing;

use super::Kem;
use super::key_schedule::{invalid_key, labeled_expand, labeled_ikm};

/// How a [`Kem`] runs.
enum Scheme {
    Dh(&'static DhKem),
    /// The private key is the KEM's seed, the public key its encapsulation
    /// key, `enc` its ciphertext.
    Pq(&'static tachyon_kem::Algorithm),
}

impl Kem {
    /// The IANA HPKE KEM identifier.
    pub(super) const fn id(self) -> u16 {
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
            Self::MlKem512 => Scheme::Pq(&tachyon_kem::ML_KEM_512),
            Self::MlKem768 => Scheme::Pq(&tachyon_kem::ML_KEM_768),
            Self::MlKem1024 => Scheme::Pq(&tachyon_kem::ML_KEM_1024),
            Self::MlKem768P256 => Scheme::Pq(&tachyon_kem::ML_KEM_768_P256),
            Self::MlKem1024P384 => Scheme::Pq(&tachyon_kem::ML_KEM_1024_P384),
            Self::MlKem768X25519 => Scheme::Pq(&tachyon_kem::X_WING),
        }
    }

    pub(super) fn generate_key_pair(self) -> Result<(HpkePublicKey, HpkePrivateKey), Error> {
        match self.scheme() {
            Scheme::Dh(kem) => kem.generate_key_pair(),
            Scheme::Pq(alg) => {
                let key = DecapsulationKey::generate(alg).map_err(|_| GetRandomFailed)?;
                let seed = key.seed_bytes().map_err(|_| invalid_key())?;
                let public_key = key
                    .encapsulation_key()
                    .and_then(|key| key.key_bytes())
                    .map_err(|_| invalid_key())?;
                Ok((
                    HpkePublicKey(public_key.as_ref().to_vec()),
                    HpkePrivateKey::from(seed.as_ref().to_vec()),
                ))
            }
        }
    }

    /// Returns the shared secret and `enc`.
    pub(super) fn encap(self, recipient: &[u8]) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), Error> {
        match self.scheme() {
            Scheme::Dh(kem) => kem.encap(recipient),
            Scheme::Pq(alg) => {
                let key = EncapsulationKey::new(alg, recipient).map_err(|_| invalid_key())?;
                let (enc, shared_secret) = key.encapsulate().map_err(|_| GetRandomFailed)?;
                Ok((
                    Zeroizing::new(shared_secret.as_ref().to_vec()),
                    enc.as_ref().to_vec(),
                ))
            }
        }
    }

    pub(super) fn decap(self, enc: &[u8], recipient: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        match self.scheme() {
            Scheme::Dh(kem) => kem.decap(enc, recipient),
            Scheme::Pq(alg) => {
                let key = DecapsulationKey::from_seed(alg, recipient).map_err(|_| invalid_key())?;
                let shared_secret = key
                    .decapsulate(Ciphertext::from(enc))
                    .map_err(|_| invalid_key())?;
                Ok(Zeroizing::new(shared_secret.as_ref().to_vec()))
            }
        }
    }
}

/// DHKEM (RFC 9180 section 4.1). Its shared secret is as long as its KDF's
/// hash, and keys are serialized as tachyon's agreement module takes them.
struct DhKem {
    id: u16,
    alg: &'static agreement::Algorithm,
    kdf: &'static hkdf::Algorithm,
    /// For X25519 and X448 a private key is any random string of this
    /// length (RFC 7748 section 5); ECDH scalars are drawn by tachyon.
    random_private_key_len: Option<usize>,
}

static DHKEM_P256: DhKem = DhKem {
    id: Kem::DhKemP256.id(),
    alg: &agreement::ECDH_P256,
    kdf: &hkdf::HKDF_SHA256,
    random_private_key_len: None,
};

static DHKEM_P384: DhKem = DhKem {
    id: Kem::DhKemP384.id(),
    alg: &agreement::ECDH_P384,
    kdf: &hkdf::HKDF_SHA384,
    random_private_key_len: None,
};

static DHKEM_P521: DhKem = DhKem {
    id: Kem::DhKemP521.id(),
    alg: &agreement::ECDH_P521,
    kdf: &hkdf::HKDF_SHA512,
    random_private_key_len: None,
};

static DHKEM_X25519: DhKem = DhKem {
    id: Kem::DhKemX25519.id(),
    alg: &agreement::X25519,
    kdf: &hkdf::HKDF_SHA256,
    random_private_key_len: Some(32),
};

static DHKEM_X448: DhKem = DhKem {
    id: Kem::DhKemX448.id(),
    alg: &agreement::X448,
    kdf: &hkdf::HKDF_SHA512,
    random_private_key_len: Some(56),
};

impl DhKem {
    fn generate_key_pair(&self) -> Result<(HpkePublicKey, HpkePrivateKey), Error> {
        let private_key = if let Some(len) = self.random_private_key_len {
            let mut bytes = Zeroizing::new(vec![0; len]);
            rand::fill(&mut bytes).map_err(|_| GetRandomFailed)?;
            bytes
        } else {
            let key = agreement::PrivateKey::generate(self.alg).map_err(|_| GetRandomFailed)?;
            let bytes: EcPrivateKeyBin<'_> = key.as_be_bytes().map_err(|_| invalid_key())?;
            Zeroizing::new(bytes.as_ref().to_vec())
        };
        let public_key = agreement::PrivateKey::from_private_key(self.alg, &private_key)
            .ok()
            .and_then(|key| key.compute_public_key().ok())
            .ok_or_else(invalid_key)?;
        Ok((
            HpkePublicKey(public_key.as_ref().to_vec()),
            HpkePrivateKey::from(private_key.to_vec()),
        ))
    }

    /// Returns the shared secret and `enc`.
    fn encap(&self, recipient: &[u8]) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), Error> {
        let ephemeral = agreement::PrivateKey::generate(self.alg).map_err(|_| GetRandomFailed)?;
        let enc = ephemeral
            .compute_public_key()
            .map_err(|_| invalid_key())?
            .as_ref()
            .to_vec();
        let kem_context = [&enc[..], recipient].concat();
        let shared_secret = self.agree(&ephemeral, recipient, &kem_context)?;
        Ok((shared_secret, enc))
    }

    fn decap(&self, enc: &[u8], recipient: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        let recipient = agreement::PrivateKey::from_private_key(self.alg, recipient)
            .map_err(|_| invalid_key())?;
        let recipient_public = recipient.compute_public_key().map_err(|_| invalid_key())?;
        let kem_context = [enc, recipient_public.as_ref()].concat();
        self.agree(&recipient, enc, &kem_context)
    }

    /// `ExtractAndExpand(DH(private_key, peer), kem_context)`. tachyon rejects
    /// peer points off the curve and all-zero X25519 and X448 secrets
    /// (RFC 9180 section 7.1.4).
    fn agree(
        &self,
        private_key: &agreement::PrivateKey,
        peer: &[u8],
        kem_context: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let suite_id = [&b"KEM"[..], &self.id.to_be_bytes()].concat();
        let peer = agreement::UnparsedPublicKey::new(self.alg, peer);
        agreement::agree(private_key, peer, invalid_key(), |dh| {
            let eae_prk =
                hkdf::Salt::new(*self.kdf, &[]).extract(&labeled_ikm(&suite_id, b"eae_prk", dh));
            let mut shared_secret = Zeroizing::new(vec![0; self.kdf.len()]);
            labeled_expand(
                &eae_prk,
                &suite_id,
                b"shared_secret",
                kem_context,
                &mut shared_secret,
            )?;
            Ok(shared_secret)
        })
    }
}
