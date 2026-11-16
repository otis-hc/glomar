//! HPKE's KEMs: DHKEM (RFC 9180 §4.1), and ML-KEM and its hybrids
//! (draft-ietf-hpke-pq-05 §3, §4), which are glomar's KEMs as they are.

use super::key_schedule::{into_prk, labeled_expand, labeled_extract};
use super::{Bytes, EncapsulatedKey, Kem, MAX_ENC_LEN, MAX_NH, PrivateKey, PublicKey};
use crate::agreement::{self, ParsedPublicKeyFormat};
use crate::error::Unspecified;
use crate::hkdf::{self, KeyType as _};
use crate::kem::{self as pq, Ciphertext, DecapsulationKey, EncapsulationKey};
use crate::weierstrass::MAX_POINT_LEN;

/// The KEM's shared secret: `Nsecret` bytes.
pub(super) type SharedSecret = Bytes<MAX_NH>;

/// How a [`Kem`] runs.
enum Scheme {
    Dh(DhKem),
    /// The private key is the KEM's seed, the public key its encapsulation
    /// key, `enc` its ciphertext.
    Pq(&'static pq::Algorithm),
}

impl Kem {
    /// The largest public key and `enc`.
    pub(super) const fn max_lens() -> (usize, usize) {
        let (mut ek, mut ct) = (MAX_POINT_LEN, MAX_POINT_LEN);
        let mut rest: &[Self] = &Self::ALL;
        while let [kem, more @ ..] = rest {
            if let Scheme::Pq(alg) = kem.scheme() {
                if alg.ek_len() > ek {
                    ek = alg.ek_len();
                }
                if alg.ct_len() > ct {
                    ct = alg.ct_len();
                }
            }
            rest = more;
        }
        (ek, ct)
    }

    const fn scheme(self) -> Scheme {
        let (alg, kdf) = match self {
            Self::DhKemP256 => (&agreement::ECDH_P256, hkdf::HKDF_SHA256),
            Self::DhKemP384 => (&agreement::ECDH_P384, hkdf::HKDF_SHA384),
            Self::DhKemP521 => (&agreement::ECDH_P521, hkdf::HKDF_SHA512),
            Self::DhKemSecp256k1 => (&agreement::ECDH_P256K1, hkdf::HKDF_SHA256),
            Self::DhKemX25519 => (&agreement::X25519, hkdf::HKDF_SHA256),
            Self::DhKemX448 => (&agreement::X448, hkdf::HKDF_SHA512),
            Self::MlKem512 => return Scheme::Pq(&pq::ML_KEM_512),
            Self::MlKem768 => return Scheme::Pq(&pq::ML_KEM_768),
            Self::MlKem1024 => return Scheme::Pq(&pq::ML_KEM_1024),
            Self::MlKem768P256 => return Scheme::Pq(&pq::ML_KEM_768_P256),
            Self::MlKem1024P384 => return Scheme::Pq(&pq::ML_KEM_1024_P384),
            Self::MlKem768X25519 => return Scheme::Pq(&pq::X_WING),
        };
        Scheme::Dh(DhKem {
            kem: self,
            alg,
            kdf,
        })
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
                let mut enc = [0; MAX_ENC_LEN];
                let enc = enc.get_mut(..alg.ct_len()).ok_or(Unspecified)?;
                let shared_secret = EncapsulationKey::new(alg, recipient)?.encapsulate_to(enc)?;
                Ok((
                    Bytes::from_slice(shared_secret.as_ref())?,
                    EncapsulatedKey(Bytes::from_slice(enc)?),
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
/// and keys are serialized as glomar's agreement module takes them.
struct DhKem {
    kem: Kem,
    alg: &'static agreement::Algorithm,
    kdf: hkdf::Algorithm,
}

impl DhKem {
    fn generate_key_pair(&self) -> Result<(PublicKey, PrivateKey), Unspecified> {
        let key = agreement::PrivateKey::generate(self.alg)?;
        let public_key = key.compute_public_key()?;
        Ok((
            PublicKey(Bytes::from_slice(public_key.as_ref())?),
            PrivateKey(Bytes::from_slice(key.bytes())?),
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
    /// being the concatenation of its parts. glomar rejects peer points off
    /// the curve and all-zero X25519 and X448 secrets (RFC 9180 §7.1.4).
    ///
    /// `peer` must be in `SerializePublicKey`'s form: it enters
    /// `kem_context` as given, so another encoding of the same point would
    /// change the secret.
    fn agree(
        &self,
        private_key: &agreement::PrivateKey,
        peer: &[u8],
        kem_context: [&[u8]; 2],
    ) -> Result<SharedSecret, Unspecified> {
        let [id0, id1] = self.kem.id().to_be_bytes();
        let suite_id = [b'K', b'E', b'M', id0, id1];
        let peer =
            agreement::ParsedPublicKey::try_from(agreement::UnparsedPublicKey::new(self.alg, peer))
                .map_err(|_| Unspecified)?;
        if !matches!(
            peer.format(),
            ParsedPublicKeyFormat::Uncompressed | ParsedPublicKeyFormat::Raw
        ) {
            return Err(Unspecified);
        }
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
