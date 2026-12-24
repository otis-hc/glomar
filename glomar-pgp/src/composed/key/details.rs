//! The identities and preferences a primary key certifies.

use super::super::SignedKeyDetails;
use crate::crypto::aead::AeadAlgorithm;
use crate::crypto::hash::HashAlgorithm;
use crate::crypto::sym::SymmetricKeyAlgorithm;
use crate::errors::Result;
use crate::packet::{
    Features, KeyFlags, PacketTrait, SignatureConfig, SignatureType, Subpacket, SubpacketData,
    UserAttribute, UserId,
};
use crate::ser::Serialize;
use crate::types::{self, CompressionAlgorithm, KeyVersion, Password, SigningKey, Timestamp};

/// User IDs, attributes, flags and preferences, before they are signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyDetails {
    primary_user_id: Option<UserId>,
    non_primary_user_ids: Vec<UserId>,
    user_attributes: Vec<UserAttribute>,
    keyflags: KeyFlags,
    features: Features,
    pub(crate) expiration: Option<types::Duration>,
    preferred_symmetric_algorithms: Vec<SymmetricKeyAlgorithm>,
    preferred_hash_algorithms: Vec<HashAlgorithm>,
    preferred_compression_algorithms: Vec<CompressionAlgorithm>,
    preferred_aead_algorithms: Vec<(SymmetricKeyAlgorithm, AeadAlgorithm)>,
}

impl KeyDetails {
    /// The details (glomar: the preferences as iterators, not `SmallVec`s).
    #[must_use]
    #[allow(clippy::too_many_arguments, reason = "rPGP's signature")]
    pub fn new(
        primary_user_id: Option<UserId>,
        user_ids: Vec<UserId>,
        user_attributes: Vec<UserAttribute>,
        keyflags: KeyFlags,
        features: Features,
        preferred_symmetric_algorithms: impl IntoIterator<Item = SymmetricKeyAlgorithm>,
        preferred_hash_algorithms: impl IntoIterator<Item = HashAlgorithm>,
        preferred_compression_algorithms: impl IntoIterator<Item = CompressionAlgorithm>,
        preferred_aead_algorithms: impl IntoIterator<Item = (SymmetricKeyAlgorithm, AeadAlgorithm)>,
    ) -> Self {
        Self {
            primary_user_id,
            non_primary_user_ids: user_ids,
            user_attributes,
            keyflags,
            features,
            expiration: None,
            preferred_symmetric_algorithms: preferred_symmetric_algorithms.into_iter().collect(),
            preferred_hash_algorithms: preferred_hash_algorithms.into_iter().collect(),
            preferred_compression_algorithms: preferred_compression_algorithms
                .into_iter()
                .collect(),
            preferred_aead_algorithms: preferred_aead_algorithms.into_iter().collect(),
        }
    }

    /// Keeps, of the identities, only `id`, not as the primary.
    pub(crate) fn only_user_id(&mut self, id: UserId) {
        self.primary_user_id = None;
        self.non_primary_user_ids = vec![id];
        self.user_attributes.clear();
    }

    /// Drops the User Attributes and, if `and_user_ids`, the User IDs.
    pub(crate) fn without_attributes(&mut self, and_user_ids: bool) {
        self.user_attributes.clear();
        if and_user_ids {
            self.primary_user_id = None;
            self.non_primary_user_ids.clear();
        }
    }

    fn metadata(&self, key: &impl SigningKey) -> Result<Vec<Subpacket>> {
        let mut metadata = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now()))?,
            Subpacket::regular(SubpacketData::IssuerFingerprint(key.fingerprint()))?,
            Subpacket::regular(SubpacketData::KeyFlags(self.keyflags.clone()))?,
            Subpacket::regular(SubpacketData::Features(self.features.clone()))?,
            Subpacket::regular(SubpacketData::PreferredSymmetricAlgorithms(
                self.preferred_symmetric_algorithms.clone(),
            ))?,
            Subpacket::regular(SubpacketData::PreferredHashAlgorithms(
                self.preferred_hash_algorithms.clone(),
            ))?,
            Subpacket::regular(SubpacketData::PreferredCompressionAlgorithms(
                self.preferred_compression_algorithms.clone(),
            ))?,
            Subpacket::regular(SubpacketData::PreferredAeadAlgorithms(
                self.preferred_aead_algorithms.clone(),
            ))?,
        ];
        if self.features.librepgp_ocb() {
            metadata.push(Subpacket::regular(
                SubpacketData::PreferredEncryptionModes(vec![AeadAlgorithm::Ocb]),
            )?);
        }
        if let Some(duration) = self.expiration {
            metadata.push(Subpacket::regular(SubpacketData::KeyExpirationTime(
                duration,
            ))?);
        }
        Ok(metadata)
    }

    /// Signs the details with `key`, the secret half of `pub_key`: a direct
    /// key signature carries the preferences of a v6 key, the User ID
    /// certifications those of older ones.
    ///
    /// # Errors
    ///
    /// If signing fails.
    pub fn sign<R, S, K>(
        self,
        mut rng: R,
        key: &S,
        pub_key: &K,
        key_pw: &Password,
    ) -> Result<SignedKeyDetails>
    where
        R: rand_core::CryptoRng + rand_core::RngCore,
        S: SigningKey,
        K: types::KeyDetails + Serialize,
    {
        let v6 = key.version() == KeyVersion::V6;
        let mut direct_signatures = Vec::new();
        if v6 || (self.primary_user_id.is_none() && self.non_primary_user_ids.is_empty()) {
            let mut config = SignatureConfig::from_key(&mut rng, key, SignatureType::Key)?;
            config.hashed_subpackets = self.metadata(key)?;
            direct_signatures.push(config.sign_key(key, key_pw, pub_key)?);
        }
        let mut certify = |id: &UserId, primary: bool| -> Result<crate::packet::Signature> {
            let mut config = SignatureConfig::from_key(&mut rng, key, SignatureType::CertPositive)?;
            config.hashed_subpackets = if v6 {
                vec![
                    Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now()))?,
                    Subpacket::regular(SubpacketData::IssuerFingerprint(key.fingerprint()))?,
                ]
            } else {
                self.metadata(key)?
            };
            if primary {
                config
                    .hashed_subpackets
                    .push(Subpacket::regular(SubpacketData::IsPrimary(true))?);
            }
            if key.version() <= KeyVersion::V4 {
                config.unhashed_subpackets = vec![Subpacket::regular(SubpacketData::IssuerKeyId(
                    key.legacy_key_id(),
                ))?];
            }
            config.sign_certification(key, pub_key, key_pw, id.tag(), id)
        };
        let mut users = Vec::new();
        if let Some(id) = &self.primary_user_id {
            users.push(id.clone().into_signed(certify(id, true)?));
        }
        for id in &self.non_primary_user_ids {
            users.push(id.clone().into_signed(certify(id, false)?));
        }
        let user_attributes = self
            .user_attributes
            .iter()
            .map(|attr| attr.sign(&mut rng, key, pub_key, key_pw))
            .collect::<Result<Vec<_>>>()?;
        Ok(SignedKeyDetails {
            revocation_signatures: Vec::new(),
            direct_signatures,
            users,
            user_attributes,
        })
    }
}
