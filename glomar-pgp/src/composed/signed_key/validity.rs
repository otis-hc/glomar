//! Self-signatures and key selection (RFC 9580 §5.2.3.10 and §10.1).

use super::{SignedKeyDetails, SignedPublicKey};
use crate::composed::KeyDetails;
use crate::errors::Result;
use crate::packet::{
    KeyFlags, PacketTrait, PublicKey, PublicSubkey, Signature, SignatureType, SignatureVersion,
    UserAttribute, UserId,
};
use crate::types::{Fingerprint, KeyDetails as _, KeyVersion, PublicParams, Timestamp};

/// The operation for which a key must be authorized.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyUsage {
    /// Sign documents.
    Sign,
    /// Encrypt communications.
    EncryptCommunications,
    /// Encrypt stored data.
    EncryptStorage,
    /// Certify other keys.
    Certify,
    /// Authenticate.
    Authenticate,
}

impl KeyUsage {
    fn check(
        self,
        key: &impl crate::types::KeyDetails,
        binding: &Signature,
        at: Timestamp,
    ) -> Result<()> {
        ensure!(
            key.created_at().valid_at(binding.key_expiration_time(), at),
            "key expired or not yet valid"
        );
        match key.public_params() {
            PublicParams::DSA(_) => crate::crypto::require_legacy("DSA")?,
            PublicParams::Elgamal(params) => {
                crate::crypto::require_legacy("ElGamal encryption")?;
                ensure!(
                    params.encrypt_only && params.p.bit_len() >= 2048,
                    "unsupported ElGamal key"
                );
            }
            PublicParams::RSA(params) => ensure!(params.n.bit_len() >= 2048, "short RSA key"),
            _ => {}
        }
        let flags = binding.key_flags();
        let alg = key.algorithm();
        let allowed = match self {
            Self::Sign => alg.can_sign() && flags.sign(),
            Self::EncryptCommunications => alg.can_encrypt() && flags.encrypt_comms(),
            Self::EncryptStorage => alg.can_encrypt() && flags.encrypt_storage(),
            Self::Certify => alg.can_sign() && flags.certify(),
            Self::Authenticate => alg.can_sign() && flags.authentication(),
        };
        ensure!(allowed, "key is not authorized for {self:?}");
        Ok(())
    }
}

#[derive(Debug)]
struct Selection<'a> {
    source: Option<&'a Signature>,
    primary: Option<&'a UserId>,
    users: Vec<&'a UserId>,
    attributes: Vec<&'a UserAttribute>,
}

impl SignedKeyDetails {
    fn select<'a>(&'a self, key: Option<&PublicKey>, at: Timestamp) -> Selection<'a> {
        let direct = self
            .direct_signatures
            .iter()
            .filter(|s| {
                s.typ() == Some(SignatureType::Key)
                    && s.current_at(at)
                    && key.is_none_or(|k| s.verify_key(k).is_ok())
            })
            .max_by_key(|s| s.created());
        let mut users = Vec::new();
        let mut primary: Option<(&UserId, &Signature)> = None;
        for user in &self.users {
            let Some(sig) = user.current_certification(at, |s| {
                key.is_none_or(|k| s.verify_certification(k, user.id.tag(), &user.id).is_ok())
            }) else {
                continue;
            };
            if primary.is_none_or(|(_, old)| {
                (sig.is_primary(), sig.created()) > (old.is_primary(), old.created())
            }) {
                primary = Some((&user.id, sig));
            }
            users.push(&user.id);
        }
        let attributes = self
            .user_attributes
            .iter()
            .filter_map(|attr| {
                attr.current_certification(at, |s| {
                    key.is_none_or(|k| {
                        s.verify_certification(k, attr.attr.tag(), &attr.attr)
                            .is_ok()
                    })
                })?;
                Some(&attr.attr)
            })
            .collect();
        let v6 = key.map_or_else(
            || direct.is_some_and(|s| s.version() == SignatureVersion::V6),
            |k| k.version() == KeyVersion::V6,
        );
        let source = if v6 {
            direct
        } else {
            primary.map(|(_, sig)| sig).or(direct)
        };
        Selection {
            source,
            primary: primary.map(|(id, _)| id),
            users,
            attributes,
        }
    }

    /// The verified current details of `key`, which may have expired.
    pub(super) fn current(&self, key: &PublicKey, at: Timestamp) -> Result<KeyDetails> {
        self.check_not_revoked(key, at)?;
        let selection = self.select(Some(key), at);
        ensure!(selection.source.is_some(), "no current self-signature");
        Ok(selection.unsigned())
    }

    fn check_not_revoked(&self, key: &PublicKey, at: Timestamp) -> Result<()> {
        ensure!(
            !self
                .revocation_signatures
                .iter()
                .chain(&self.direct_signatures)
                .any(|s| s.typ() == Some(SignatureType::KeyRevocation)
                    && s.created().is_none_or(|t| t <= at)
                    && s.verify_key(key).is_ok()),
            "revoked primary key"
        );
        Ok(())
    }

    /// Copies current identities and preferences from previously verified self-signatures.
    ///
    /// This method has no public key to check signatures against. For imported
    /// certificates use [`SignedPublicKey::validate_at`] and [`ValidCertificate::as_unsigned`].
    #[must_use]
    pub fn as_unsigned(&self) -> KeyDetails {
        self.select(None, Timestamp::now()).unsigned()
    }
}

impl Selection<'_> {
    fn unsigned(&self) -> KeyDetails {
        let sig = self.source;
        let mut details = KeyDetails::new(
            self.primary.cloned(),
            self.users
                .iter()
                .copied()
                .filter(|id| Some(*id) != self.primary)
                .cloned()
                .collect(),
            self.attributes.iter().copied().cloned().collect(),
            sig.map_or_else(KeyFlags::default, Signature::key_flags),
            sig.and_then(Signature::features)
                .cloned()
                .unwrap_or_default(),
            sig.map_or(&[][..], Signature::preferred_symmetric_algs)
                .iter()
                .copied(),
            sig.map_or(&[][..], Signature::preferred_hash_algs)
                .iter()
                .copied(),
            sig.map_or(&[][..], Signature::preferred_compression_algs)
                .iter()
                .copied(),
            sig.map_or(&[][..], Signature::preferred_aead_algs)
                .iter()
                .copied(),
        );
        details.expiration = sig.and_then(Signature::key_expiration_time);
        details
    }
}

/// A certificate checked against a trusted primary fingerprint at one instant.
/// Subkey bindings and key flags are checked when selecting a key.
#[derive(Debug)]
pub struct ValidCertificate<'a> {
    cert: &'a SignedPublicKey,
    at: Timestamp,
    binding: &'a Signature,
    selection: Selection<'a>,
}

impl SignedPublicKey {
    /// Checks a v4, v5 or v6 certificate against a separately trusted fingerprint.
    ///
    /// Uses self-signatures, including self-revocations. The caller supplies
    /// the latest certificate and establishes the owner's identity.
    ///
    /// # Examples
    ///
    /// ```
    /// use glomar_pgp::composed::{KeyUsage, SignedPublicKey};
    /// use glomar_pgp::types::{Fingerprint, Timestamp};
    /// # fn check(cert: &SignedPublicKey, trusted: &Fingerprint) -> glomar_pgp::errors::Result<()> {
    /// let valid = cert.validate_at(trusted, Timestamp::now())?;
    /// let signer = valid.primary_key(KeyUsage::Sign)?;
    /// assert_eq!(signer, &cert.primary_key);
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// For a fingerprint mismatch, unsupported version, revocation, expired
    /// or future key, or missing current self-signature. V6 requires a direct
    /// key signature.
    pub fn validate_at(
        &self,
        trusted: &Fingerprint,
        at: Timestamp,
    ) -> Result<ValidCertificate<'_>> {
        let key = &self.primary_key;
        ensure!(
            matches!(
                key.version(),
                KeyVersion::V4 | KeyVersion::V5 | KeyVersion::V6
            ) && trusted.version() == Some(key.version())
                && *trusted == key.fingerprint(),
            "unexpected primary key or version"
        );
        self.details.check_not_revoked(key, at)?;
        let selection = self.details.select(Some(key), at);
        let binding = selection
            .source
            .ok_or_else(|| format_err!("no current self-signature"))?;
        ensure!(
            key.created_at().valid_at(binding.key_expiration_time(), at),
            "primary key expired or not yet valid"
        );
        Ok(ValidCertificate {
            cert: self,
            at,
            binding,
            selection,
        })
    }
}

impl<'a> ValidCertificate<'a> {
    /// Returns the primary key for the requested operation.
    ///
    /// # Errors
    ///
    /// If the algorithm or signed key flags do not permit the operation.
    pub fn primary_key(&self, usage: KeyUsage) -> Result<&'a PublicKey> {
        usage.check(&self.cert.primary_key, self.binding, self.at)?;
        Ok(&self.cert.primary_key)
    }

    /// Selects a subkey by full fingerprint and intended use.
    ///
    /// # Errors
    ///
    /// For a missing, revoked, expired, unbound or unauthorized subkey.
    /// Signing subkeys also need a current embedded primary key binding.
    pub fn subkey(&self, fingerprint: &Fingerprint, usage: KeyUsage) -> Result<&'a PublicSubkey> {
        let primary = &self.cert.primary_key;
        let mut matches = self
            .cert
            .public_subkeys
            .iter()
            .filter(|s| s.key.fingerprint() == *fingerprint);
        let sub = matches
            .next()
            .ok_or_else(|| format_err!("unknown subkey"))?;
        let key = &sub.key;
        ensure!(
            key.version().fits_primary(primary.version())
                && fingerprint.version() == Some(key.version()),
            "unexpected subkey version"
        );
        // The same subkey may occur more than once, including with a different header.
        let signatures = std::iter::once(sub)
            .chain(matches)
            .flat_map(|s| &s.signatures);
        let binding = current_binding(primary, key, signatures, self.at)?;
        usage.check(key, binding, self.at)?;
        if binding.key_flags().sign() {
            let back = binding
                .embedded_signature()
                .ok_or_else(|| format_err!("missing primary key binding"))?;
            ensure!(
                back.current_at(self.at),
                "primary key binding expired or not yet valid"
            );
            back.verify_primary_key_binding(key, primary)?;
        }
        Ok(key)
    }

    /// Copies the verified current identities, key lifetime and preferences for re-signing.
    #[must_use]
    pub fn as_unsigned(&self) -> KeyDetails {
        self.selection.unsigned()
    }
}

/// The newest valid binding of `key` to `primary`, unless `signatures`
/// revoke it.
pub(super) fn current_binding<'a>(
    primary: &PublicKey,
    key: &PublicSubkey,
    signatures: impl Iterator<Item = &'a Signature>,
    at: Timestamp,
) -> Result<&'a Signature> {
    let mut newest: Option<&Signature> = None;
    for sig in signatures {
        if sig.created().is_some_and(|t| t > at) || sig.verify_subkey_binding(primary, key).is_err()
        {
            continue;
        }
        ensure!(
            sig.typ() != Some(SignatureType::SubkeyRevocation),
            "revoked subkey"
        );
        if sig.current_at(at) && newest.is_none_or(|old| sig.created() >= old.created()) {
            newest = Some(sig);
        }
    }
    newest.ok_or_else(|| format_err!("no current subkey binding"))
}
