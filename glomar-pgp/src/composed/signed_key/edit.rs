//! Changing a certificate's subkeys, identities and lifetime with its
//! secret key. Not in rPGP.
//!
//! Every method appends signatures and removes none: other copies of the
//! certificate still hold the old ones, and the newest counts.

use super::validity::current_binding;
use super::{SignedKeyDetails, SignedSecretKey};
use crate::composed::SubkeyParams;
use crate::errors::Result;
use crate::packet::{
    PacketTrait, RevocationCode, Signature, SignatureConfig, SignatureType, Subpacket,
    SubpacketData, UserId, bind_subkey, config_for,
};
use crate::types::{Duration, Fingerprint, KeyDetails, KeyVersion, Password, Timestamp};

impl SignedSecretKey {
    /// A signature revoking the whole certificate. Kept offline, it is the
    /// way to revoke a key whose secret is lost: whoever holds the
    /// certificate adds it to
    /// [`details.revocation_signatures`](SignedKeyDetails::revocation_signatures).
    ///
    /// # Errors
    ///
    /// If signing fails.
    pub fn revocation<R: rand_core::CryptoRng + rand_core::RngCore>(
        &self,
        rng: R,
        key_pw: &Password,
        code: RevocationCode,
        reason: &str,
    ) -> Result<Signature> {
        self.revoking(rng, SignatureType::KeyRevocation, code, reason)?
            .sign_key(&self.primary_key, key_pw, self.primary_key.public_key())
    }

    /// Revokes the whole certificate.
    ///
    /// # Errors
    ///
    /// If signing fails.
    pub fn revoke<R: rand_core::CryptoRng + rand_core::RngCore>(
        &mut self,
        rng: R,
        key_pw: &Password,
        code: RevocationCode,
        reason: &str,
    ) -> Result<()> {
        let revocation = self.revocation(rng, key_pw, code, reason)?;
        self.details.revocation_signatures.push(revocation);
        Ok(())
    }

    /// Revokes the subkey `fingerprint`.
    ///
    /// # Errors
    ///
    /// If there is no such subkey, or signing fails.
    pub fn revoke_subkey<R: rand_core::CryptoRng + rand_core::RngCore>(
        &mut self,
        rng: R,
        key_pw: &Password,
        fingerprint: &Fingerprint,
        code: RevocationCode,
        reason: &str,
    ) -> Result<()> {
        let config = self.revoking(rng, SignatureType::SubkeyRevocation, code, reason)?;
        self.sign_subkey(fingerprint, |this, subkey, _| {
            let primary = &this.primary_key;
            config.sign_subkey_binding(primary, primary.public_key(), key_pw, subkey)
        })
    }

    /// Revokes the User ID `id`.
    ///
    /// # Errors
    ///
    /// If there is no such User ID, or signing fails.
    pub fn revoke_user_id<R: rand_core::CryptoRng + rand_core::RngCore>(
        &mut self,
        rng: R,
        key_pw: &Password,
        id: &UserId,
        reason: &str,
    ) -> Result<()> {
        let code = RevocationCode::CertUserIdInvalid;
        let config = self.revoking(rng, SignatureType::CertRevocation, code, reason)?;
        let primary = &self.primary_key;
        let user = self
            .details
            .users
            .iter_mut()
            .find(|u| u.id.id() == id.id())
            .ok_or_else(|| format_err!("unknown User ID"))?;
        let public = primary.public_key();
        let revocation =
            config.sign_certification(primary, public, key_pw, user.id.tag(), &user.id)?;
        user.signatures.push(revocation);
        Ok(())
    }

    /// Generates and binds the subkey `params` describes.
    ///
    /// # Errors
    ///
    /// If the primary key cannot have this subkey, or generating or signing
    /// fails.
    pub fn add_subkey<R: rand_core::CryptoRng + rand_core::RngCore>(
        &mut self,
        rng: R,
        key_pw: &Password,
        params: SubkeyParams,
    ) -> Result<()> {
        let subkey = params.generate(rng, &self.primary_key, key_pw)?;
        self.secret_subkeys.push(subkey);
        Ok(())
    }

    /// Certifies the User ID `id`, with the preferences the key has now.
    ///
    /// # Errors
    ///
    /// If the key has no valid self-signature, or signing fails.
    pub fn add_user_id<R: rand_core::CryptoRng + rand_core::RngCore>(
        &mut self,
        rng: R,
        key_pw: &Password,
        id: UserId,
    ) -> Result<()> {
        let public = self.primary_key.public_key();
        let mut details = self.details.current(public, Timestamp::now())?;
        details.only_user_id(id);
        let mut signed = details.sign(rng, &self.primary_key, public, key_pw)?;
        signed.direct_signatures.clear();
        self.details.merge(signed);
        Ok(())
    }

    /// Makes the key expire `lifetime` after its creation, or never. An
    /// expired key becomes valid again; its subkeys have
    /// [their own](Self::set_subkey_expiration) lifetimes.
    ///
    /// # Errors
    ///
    /// If the key has no valid self-signature, or signing fails.
    pub fn set_expiration<R: rand_core::CryptoRng + rand_core::RngCore>(
        &mut self,
        rng: R,
        key_pw: &Password,
        lifetime: Option<Duration>,
    ) -> Result<()> {
        let public = self.primary_key.public_key();
        let mut details = self.details.current(public, Timestamp::now())?;
        details.expiration = lifetime;
        // v6 keys hold their lifetime in the direct key signature alone.
        details.without_attributes(public.version() == KeyVersion::V6);
        let signed = details.sign(rng, &self.primary_key, public, key_pw)?;
        self.details.merge(signed);
        Ok(())
    }

    /// Makes the subkey `fingerprint` expire `lifetime` after its creation,
    /// or never.
    ///
    /// # Errors
    ///
    /// If there is no such subkey, it is revoked, or signing fails.
    pub fn set_subkey_expiration<R: rand_core::CryptoRng + rand_core::RngCore>(
        &mut self,
        rng: R,
        key_pw: &Password,
        fingerprint: &Fingerprint,
        lifetime: Option<Duration>,
    ) -> Result<()> {
        self.sign_subkey(fingerprint, |this, subkey, signatures| {
            let (primary, public) = (&this.primary_key, this.primary_key.public_key());
            let old = current_binding(public, subkey, signatures.iter(), Timestamp::now())?;
            bind_subkey(
                rng,
                primary,
                public,
                key_pw,
                old.key_flags(),
                lifetime,
                old.embedded_signature().cloned(),
                subkey,
            )
        })
    }

    /// Appends what `sign` makes to the signatures of the subkey
    /// `fingerprint`.
    fn sign_subkey(
        &mut self,
        fingerprint: &Fingerprint,
        sign: impl FnOnce(&Self, &crate::packet::PublicSubkey, &[Signature]) -> Result<Signature>,
    ) -> Result<()> {
        let secret = self
            .secret_subkeys
            .iter()
            .position(|s| s.key.fingerprint() == *fingerprint);
        let public = self
            .public_subkeys
            .iter()
            .position(|s| s.key.fingerprint() == *fingerprint);
        if let Some(i) = secret
            && let Some(sub) = self.secret_subkeys.get(i)
        {
            let signature = sign(self, sub.key.public_key(), &sub.signatures)?;
            if let Some(sub) = self.secret_subkeys.get_mut(i) {
                sub.signatures.push(signature);
            }
        } else if let Some(i) = public
            && let Some(sub) = self.public_subkeys.get(i)
        {
            let signature = sign(self, &sub.key, &sub.signatures)?;
            if let Some(sub) = self.public_subkeys.get_mut(i) {
                sub.signatures.push(signature);
            }
        } else {
            bail!("unknown subkey");
        }
        Ok(())
    }

    fn revoking<R: rand_core::CryptoRng + rand_core::RngCore>(
        &self,
        rng: R,
        typ: SignatureType,
        code: RevocationCode,
        reason: &str,
    ) -> Result<SignatureConfig> {
        let mut config = config_for(rng, &self.primary_key, typ)?;
        let reason = reason.as_bytes().to_vec().into();
        config
            .hashed_subpackets
            .push(Subpacket::regular(SubpacketData::RevocationReason(
                code, reason,
            ))?);
        Ok(config)
    }
}

impl SignedKeyDetails {
    /// Adds the signatures of `newer`, and the identities it adds.
    fn merge(&mut self, newer: Self) {
        self.direct_signatures.extend(newer.direct_signatures);
        for user in newer.users {
            match self.users.iter_mut().find(|u| u.id.id() == user.id.id()) {
                Some(known) => known.signatures.extend(user.signatures),
                None => self.users.push(user),
            }
        }
    }
}
