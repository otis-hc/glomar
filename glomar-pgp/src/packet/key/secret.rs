//! Secret-Key and Secret-Subkey packets.

use std::io::{BufRead, Write};

use super::{PubKeyInner, PublicKey, PublicSubkey, delegate_key_details};
use crate::composed::PlainSessionKey;
use crate::crypto::hash::HashAlgorithm;
use crate::errors::Result;
use crate::packet::simple::packet_trait;
use crate::packet::{KeyFlags, PacketHeader, PacketTrait, Signature, parse_body};
use crate::ser::Serialize;
use crate::types::{
    Argon2Limits, DecryptionKey, EskType, KeyDetails, Password, PkeskBytes, PlainSecretParams,
    PublicParams, S2kParams, SecretParams, SignatureBytes, SigningKey, Tag,
};

macro_rules! secret_key_packet {
    ($(#[$meta:meta])* $name:ident, $public:ident, $tag:ident, $public_tag:ident) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct $name {
            packet_header: PacketHeader,
            details: $public,
            secret_params: SecretParams,
        }

        impl $name {
            /// The packet for `details` and `secret_params`, in the public packet’s header format.
            ///
            /// # Errors
            ///
            /// If it is longer than 4 GiB.
            pub fn new(details: $public, secret_params: SecretParams) -> Result<Self> {
                let len = details.write_len().saturating_add(secret_params.write_len(details.version()));
                let packet_header = PacketHeader::from_parts(details.packet_header_version(), Tag::$tag, crate::types::PacketLength::Fixed(u32::try_from(len)?))?;
                Ok(Self { packet_header, details, secret_params })
            }

            /// Reads the body.
            ///
            /// # Errors
            ///
            /// If it is malformed, or an unprotected key's checksum fails.
            pub fn try_from_reader<B: BufRead>(packet_header: PacketHeader, input: B) -> Result<Self> {
                ensure!(packet_header.tag() == Tag::$tag, "invalid tag");
                let (inner, secret_params) = parse_body(input, |r| {
                    let inner = PubKeyInner::parse(r)?;
                    let secret = SecretParams::parse(r, inner.version(), inner.algorithm(), inner.public_params())?;
                    Ok((inner, secret))
                })?;
                let public_header = PacketHeader::from_parts(
                    packet_header.version(),
                    Tag::$public_tag,
                    crate::types::PacketLength::Fixed(u32::try_from(inner.write_len())?),
                )?;
                let details = $public::with_header(public_header, inner);
                Ok(Self { packet_header, details, secret_params })
            }

            /// The secret material.
            #[must_use]
            pub const fn secret_params(&self) -> &SecretParams {
                &self.secret_params
            }

            /// Whether the material is checked with SHA-1 (S2K usage 254).
            #[must_use]
            pub fn has_sha1_checksum(&self) -> bool {
                self.secret_params.has_sha1_checksum()
            }

            /// The public half.
            #[must_use]
            pub const fn public_key(&self) -> &$public {
                &self.details
            }

            /// Runs `work` on the unlocked material: the outer error if it
            /// does not unlock, the inner one from `work`.
            ///
            /// # Errors
            ///
            /// If `pw` does not unlock the key.
            pub fn unlock<G, T>(&self, pw: &Password, work: G) -> Result<Result<T>>
            where
                G: FnOnce(&PublicParams, &PlainSecretParams) -> Result<T>,
            {
                self.unlock_with_limits(pw, Argon2Limits::get(), work)
            }

            /// Runs [`Self::unlock`] with an additional Argon2 budget for this call.
            ///
            /// # Errors
            ///
            /// If the key exceeds either budget or the password is incorrect.
            pub fn unlock_with_limits<G, T>(&self, pw: &Password, limits: Argon2Limits, work: G) -> Result<Result<T>>
            where
                G: FnOnce(&PublicParams, &PlainSecretParams) -> Result<T>,
            {
                let public = self.details.public_params();
                match &self.secret_params {
                    SecretParams::Plain(plain) => Ok(work(public, plain)),
                    SecretParams::Encrypted(enc) => {
                        if let S2kParams::Aead { s2k, .. } | S2kParams::Cfb { s2k, .. }
                            | S2kParams::MalleableCfb { s2k, .. } = enc.string_to_key_params()
                        {
                            limits.check(s2k)?;
                        }
                        let plain = enc.unlock(pw, &self.details, Some(self.packet_header.tag()))?;
                        Ok(work(public, &plain))
                    }
                }
            }

            /// The session key of the first of `esks` this key decrypts,
            /// unlocking it once: the outer error if it does not unlock.
            pub(crate) fn decrypt_first(
                &self,
                key_pw: &Password,
                limits: Argon2Limits,
                esks: &[(&PkeskBytes, EskType)],
            ) -> Result<Option<PlainSessionKey>> {
                self.unlock_with_limits(key_pw, limits, |public, plain| {
                    Ok(esks
                        .iter()
                        .find_map(|(values, typ)| plain.decrypt(public, values, *typ, &self.details).ok()))
                })?
            }

            fn replace_params(&mut self, params: SecretParams) -> Result<()> {
                let len = self.details.write_len().saturating_add(params.write_len(self.version()));
                self.packet_header = self.packet_header.with_len(len)?;
                self.secret_params = params;
                Ok(())
            }

            /// Removes the passphrase protection.
            ///
            /// # Errors
            ///
            /// If `password` does not unlock the key.
            pub fn remove_password(&mut self, password: &Password) -> Result<()> {
                if let SecretParams::Encrypted(enc) = &self.secret_params {
                    let plain = enc.unlock(password, &self.details, Some(self.packet_header.tag()))?;
                    self.replace_params(SecretParams::Plain(plain))?;
                }
                Ok(())
            }

            /// Protects the key with `password` under
            /// [`S2kParams::new_default`].
            ///
            /// # Errors
            ///
            /// If the key is already protected.
            pub fn set_password<R>(&mut self, rng: R, password: &Password) -> Result<()>
            where
                R: rand_core::CryptoRng + rand_core::RngCore,
            {
                let s2k = S2kParams::new_default(rng, self.version());
                self.set_password_with_s2k(password, s2k)
            }

            /// Protects the key with `password` under `s2k_params`.
            ///
            /// # Errors
            ///
            /// If the key is already protected, or `s2k_params` is a legacy
            /// protection.
            pub fn set_password_with_s2k(&mut self, password: &Password, s2k_params: S2kParams) -> Result<()> {
                let SecretParams::Plain(plain) = &self.secret_params else {
                    bail!("Secret Key packet must be unlocked")
                };
                let sealed = plain.encrypt(&password.read(), s2k_params, &self.details, Some(self.packet_header.tag()))?;
                self.replace_params(SecretParams::Encrypted(sealed))
            }
        }

        impl SigningKey for $name {
            fn sign(&self, key_pw: &Password, hash: HashAlgorithm, data: &[u8]) -> Result<SignatureBytes> {
                self.unlock(key_pw, |_, plain| plain.sign(hash, data))?
            }

            fn hash_alg(&self) -> HashAlgorithm {
                self.details.public_params().hash_alg()
            }
        }

        impl DecryptionKey for $name {
            fn decrypt(&self, key_pw: &Password, values: &PkeskBytes, typ: EskType) -> Result<Result<PlainSessionKey>> {
                self.unlock(key_pw, |public, plain| plain.decrypt(public, values, typ, &self.details))
            }
        }

        impl Serialize for $name {
            fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
                self.details.to_writer(w)?;
                self.secret_params.to_writer(w, self.version())
            }

            fn write_len(&self) -> usize {
                self.details.write_len().saturating_add(self.secret_params.write_len(self.version()))
            }
        }

        delegate_key_details!($name, details);
        packet_trait!($name);
    };
}

secret_key_packet! {
    /// A primary secret key.
    SecretKey, PublicKey, SecretKey, PublicKey
}

secret_key_packet! {
    /// A secret subkey.
    SecretSubkey, PublicSubkey, SecretSubkey, PublicSubkey
}

impl SecretSubkey {
    /// A subkey binding signature over this subkey by `primary_sec_key`,
    /// the secret half of `primary_pub_key`.
    ///
    /// # Errors
    ///
    /// If signing fails.
    pub fn sign<R, S, K>(
        &self,
        rng: R,
        primary_sec_key: &S,
        primary_pub_key: &K,
        key_pw: &Password,
        keyflags: KeyFlags,
        embedded: Option<Signature>,
    ) -> Result<Signature>
    where
        R: rand_core::CryptoRng + rand_core::RngCore,
        S: SigningKey,
        K: KeyDetails + Serialize,
    {
        self.details.sign(
            rng,
            primary_sec_key,
            primary_pub_key,
            key_pw,
            keyflags,
            embedded,
        )
    }

    /// The primary key binding ("back") signature by this signing subkey
    /// over `pub_key`, its primary.
    ///
    /// # Errors
    ///
    /// If signing fails.
    pub fn sign_primary_key_binding<R, K>(
        &self,
        rng: R,
        pub_key: &K,
        key_pw: &Password,
    ) -> Result<Signature>
    where
        R: rand_core::CryptoRng + rand_core::RngCore,
        K: KeyDetails + Serialize,
    {
        crate::packet::signature::bind_primary(rng, self, &self.details, key_pw, pub_key)
    }

    /// The proxy parameter turning messages to this key into messages to
    /// `forwardee` (draft-wussler-openpgp-forwarding §5.1).
    ///
    /// # Errors
    ///
    /// Always for now (glomar): the Curve25519 scalar arithmetic it needs
    /// is not exposed by glomar.
    #[cfg(feature = "draft-wussler-openpgp-forwarding")]
    #[cfg_attr(docsrs, doc(cfg(feature = "draft-wussler-openpgp-forwarding")))]
    pub fn generate_proxy_parameter(
        &self,
        forwardee: &Self,
        password_recipient: &Password,
        password_forwardee: &Password,
    ) -> Result<crate::types::ForwardingProxyParameter> {
        let _ = (forwardee, password_recipient, password_forwardee);
        Err(unsupported_err!("forwarding proxy parameters"))
    }
}
