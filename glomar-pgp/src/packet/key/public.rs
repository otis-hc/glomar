//! Public-Key and Public-Subkey packets.

use std::io::{BufRead, Write};

use super::{PubKeyInner, delegate_key_details};
use crate::crypto::hash::HashAlgorithm;
use crate::crypto::public_key::PublicKeyAlgorithm;
use crate::errors::Result;
use crate::packet::simple::packet_trait;
use crate::packet::{KeyFlags, PacketHeader, Signature, parse_body};
use crate::ser::Serialize;
use crate::types::{
    EncryptionKey, EskType, KeyDetails, KeyVersion, PacketHeaderVersion, PacketLength, Password,
    PkeskBytes, PublicParams, SignatureBytes, SigningKey, Tag, Timestamp, VerifyingKey,
};

macro_rules! public_key_packet {
    ($(#[$meta:meta])* $name:ident, $tag:ident) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct $name {
            packet_header: PacketHeader,
            inner: PubKeyInner,
        }

        impl $name {
            /// The packet for `inner`, with a new-format header.
            ///
            /// # Errors
            ///
            /// If it is longer than 4 GiB.
            pub fn from_inner(inner: PubKeyInner) -> Result<Self> {
                Self::from_inner_with_format(inner, PacketHeaderVersion::New)
            }

            pub(crate) fn from_inner_with_format(inner: PubKeyInner, format: PacketHeaderVersion) -> Result<Self> {
                let packet_header = PacketHeader::from_parts(format, Tag::$tag, PacketLength::Fixed(u32::try_from(inner.write_len())?))?;
                Ok(Self { packet_header, inner })
            }

            /// The packet with `packet_header` and the key fields.
            ///
            /// # Errors
            ///
            /// If the fields are inconsistent, or disagree with the header.
            pub fn new_with_header(
                packet_header: PacketHeader,
                version: KeyVersion,
                algorithm: PublicKeyAlgorithm,
                created_at: Timestamp,
                legacy_v3_expiration_days: Option<u16>,
                public_params: PublicParams,
            ) -> Result<Self> {
                let inner = PubKeyInner::new(version, algorithm, created_at, legacy_v3_expiration_days, public_params)?;
                if let Some(len) = packet_header.packet_length().maybe_len() {
                    ensure!(usize::try_from(len)? == inner.write_len(), "inconsistent packet length");
                }
                ensure!(packet_header.tag() == Tag::$tag, "invalid tag");
                Ok(Self { packet_header, inner })
            }

            /// Reads the body.
            ///
            /// # Errors
            ///
            /// If it is malformed.
            pub fn try_from_reader<B: BufRead>(packet_header: PacketHeader, input: B) -> Result<Self> {
                ensure!(packet_header.tag() == Tag::$tag, "invalid tag");
                let inner = parse_body(input, PubKeyInner::parse)?;
                Ok(Self { packet_header, inner })
            }

            pub(crate) const fn with_header(packet_header: PacketHeader, inner: PubKeyInner) -> Self {
                Self { packet_header, inner }
            }
        }

        impl EncryptionKey for $name {
            fn encrypt<R: rand_core::CryptoRng + rand_core::RngCore>(
                &self,
                rng: R,
                plain: &[u8],
                typ: EskType,
            ) -> Result<PkeskBytes> {
                crate::types::key_traits::encrypt(rng, self, plain, typ)
            }
        }

        impl VerifyingKey for $name {
            fn verify(&self, hash: HashAlgorithm, data: &[u8], sig: &SignatureBytes) -> Result<()> {
                self.inner.verify(hash, data, sig)
            }
        }

        impl Serialize for $name {
            fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
                self.inner.to_writer(w)
            }

            fn write_len(&self) -> usize {
                self.inner.write_len()
            }
        }

        delegate_key_details!($name, inner);
        packet_trait!($name);
    };
}

public_key_packet! {
    /// A primary public key.
    PublicKey, PublicKey
}

public_key_packet! {
    /// A public subkey.
    PublicSubkey, PublicSubkey
}

impl PublicSubkey {
    /// The packet with `packet_header` for `inner`.
    ///
    /// # Errors
    ///
    /// Never; the signature is rPGP's.
    pub const fn from_inner_with_header(
        packet_header: PacketHeader,
        inner: PubKeyInner,
    ) -> Result<Self> {
        Ok(Self {
            packet_header,
            inner,
        })
    }

    /// A subkey binding signature over this subkey by `primary_sec_key`,
    /// the secret half of `primary_pub_key`, with `keyflags` and, for a
    /// signing subkey, its `embedded` primary key binding.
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
        crate::packet::signature::bind_subkey(
            rng,
            primary_sec_key,
            primary_pub_key,
            key_pw,
            keyflags,
            None,
            embedded,
            self,
        )
    }

    /// Whether this is a forwardee's key: ECDH over Curve25519 with a
    /// replaced KDF fingerprint (draft-wussler-openpgp-forwarding §4).
    #[cfg(feature = "draft-wussler-openpgp-forwarding")]
    #[cfg_attr(docsrs, doc(cfg(feature = "draft-wussler-openpgp-forwarding")))]
    #[must_use]
    pub const fn is_forwardee_key(&self) -> bool {
        self.inner.is_forwardee_key()
    }
}
