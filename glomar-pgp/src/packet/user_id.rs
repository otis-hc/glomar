//! The User ID packet (RFC 9580 §5.11).

use std::io::{BufRead, Write};

use bytes::Bytes;

use super::simple::packet_trait;
use super::{
    CERTIFICATION_SIGNATURE_TYPES, PacketHeader, PacketTrait, Signature, SignatureType, parse_body,
};
use crate::errors::Result;
use crate::ser::Serialize;
use crate::types::{
    KeyDetails, PacketHeaderVersion, PacketLength, Password, SignedUser, SigningKey, Tag,
};

/// A User ID: conventionally a UTF-8 name and email address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserId {
    packet_header: PacketHeader,
    id: Bytes,
}

impl std::fmt::Display for UserId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "User ID: \"{:?}\"", self.id)
    }
}

impl UserId {
    /// Reads the body.
    ///
    /// # Errors
    ///
    /// If reading fails.
    pub fn try_from_reader<B: BufRead>(packet_header: PacketHeader, input: B) -> Result<Self> {
        let id = parse_body(input, |r| Ok(r.rest()))?;
        Ok(Self { packet_header, id })
    }

    /// The User ID `input`.
    ///
    /// # Errors
    ///
    /// If it does not fit the header.
    pub fn from_str(packet_version: PacketHeaderVersion, input: impl AsRef<str>) -> Result<Self> {
        let id = Bytes::copy_from_slice(input.as_ref().as_bytes());
        let len = PacketLength::Fixed(u32::try_from(id.len())?);
        let packet_header = PacketHeader::from_parts(packet_version, Tag::UserId, len)?;
        Ok(Self { packet_header, id })
    }

    /// The raw ID.
    #[must_use]
    pub fn id(&self) -> &[u8] {
        &self.id
    }

    /// The raw ID.
    #[must_use]
    pub fn into_bytes(self) -> Bytes {
        self.id
    }

    /// The ID as a string.
    ///
    /// # Errors
    ///
    /// The raw ID, unless it is UTF-8.
    pub fn try_into_string(self) -> Result<String, Bytes> {
        String::from_utf8(self.id.to_vec()).map_err(|_| self.id)
    }

    /// The ID, if it is UTF-8.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.id).ok()
    }

    /// A positive self-certification by `signer_sec_key`, the secret half
    /// of `signer_pub_key`.
    ///
    /// # Errors
    ///
    /// If signing fails.
    pub fn sign<R, S, K>(
        &self,
        rng: R,
        signer_sec_key: &S,
        signer_pub_key: &K,
        key_pw: &Password,
    ) -> Result<SignedUser>
    where
        R: rand_core::CryptoRng + rand_core::RngCore,
        S: SigningKey,
        K: KeyDetails + Serialize,
    {
        self.sign_third_party(
            rng,
            signer_sec_key,
            key_pw,
            signer_pub_key,
            SignatureType::CertPositive,
        )
    }

    /// A certification of type `typ` by `signer` of this ID on `subject`.
    ///
    /// # Errors
    ///
    /// If `typ` is not a certification, or signing fails.
    pub fn sign_third_party<R, S, K>(
        &self,
        rng: R,
        signer: &S,
        signer_pw: &Password,
        subject: &K,
        typ: SignatureType,
    ) -> Result<SignedUser>
    where
        R: rand_core::CryptoRng + rand_core::RngCore,
        S: SigningKey,
        K: KeyDetails + Serialize,
    {
        ensure!(
            CERTIFICATION_SIGNATURE_TYPES.contains(&typ),
            "typ must be a certifying signature type"
        );
        let sig =
            super::signature::certify(rng, signer, signer_pw, subject, typ, self.tag(), self)?;
        Ok(SignedUser::new(self.clone(), vec![sig]))
    }

    /// This ID with `sig`.
    #[must_use]
    pub fn into_signed(self, sig: Signature) -> SignedUser {
        SignedUser::new(self, vec![sig])
    }
}

impl Serialize for UserId {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        Ok(w.write_all(&self.id)?)
    }

    fn write_len(&self) -> usize {
        self.id.len()
    }
}

packet_trait!(UserId);
