//! The User Attribute packet (RFC 9580 §5.12).

use std::io::{BufRead, Write};

use bytes::Bytes;

use super::{
    CERTIFICATION_SIGNATURE_TYPES, PacketHeader, PacketTrait, Signature, SignatureType,
    SubpacketLength, parse_body,
};
use crate::errors::Result;
use crate::parsing::{Reader, reader_from};
use crate::ser::Serialize;
use crate::types::{KeyDetails, Password, SignedUserAttribute, SigningKey, Tag};
use crate::util::write_u8;

/// A User Attribute subpacket type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserAttributeType {
    /// A JPEG image.
    Image,
    /// Any other type.
    Unknown(u8),
}

impl From<u8> for UserAttributeType {
    fn from(value: u8) -> Self {
        match value {
            1 => Self::Image,
            other => Self::Unknown(other),
        }
    }
}

impl From<UserAttributeType> for u8 {
    fn from(value: UserAttributeType) -> Self {
        match value {
            UserAttributeType::Image => 1,
            UserAttributeType::Unknown(other) => other,
        }
    }
}

impl std::fmt::Display for UserAttributeType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Image => f.write_str("Image"),
            Self::Unknown(t) => write!(f, "Unknown({t:x})"),
        }
    }
}

/// The 16-octet v1 JPEG header: length, version 1, format 1 (RFC 9580
/// §5.12.1).
const JPEG_HEADER_PREFIX: [u8; 4] = [0x10, 0x00, 0x01, 0x01];

/// A User Attribute: one subpacket.
#[derive(Clone, PartialEq, Eq)]
pub enum UserAttribute {
    /// An image.
    Image {
        /// The header.
        packet_header: PacketHeader,
        /// The subpacket length as read.
        subpacket_len: SubpacketLength,
        /// The image header.
        header: ImageHeader,
        /// The image.
        data: Bytes,
    },
    /// Any other subpacket.
    Unknown {
        /// The header.
        packet_header: PacketHeader,
        /// The subpacket length as read.
        subpacket_len: SubpacketLength,
        /// The subpacket type.
        typ: UserAttributeType,
        /// The subpacket body.
        data: Bytes,
    },
}

impl std::fmt::Debug for UserAttribute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self}")
    }
}

impl std::fmt::Display for UserAttribute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Image { data, .. } => write!(f, "User Attribute: Image (len: {})", data.len()),
            Self::Unknown { typ, data, .. } => {
                write!(f, "User Attribute: {typ} (len: {})", data.len())
            }
        }
    }
}

/// An image header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImageHeader {
    /// Version 1.
    V1(ImageHeaderV1),
    /// Any other version.
    Unknown {
        /// The version.
        version: u8,
        /// The rest of the header.
        data: Bytes,
    },
}

/// A version 1 image header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImageHeaderV1 {
    /// JPEG, with its twelve reserved octets.
    Jpeg {
        /// The reserved octets.
        data: [u8; 12],
    },
    /// Any other format.
    Unknown {
        /// The format.
        format: u8,
        /// The rest of the header.
        data: Bytes,
    },
}

impl ImageHeader {
    /// Reads a header.
    ///
    /// # Errors
    ///
    /// If it is malformed.
    pub fn try_from_reader<B: BufRead>(i: B) -> Result<Self> {
        Self::parse(&mut reader_from(i)?)
    }

    fn parse(r: &mut Reader) -> Result<Self> {
        let [lo, hi] = r.array("image header length")?;
        let len = usize::from(u16::from_le_bytes([lo, hi]));
        ensure!(len >= 4, "invalid image header length");
        let version = r.u8("image header version")?;
        let mut rest = Reader::new(r.take(len.saturating_sub(3), "image header")?);
        if version != 1 {
            return Ok(Self::Unknown {
                version,
                data: rest.rest(),
            });
        }
        let format = rest.u8("image format")?;
        Ok(Self::V1(match format {
            1 if rest.len() == 12 => ImageHeaderV1::Jpeg {
                data: rest.array("JPEG header")?,
            },
            _ => ImageHeaderV1::Unknown {
                format,
                data: rest.rest(),
            },
        }))
    }
}

impl Serialize for ImageHeader {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        let len = u16::try_from(self.write_len())?.to_le_bytes();
        match self {
            Self::V1(ImageHeaderV1::Jpeg { data }) => {
                w.write_all(&JPEG_HEADER_PREFIX)?;
                w.write_all(data)?;
            }
            Self::V1(ImageHeaderV1::Unknown { format, data }) => {
                w.write_all(&len)?;
                w.write_all(&[1, *format])?;
                w.write_all(data)?;
            }
            Self::Unknown { version, data } => {
                w.write_all(&len)?;
                write_u8(w, *version)?;
                w.write_all(data)?;
            }
        }
        Ok(())
    }

    fn write_len(&self) -> usize {
        match self {
            Self::V1(ImageHeaderV1::Jpeg { .. }) => 16,
            Self::V1(ImageHeaderV1::Unknown { data, .. }) => data.len().saturating_add(4),
            Self::Unknown { data, .. } => data.len().saturating_add(3),
        }
    }
}

impl UserAttribute {
    /// Reads the body.
    ///
    /// # Errors
    ///
    /// If it is malformed or holds more than one subpacket.
    pub fn try_from_reader<B: BufRead>(packet_header: PacketHeader, i: B) -> Result<Self> {
        ensure!(packet_header.tag() == Tag::UserAttribute, "invalid tag");
        parse_body(i, |r| {
            let subpacket_len = SubpacketLength::parse(r)?;
            let mut body = Reader::new(r.take(subpacket_len.len(), "user attribute")?);
            let typ = UserAttributeType::from(body.u8("user attribute type")?);
            Ok(match typ {
                UserAttributeType::Image => {
                    let header = ImageHeader::parse(&mut body)?;
                    Self::Image {
                        packet_header,
                        subpacket_len,
                        header,
                        data: body.rest(),
                    }
                }
                UserAttributeType::Unknown(_) => Self::Unknown {
                    packet_header,
                    subpacket_len,
                    typ,
                    data: body.rest(),
                },
            })
        })
    }

    /// A JPEG `image`.
    ///
    /// # Errors
    ///
    /// If it is longer than 4 GiB.
    pub fn new_image(image: Bytes) -> Result<Self> {
        let header = ImageHeader::V1(ImageHeaderV1::Jpeg { data: [0; 12] });
        let body_len = header
            .write_len()
            .saturating_add(image.len())
            .saturating_add(1);
        let subpacket_len = SubpacketLength::encode(u32::try_from(body_len)?);
        let len = body_len.saturating_add(subpacket_len.write_len());
        let packet_header = PacketHeader::new_fixed(Tag::UserAttribute, u32::try_from(len)?);
        Ok(Self::Image {
            packet_header,
            subpacket_len,
            header,
            data: image,
        })
    }

    /// The subpacket type.
    #[must_use]
    pub const fn typ(&self) -> UserAttributeType {
        match self {
            Self::Image { .. } => UserAttributeType::Image,
            Self::Unknown { typ, .. } => *typ,
        }
    }

    /// A positive self-certification by `signer_sec_key`, the secret half
    /// of `signer_pub_key`.
    ///
    /// # Errors
    ///
    /// If signing fails.
    pub fn sign<R, P, K>(
        &self,
        rng: R,
        signer_sec_key: &P,
        signer_pub_key: &K,
        key_pw: &Password,
    ) -> Result<SignedUserAttribute>
    where
        R: rand_core::CryptoRng + rand_core::RngCore,
        P: SigningKey,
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

    /// A certification of type `typ` by `signer` of this attribute on
    /// `subject`.
    ///
    /// # Errors
    ///
    /// If `typ` is not a certification, or signing fails.
    pub fn sign_third_party<R, P, K>(
        &self,
        rng: R,
        signer: &P,
        signer_pw: &Password,
        subject: &K,
        typ: SignatureType,
    ) -> Result<SignedUserAttribute>
    where
        R: rand_core::CryptoRng + rand_core::RngCore,
        P: SigningKey,
        K: KeyDetails + Serialize,
    {
        ensure!(
            CERTIFICATION_SIGNATURE_TYPES.contains(&typ),
            "typ must be a certifying signature type"
        );
        let sig =
            super::signature::certify(rng, signer, signer_pw, subject, typ, self.tag(), self)?;
        Ok(SignedUserAttribute::new(self.clone(), vec![sig]))
    }

    /// This attribute with `sig`.
    #[must_use]
    pub fn into_signed(self, sig: Signature) -> SignedUserAttribute {
        SignedUserAttribute::new(self, vec![sig])
    }

    const fn subpacket_len(&self) -> &SubpacketLength {
        match self {
            Self::Image { subpacket_len, .. } | Self::Unknown { subpacket_len, .. } => {
                subpacket_len
            }
        }
    }
}

impl Serialize for UserAttribute {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        self.subpacket_len().to_writer(w)?;
        match self {
            Self::Image { header, data, .. } => {
                write_u8(w, 1)?;
                header.to_writer(w)?;
                w.write_all(data)?;
            }
            Self::Unknown { typ, data, .. } => {
                write_u8(w, u8::from(*typ))?;
                w.write_all(data)?;
            }
        }
        Ok(())
    }

    fn write_len(&self) -> usize {
        let body = match self {
            Self::Image { header, data, .. } => header.write_len().saturating_add(data.len()),
            Self::Unknown { data, .. } => data.len(),
        };
        self.subpacket_len()
            .write_len()
            .saturating_add(body)
            .saturating_add(1)
    }
}

impl PacketTrait for UserAttribute {
    fn packet_header(&self) -> &PacketHeader {
        match self {
            Self::Image { packet_header, .. } | Self::Unknown { packet_header, .. } => {
                packet_header
            }
        }
    }
}
