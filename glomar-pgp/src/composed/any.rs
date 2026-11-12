//! Any armored object.

use std::io::{BufRead, BufReader, Read};

use super::{
    CleartextSignedMessage, Deserializable, DetachedSignature, Message, SignedPublicKey,
    SignedSecretKey,
};
use crate::armor::{self, BlockType, Dearmor, DearmorOptions};
use crate::errors::Result;

/// Whatever an armor block holds.
#[allow(clippy::large_enum_variant, reason = "rPGP's layout")]
#[derive(Debug)]
pub enum Any<'a> {
    /// A cleartext-signed message.
    Cleartext(CleartextSignedMessage),
    /// A public key.
    PublicKey(SignedPublicKey),
    /// A secret key.
    SecretKey(SignedSecretKey),
    /// A message.
    Message(Message<'a>),
    /// A detached signature.
    Signature(DetachedSignature),
}

impl<'a> Any<'a> {
    /// Reads armored `bytes`.
    ///
    /// # Errors
    ///
    /// If the armor or its content is invalid.
    pub fn from_armor<R: std::fmt::Debug + Read + Send + 'a>(
        bytes: R,
    ) -> Result<(Self, armor::Headers)> {
        Self::from_armor_buf(BufReader::new(bytes))
    }

    /// Reads armored `input`.
    ///
    /// # Errors
    ///
    /// If the armor or its content is invalid.
    pub fn from_string(input: &'a str) -> Result<(Self, armor::Headers)> {
        Self::from_armor_buf(input.as_bytes())
    }

    /// Reads armored `input`.
    ///
    /// # Errors
    ///
    /// If the armor or its content is invalid.
    pub fn from_armor_buf<R: BufRead + std::fmt::Debug + Send + 'a>(
        input: R,
    ) -> Result<(Self, armor::Headers)> {
        Self::from_armor_buf_with_options(input, DearmorOptions::default())
    }

    /// Reads armored `input`, dearmored with `opt`.
    ///
    /// # Errors
    ///
    /// If the armor or its content is invalid.
    pub fn from_armor_buf_with_options<R: BufRead + std::fmt::Debug + Send + 'a>(
        input: R,
        opt: DearmorOptions,
    ) -> Result<(Self, armor::Headers)> {
        let dearmor = Dearmor::with_options(input, opt);
        let limit = dearmor.max_buffer_limit();
        let (typ, headers, has_leading_data, rest) = dearmor.read_only_header()?;
        let body = |rest| BufReader::new(Dearmor::after_header(typ, headers.clone(), rest, limit));
        let any = match typ {
            BlockType::PublicKey => Self::PublicKey(SignedPublicKey::from_bytes(body(rest))?),
            BlockType::PrivateKey => Self::SecretKey(SignedSecretKey::from_bytes(body(rest))?),
            BlockType::Message => Self::Message(Message::from_bytes(body(rest))?),
            BlockType::Signature => Self::Signature(DetachedSignature::from_bytes(body(rest))?),
            BlockType::CleartextMessage => {
                ensure!(
                    !has_leading_data,
                    "must not have leading data for a cleartext message"
                );
                let (msg, headers) =
                    CleartextSignedMessage::from_armor_after_header(rest, headers, opt)?;
                return Ok((Self::Cleartext(msg), headers));
            }
            other => return Err(unimplemented_err!("unsupported block type: {other}")),
        };
        Ok((any, headers))
    }
}
