//! Secret key material, encrypted or not (RFC 9580 §5.5.3).

use std::io::Write;

use crate::crypto::checksum;
use crate::crypto::public_key::PublicKeyAlgorithm;
use crate::errors::Result;
use crate::parsing::Reader;
use crate::types::{EncryptedSecretParams, KeyVersion, PlainSecretParams, PublicParams, S2kParams};
use crate::util::write_be_u32;

/// The secret part of a secret key packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretParams {
    /// Unprotected.
    Plain(PlainSecretParams),
    /// Protected by a passphrase.
    Encrypted(EncryptedSecretParams),
}

impl SecretParams {
    /// Whether a passphrase protects it.
    #[must_use]
    pub const fn is_encrypted(&self) -> bool {
        matches!(self, Self::Encrypted(_))
    }

    /// Reads the S2K usage, parameters and material from `data`.
    ///
    /// # Errors
    ///
    /// If the input is malformed.
    pub fn from_slice(
        data: &[u8],
        version: KeyVersion,
        alg: PublicKeyAlgorithm,
        public: &PublicParams,
    ) -> Result<Self> {
        Self::parse(&mut Reader::from_slice(data), version, alg, public)
    }

    pub(crate) fn parse(
        r: &mut Reader,
        version: KeyVersion,
        alg: PublicKeyAlgorithm,
        public: &PublicParams,
    ) -> Result<Self> {
        let usage = r.u8("S2K usage")?;
        let params = S2kParams::parse(usage, version, r)?;
        params.check_secret_key(version)?;
        // LibrePGP v5 counts the material; an unprotected key's checksum follows it.
        let counted = if version == KeyVersion::V5 {
            let len = usize::try_from(r.be_u32("secret key material length")?)?;
            Some(Reader::new(r.take(len, "secret key material")?))
        } else {
            None
        };
        if params == S2kParams::Unprotected {
            let plain = match counted {
                Some(mut material) => {
                    // Over the octets as sent: GnuPG's SOS keeps zero octets.
                    let raw = material.snapshot();
                    let plain =
                        PlainSecretParams::parse(&mut material, version, alg, public, false)?;
                    ensure!(material.is_empty(), "trailing secret key material");
                    let sum = r.array::<2>("secret key checksum")?;
                    checksum::simple(sum, &raw)?;
                    plain
                }
                None => PlainSecretParams::parse(r, version, alg, public, true)?,
            };
            ensure!(r.is_empty(), "trailing secret key material");
            return Ok(Self::Plain(plain));
        }
        let data = match counted {
            Some(mut material) => {
                ensure!(r.is_empty(), "trailing secret key material");
                material.rest()
            }
            None => r.rest(),
        };
        Ok(Self::Encrypted(EncryptedSecretParams::new(data, params)))
    }

    /// The S2K usage octet.
    #[must_use]
    pub fn string_to_key_id(&self) -> u8 {
        match self {
            Self::Plain(p) => p.string_to_key_id(),
            Self::Encrypted(e) => e.string_to_key_id(),
        }
    }

    /// The checksum: of the material, or the encrypted one.
    #[must_use]
    pub fn checksum(&self) -> Vec<u8> {
        match self {
            Self::Plain(p) => p.checksum_simple(),
            Self::Encrypted(e) => e.checksum(),
        }
    }

    /// Whether the material is checked with SHA-1 (S2K usage 254).
    #[must_use]
    pub fn has_sha1_checksum(&self) -> bool {
        self.string_to_key_id() == 254
    }

    /// Writes the S2K usage, parameters and material.
    ///
    /// # Errors
    ///
    /// If writing fails.
    pub fn to_writer<W: Write>(&self, w: &mut W, version: KeyVersion) -> Result<()> {
        match self {
            Self::Plain(p) => {
                S2kParams::Unprotected.write(w, version)?;
                if version == KeyVersion::V5 {
                    write_be_u32(w, u32::try_from(p.material()?.len())?)?;
                }
                p.to_writer(w, version)
            }
            Self::Encrypted(e) => e.to_writer(w, version),
        }
    }

    /// The length [`Self::to_writer`] writes.
    #[must_use]
    pub fn write_len(&self, version: KeyVersion) -> usize {
        let count = if version == KeyVersion::V5 { 4 } else { 0 };
        match self {
            Self::Plain(p) => p
                .write_len(version)
                .saturating_add(S2kParams::Unprotected.write_len(version))
                .saturating_add(count),
            Self::Encrypted(e) => e.write_len(version).saturating_add(count),
        }
    }
}
