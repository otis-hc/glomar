//! LibrePGP's OCB Encrypted Data packet, tag 20 (draft-koch-librepgp-05
//! §5.16), as GnuPG writes it.

use std::io::{BufRead, Write};

use bytes::Bytes;

use super::simple::packet_trait;
use super::{PacketHeader, parse_body};
use crate::crypto::aead::{AeadAlgorithm, ChunkSize};
use crate::crypto::sym::SymmetricKeyAlgorithm;
use crate::errors::Result;
use crate::parsing::{Reader, read_exact};
use crate::ser::Serialize;
use crate::types::Tag;

/// The parameters before the ciphertext.
#[derive(Clone, PartialEq, Eq)]
pub struct GnupgAeadDataConfig {
    /// The cipher.
    pub sym_alg: SymmetricKeyAlgorithm,
    /// The AEAD mode: OCB.
    pub aead: AeadAlgorithm,
    /// The chunk size.
    pub chunk_size: ChunkSize,
    /// The starting IV.
    pub iv: Bytes,
}

impl std::fmt::Debug for GnupgAeadDataConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GnupgAeadDataConfig")
            .field("sym_alg", &self.sym_alg)
            .field("aead", &self.aead)
            .field("chunk_size", &self.chunk_size)
            .field("iv", &crate::util::hex(&self.iv))
            .finish()
    }
}

impl GnupgAeadDataConfig {
    /// Reads the parameters.
    ///
    /// # Errors
    ///
    /// For versions other than 1 or modes other than OCB.
    pub fn try_from_reader<R: BufRead>(mut data: R) -> Result<Self> {
        let mut head = read_exact(&mut data, 4)?;
        let aead = AeadAlgorithm::from(head.get(2).copied().unwrap_or_default());
        head.extend(read_exact(&mut data, aead.iv_size())?);
        Self::parse(&mut Reader::new(head.into()))
    }

    pub(crate) fn parse(r: &mut Reader) -> Result<Self> {
        let version = r.u8("OCB packet version")?;
        ensure!(version == 1, "GnupgAead version {version} is unsupported");
        let sym_alg = SymmetricKeyAlgorithm::from(r.u8("cipher")?);
        let aead = AeadAlgorithm::from(r.u8("AEAD mode")?);
        ensure!(
            aead == AeadAlgorithm::Ocb,
            "GnupgAead AEAD mode {aead:?} is unsupported"
        );
        let chunk_size = ChunkSize::try_from(r.u8("chunk size")?)
            .map_err(|c| format_err!("invalid chunk size {c}"))?;
        let iv = r.take(aead.iv_size(), "IV")?;
        Ok(Self {
            sym_alg,
            aead,
            chunk_size,
            iv,
        })
    }
}

impl Serialize for GnupgAeadDataConfig {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        w.write_all(&[
            1,
            self.sym_alg.into(),
            self.aead.into(),
            self.chunk_size.into(),
        ])?;
        Ok(w.write_all(&self.iv)?)
    }

    fn write_len(&self) -> usize {
        self.iv.len().saturating_add(4)
    }
}

/// An OCB Encrypted Data packet, held whole.
#[derive(Clone, PartialEq, Eq)]
pub struct GnupgAeadData {
    packet_header: PacketHeader,
    config: GnupgAeadDataConfig,
    data: Bytes,
}

impl std::fmt::Debug for GnupgAeadData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GnupgAeadData")
            .field("packet_header", &self.packet_header)
            .field("config", &self.config)
            .field("len", &self.data.len())
            .finish()
    }
}

impl GnupgAeadData {
    /// Reads the body.
    ///
    /// # Errors
    ///
    /// If the parameters are malformed or unsupported.
    pub fn try_from_reader<B: BufRead>(packet_header: PacketHeader, input: B) -> Result<Self> {
        ensure!(packet_header.tag() == Tag::GnupgAeadData, "invalid tag");
        parse_body(input, |r| {
            let config = GnupgAeadDataConfig::parse(r)?;
            Ok(Self {
                packet_header,
                config,
                data: r.rest(),
            })
        })
    }
}

impl Serialize for GnupgAeadData {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        self.config.to_writer(w)?;
        Ok(w.write_all(&self.data)?)
    }

    fn write_len(&self) -> usize {
        self.config.write_len().saturating_add(self.data.len())
    }
}

packet_trait!(GnupgAeadData);
