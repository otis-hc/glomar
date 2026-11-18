//! The Symmetrically Encrypted (Integrity Protected) Data packets (RFC
//! 9580 §5.7, §5.13).

use std::io::{self, BufRead, Read, Write};

use bytes::Bytes;

use super::simple::packet_trait;
use super::{GnupgAeadDataConfig, PacketHeader, parse_body};
use crate::crypto::aead::{AeadAlgorithm, ChunkSize, StreamEncryptor};
use crate::crypto::sym::SymmetricKeyAlgorithm;
use crate::errors::Result;
use crate::parsing::{Reader, read_exact};
use crate::ser::Serialize;
use crate::types::{Seipdv1ReadMode, Tag};

/// The parameters of a SEIPD packet.
#[derive(Clone, PartialEq, Eq)]
pub enum SymEncryptedProtectedDataConfig {
    /// Version 1: CFB with a SHA-1 MDC.
    V1,
    /// Version 2: chunked AEAD.
    V2 {
        /// The cipher.
        sym_alg: SymmetricKeyAlgorithm,
        /// The AEAD mode.
        aead: AeadAlgorithm,
        /// The chunk size.
        chunk_size: ChunkSize,
        /// The salt of the key derivation.
        salt: [u8; 32],
    },
}

impl std::fmt::Debug for SymEncryptedProtectedDataConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::V1 => f.write_str("V1"),
            Self::V2 {
                sym_alg,
                aead,
                chunk_size,
                salt,
            } => f
                .debug_struct("V2")
                .field("sym_alg", sym_alg)
                .field("aead", aead)
                .field("chunk_size", chunk_size)
                .field("salt", &crate::util::hex(salt))
                .finish(),
        }
    }
}

impl SymEncryptedProtectedDataConfig {
    /// Reads the parameters.
    ///
    /// # Errors
    ///
    /// For unknown versions or chunk sizes.
    pub fn try_from_reader<R: BufRead>(mut data: R) -> Result<Self> {
        let mut head = read_exact(&mut data, 1)?;
        if head == [2] {
            head.extend(read_exact(&mut data, 35)?);
        }
        Self::parse(&mut Reader::new(head.into()))
    }

    pub(crate) fn parse(r: &mut Reader) -> Result<Self> {
        match r.u8("SEIPD version")? {
            1 => Ok(Self::V1),
            2 => {
                let sym_alg = SymmetricKeyAlgorithm::from(r.u8("cipher")?);
                let aead = AeadAlgorithm::from(r.u8("AEAD mode")?);
                let chunk_size = ChunkSize::try_from(r.u8("chunk size")?).map_err(|_| {
                    crate::errors::Error::InvalidInput {
                        backtrace: crate::errors::backtrace(),
                    }
                })?;
                Ok(Self::V2 {
                    sym_alg,
                    aead,
                    chunk_size,
                    salt: r.array("salt")?,
                })
            }
            v => bail!("unknown SymEncryptedProtectedData version {v}"),
        }
    }
}

impl Serialize for SymEncryptedProtectedDataConfig {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        match self {
            Self::V1 => w.write_all(&[1])?,
            Self::V2 {
                sym_alg,
                aead,
                chunk_size,
                salt,
            } => {
                w.write_all(&[2, (*sym_alg).into(), (*aead).into(), (*chunk_size).into()])?;
                w.write_all(salt)?;
            }
        }
        Ok(())
    }

    fn write_len(&self) -> usize {
        match self {
            Self::V1 => 1,
            Self::V2 { .. } => 36,
        }
    }
}

/// The parameters of either protected data packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtectedDataConfig {
    /// A SEIPD packet's.
    Seipd(SymEncryptedProtectedDataConfig),
    /// An OCB Encrypted Data packet's.
    GnupgAead(GnupgAeadDataConfig),
}

/// A SEIPD packet, held whole.
#[derive(Clone, PartialEq, Eq)]
pub struct SymEncryptedProtectedData {
    packet_header: PacketHeader,
    config: SymEncryptedProtectedDataConfig,
    data: Bytes,
}

impl std::fmt::Debug for SymEncryptedProtectedData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SymEncryptedProtectedData")
            .field("packet_header", &self.packet_header)
            .field("config", &self.config)
            .field("len", &self.data.len())
            .finish()
    }
}

impl SymEncryptedProtectedData {
    /// Reads the body.
    ///
    /// # Errors
    ///
    /// If the parameters are malformed.
    pub fn try_from_reader<B: BufRead>(packet_header: PacketHeader, input: B) -> Result<Self> {
        ensure!(
            packet_header.tag() == Tag::SymEncryptedProtectedData,
            "invalid tag"
        );
        parse_body(input, |r| {
            let config = SymEncryptedProtectedDataConfig::parse(r)?;
            Ok(Self {
                packet_header,
                config,
                data: r.rest(),
            })
        })
    }

    fn new(config: SymEncryptedProtectedDataConfig, data: Bytes) -> Result<Self> {
        let len = u32::try_from(config.write_len().saturating_add(data.len()))?;
        Ok(Self {
            packet_header: PacketHeader::new_fixed(Tag::SymEncryptedProtectedData, len),
            config,
            data,
        })
    }

    /// Encrypts `plaintext` with `key` in a v1 packet.
    ///
    /// # Errors
    ///
    /// If encryption fails.
    pub fn encrypt_seipdv1<R: rand_core::CryptoRng + rand_core::RngCore>(
        rng: R,
        alg: SymmetricKeyAlgorithm,
        key: &[u8],
        plaintext: &[u8],
    ) -> Result<Self> {
        Self::new(
            SymEncryptedProtectedDataConfig::V1,
            alg.encrypt_protected(rng, key, plaintext)?.into(),
        )
    }

    /// Encrypts `plaintext` with `session_key` in a v2 packet, the salt
    /// from `rng`.
    ///
    /// # Errors
    ///
    /// If encryption fails.
    pub fn encrypt_seipdv2<R: rand_core::CryptoRng + rand_core::RngCore>(
        mut rng: R,
        sym_alg: SymmetricKeyAlgorithm,
        aead: AeadAlgorithm,
        chunk_size: ChunkSize,
        session_key: &[u8],
        plaintext: &[u8],
    ) -> Result<Self> {
        let mut salt = [0; 32];
        rng.fill_bytes(&mut salt);
        let mut out = Vec::new();
        StreamEncryptor::new(sym_alg, aead, chunk_size, session_key, salt, plaintext)?
            .read_to_end(&mut out)?;
        Self::new(
            SymEncryptedProtectedDataConfig::V2 {
                sym_alg,
                aead,
                chunk_size,
                salt,
            },
            out.into(),
        )
    }

    /// A reader of the v2 ciphertext of `source`.
    ///
    /// # Errors
    ///
    /// For an unsupported mode or a key of the wrong length.
    pub fn encrypt_seipdv2_stream<R: Read>(
        sym_alg: SymmetricKeyAlgorithm,
        aead: AeadAlgorithm,
        chunk_size: ChunkSize,
        session_key: &[u8],
        salt: [u8; 32],
        source: R,
    ) -> Result<StreamEncryptor<R>> {
        Ok(StreamEncryptor::new(
            sym_alg,
            aead,
            chunk_size,
            session_key,
            salt,
            source,
        )?)
    }

    /// The ciphertext.
    #[must_use]
    pub const fn data(&self) -> &Bytes {
        &self.data
    }

    /// The version, 1 or 2.
    #[must_use]
    pub const fn version(&self) -> usize {
        match self.config {
            SymEncryptedProtectedDataConfig::V1 => 1,
            SymEncryptedProtectedDataConfig::V2 { .. } => 2,
        }
    }

    /// The parameters.
    #[must_use]
    pub const fn config(&self) -> &SymEncryptedProtectedDataConfig {
        &self.config
    }

    /// Decrypts with `session_key`; v1 needs its cipher, `sym_alg`.
    ///
    /// # Errors
    ///
    /// If the key is wrong or the data was modified.
    pub fn decrypt(
        &self,
        session_key: &[u8],
        sym_alg: Option<SymmetricKeyAlgorithm>,
        seipdv1_read_mode: Seipdv1ReadMode,
    ) -> Result<Vec<u8>> {
        let mut decryptor = match &self.config {
            SymEncryptedProtectedDataConfig::V1 => {
                let sym_alg =
                    sym_alg.ok_or_else(|| format_err!("SEIPDv1 needs the session key's cipher"))?;
                StreamDecryptor::v1(sym_alg, seipdv1_read_mode, session_key, self.data.as_ref())?
            }
            SymEncryptedProtectedDataConfig::V2 {
                sym_alg,
                aead,
                chunk_size,
                salt,
            } => {
                ensure!(
                    session_key.len() == sym_alg.key_size(),
                    "Unexpected session key length for {sym_alg:?}"
                );
                StreamDecryptor::v2(
                    *sym_alg,
                    *aead,
                    *chunk_size,
                    salt,
                    session_key,
                    self.data.as_ref(),
                )?
            }
        };
        // The plaintext is shorter than the ciphertext, so `out` never grows
        // and leaves no copy behind.
        let mut out = Vec::with_capacity(self.data.len());
        decryptor.read_to_end(&mut out)?;
        Ok(out)
    }
}

impl Serialize for SymEncryptedProtectedData {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        self.config.to_writer(w)?;
        Ok(w.write_all(&self.data)?)
    }

    fn write_len(&self) -> usize {
        self.config.write_len().saturating_add(self.data.len())
    }
}

/// A legacy Symmetrically Encrypted Data packet, held whole.
#[derive(Clone, PartialEq, Eq)]
pub struct SymEncryptedData {
    packet_header: PacketHeader,
    data: Bytes,
}

impl std::fmt::Debug for SymEncryptedData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SymEncryptedData")
            .field("packet_header", &self.packet_header)
            .field("len", &self.data.len())
            .finish()
    }
}

impl SymEncryptedData {
    /// Reads the body.
    ///
    /// # Errors
    ///
    /// If reading fails.
    pub fn try_from_reader<B: BufRead>(packet_header: PacketHeader, input: B) -> Result<Self> {
        let data = parse_body(input, |r| Ok(r.rest()))?;
        Ok(Self {
            packet_header,
            data,
        })
    }

    /// The ciphertext.
    #[must_use]
    pub fn data(&self) -> &[u8] {
        &self.data
    }
}

impl Serialize for SymEncryptedData {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        Ok(w.write_all(&self.data)?)
    }

    fn write_len(&self) -> usize {
        self.data.len()
    }
}

packet_trait!(SymEncryptedProtectedData, SymEncryptedData);

/// A decrypting reader of any protected data packet.
#[derive(Debug)]
pub enum StreamDecryptor<R: BufRead> {
    /// SEIPDv1.
    V1(crate::crypto::sym::StreamDecryptor<R>),
    /// OCB Encrypted Data.
    GnupgAead(crate::crypto::aead::StreamDecryptor<R>),
    /// SEIPDv2.
    V2(crate::crypto::aead::StreamDecryptor<R>),
}

impl<R: BufRead> StreamDecryptor<R> {
    /// Decrypts a SEIPDv1 body.
    ///
    /// # Errors
    ///
    /// For a key of the wrong length.
    pub fn v1(
        sym_alg: SymmetricKeyAlgorithm,
        seipdv1_read_mode: Seipdv1ReadMode,
        key: &[u8],
        source: R,
    ) -> Result<Self> {
        Ok(Self::V1(sym_alg.stream_decryptor_protected(
            seipdv1_read_mode,
            key,
            source,
        )?))
    }

    /// Decrypts an OCB Encrypted Data body.
    ///
    /// # Errors
    ///
    /// For an unsupported mode, or a key or IV of the wrong length.
    pub fn gnupg_aead(
        sym_alg: SymmetricKeyAlgorithm,
        aead: AeadAlgorithm,
        chunk_size: ChunkSize,
        key: &[u8],
        iv: &[u8],
        source: R,
    ) -> Result<Self> {
        Ok(Self::GnupgAead(
            crate::crypto::aead::StreamDecryptor::new_gnupg(
                sym_alg, aead, chunk_size, iv, key, source,
            )?,
        ))
    }

    /// Decrypts a SEIPDv2 body.
    ///
    /// # Errors
    ///
    /// For an unsupported mode or a key of the wrong length.
    pub fn v2(
        sym_alg: SymmetricKeyAlgorithm,
        aead: AeadAlgorithm,
        chunk_size: ChunkSize,
        salt: &[u8; 32],
        key: &[u8],
        source: R,
    ) -> Result<Self> {
        Ok(Self::V2(crate::crypto::aead::StreamDecryptor::new_rfc9580(
            sym_alg, aead, chunk_size, salt, key, source,
        )?))
    }

    /// The ciphertext source.
    pub fn into_inner(self) -> R {
        match self {
            Self::V1(r) => r.into_inner(),
            Self::GnupgAead(r) | Self::V2(r) => r.into_inner(),
        }
    }

    /// The ciphertext source.
    pub const fn get_ref(&self) -> &R {
        match self {
            Self::V1(r) => r.get_ref(),
            Self::GnupgAead(r) | Self::V2(r) => r.get_ref(),
        }
    }

    /// The ciphertext source.
    pub const fn get_mut(&mut self) -> &mut R {
        match self {
            Self::V1(r) => r.get_mut(),
            Self::GnupgAead(r) | Self::V2(r) => r.get_mut(),
        }
    }
}

impl<R: BufRead> BufRead for StreamDecryptor<R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        match self {
            Self::V1(r) => r.fill_buf(),
            Self::GnupgAead(r) | Self::V2(r) => r.fill_buf(),
        }
    }

    fn consume(&mut self, amt: usize) {
        match self {
            Self::V1(r) => r.consume(amt),
            Self::GnupgAead(r) | Self::V2(r) => r.consume(amt),
        }
    }
}

impl<R: BufRead> Read for StreamDecryptor<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::V1(r) => r.read(buf),
            Self::GnupgAead(r) | Self::V2(r) => r.read(buf),
        }
    }
}
