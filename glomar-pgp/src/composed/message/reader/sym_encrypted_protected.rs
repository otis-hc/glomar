//! Reading the SEIPD and OCB Encrypted Data packets.

use std::io::{self, BufRead, Read};

use super::{DebugBufRead, PacketBodyReader};
use crate::composed::PlainSessionKey;
use crate::crypto::aead::AeadDecryption;
use crate::crypto::sym::CfbDecryption;
use crate::errors::{Error, Result};
use crate::packet::{
    GnupgAeadDataConfig, PacketHeader, ProtectedDataConfig, SymEncryptedProtectedDataConfig,
};
use crate::types::Seipdv1ReadMode;

enum Decryption {
    /// Not decrypting; reads return the ciphertext.
    None,
    Cfb(Box<CfbDecryption>),
    Aead(Box<AeadDecryption>),
}

impl std::fmt::Debug for Decryption {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::None => "None",
            Self::Cfb(_) => "Cfb",
            Self::Aead(_) => "Aead",
        })
    }
}

/// The body of a SEIPD or OCB Encrypted Data packet.
#[derive(Debug)]
pub struct SymEncryptedProtectedDataReader<R: DebugBufRead> {
    config: ProtectedDataConfig,
    source: PacketBodyReader<R>,
    decryption: Decryption,
    /// Ciphertext read by [`Self::decrypt_first`]'s trials, not yet used.
    pending: io::Cursor<Vec<u8>>,
    started: bool,
}

impl<R: DebugBufRead> SymEncryptedProtectedDataReader<R> {
    /// Reads a SEIPD body's parameters.
    ///
    /// # Errors
    ///
    /// If they are malformed.
    pub fn new(mut source: PacketBodyReader<R>) -> Result<Self> {
        let config = ProtectedDataConfig::Seipd(SymEncryptedProtectedDataConfig::try_from_reader(
            &mut source,
        )?);
        Ok(Self {
            config,
            source,
            decryption: Decryption::None,
            pending: io::Cursor::default(),
            started: false,
        })
    }

    /// Reads an OCB Encrypted Data body's parameters.
    ///
    /// # Errors
    ///
    /// If they are malformed.
    pub fn new_gnupg_aead(mut source: PacketBodyReader<R>) -> Result<Self> {
        let config =
            ProtectedDataConfig::GnupgAead(GnupgAeadDataConfig::try_from_reader(&mut source)?);
        Ok(Self {
            config,
            source,
            decryption: Decryption::None,
            pending: io::Cursor::default(),
            started: false,
        })
    }

    /// Decrypts with `session_key` from here on.
    ///
    /// # Errors
    ///
    /// After reading started, or for a key that does not fit the packet.
    pub fn decrypt(
        &mut self,
        session_key: &PlainSessionKey,
        seipdv1_read_mode: Seipdv1ReadMode,
    ) -> Result<()> {
        ensure!(
            !self.started && matches!(self.decryption, Decryption::None),
            "cannot decrypt after starting to read"
        );
        self.decryption = decryption(&self.config, session_key, seipdv1_read_mode)?;
        Ok(())
    }

    /// Decrypts with the first of `keys` whose first plaintext
    /// authenticates, returning its index; the ciphertext read on the way
    /// is replayed. Wrong keys from checksum-less SKESKs fail here.
    ///
    /// SEIPDv1 authenticates only in [`Seipdv1ReadMode::CheckFirst`],
    /// holding the ciphertext too; AEAD needs its first chunk.
    pub(crate) fn decrypt_first(
        &mut self,
        keys: &[&PlainSessionKey],
        seipdv1_read_mode: Seipdv1ReadMode,
    ) -> Result<usize> {
        ensure!(
            !self.started && matches!(self.decryption, Decryption::None),
            "cannot decrypt after starting to read"
        );
        ensure!(
            !matches!(
                (&self.config, seipdv1_read_mode),
                (
                    ProtectedDataConfig::Seipd(SymEncryptedProtectedDataConfig::V1),
                    Seipdv1ReadMode::Streaming
                )
            ),
            "several session keys, and streaming SEIPDv1 cannot tell them apart"
        );
        let mut seen = Vec::new();
        let mut first_err = None;
        for (index, key) in keys.iter().enumerate() {
            let mut replay = Replay {
                seen: &mut seen,
                pos: 0,
                source: &mut self.source,
            };
            let trial = decryption(&self.config, key, seipdv1_read_mode).and_then(|mut d| {
                match &mut d {
                    Decryption::None => {}
                    Decryption::Cfb(c) => _ = c.fill_buf(&mut replay)?,
                    Decryption::Aead(a) => _ = a.fill_buf(&mut replay)?,
                }
                Ok(d)
            });
            match trial {
                Ok(d) => {
                    let pos = replay.pos;
                    self.decryption = d;
                    self.pending = io::Cursor::new(seen.split_off(pos));
                    return Ok(index);
                }
                Err(e) => {
                    first_err.get_or_insert(e);
                }
            }
        }
        Err(first_err.unwrap_or(Error::MissingKey))
    }

    /// The parameters.
    pub const fn config(&self) -> &ProtectedDataConfig {
        &self.config
    }

    /// Whether the plaintext was read to its end.
    pub fn is_done(&self) -> bool {
        match &self.decryption {
            Decryption::None => self.source.is_done(),
            Decryption::Cfb(d) => d.is_done(),
            Decryption::Aead(d) => d.is_done(),
        }
    }

    /// The packet body.
    pub fn into_inner(self) -> PacketBodyReader<R> {
        self.source
    }

    /// The packet body.
    pub const fn get_mut(&mut self) -> &mut PacketBodyReader<R> {
        &mut self.source
    }

    /// The packet header.
    pub const fn packet_header(&self) -> PacketHeader {
        self.source.packet_header()
    }
}

impl<R: DebugBufRead> BufRead for SymEncryptedProtectedDataReader<R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        self.started = true;
        let mut source = (&mut self.pending).chain(&mut self.source);
        match &mut self.decryption {
            Decryption::None => self.source.fill_buf(),
            Decryption::Cfb(d) => d.fill_buf(&mut source),
            Decryption::Aead(d) => d.fill_buf(&mut source),
        }
    }

    fn consume(&mut self, amt: usize) {
        match &mut self.decryption {
            Decryption::None => self.source.consume(amt),
            Decryption::Cfb(d) => d.consume(amt),
            Decryption::Aead(d) => d.consume(amt),
        }
    }
}

impl<R: DebugBufRead> Read for SymEncryptedProtectedDataReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let available = self.fill_buf()?;
        let n = available.len().min(buf.len());
        buf.get_mut(..n)
            .unwrap_or_default()
            .copy_from_slice(available.get(..n).unwrap_or_default());
        self.consume(n);
        Ok(n)
    }
}

fn decryption(
    config: &ProtectedDataConfig,
    session_key: &PlainSessionKey,
    seipdv1_read_mode: Seipdv1ReadMode,
) -> Result<Decryption> {
    Ok(match (config, session_key) {
        (
            ProtectedDataConfig::Seipd(SymEncryptedProtectedDataConfig::V1),
            PlainSessionKey::V3_4 { sym_alg, key },
        ) => Decryption::Cfb(Box::new(CfbDecryption::new(
            *sym_alg,
            true,
            seipdv1_read_mode,
            key.as_ref(),
        )?)),
        (
            ProtectedDataConfig::Seipd(SymEncryptedProtectedDataConfig::V1),
            PlainSessionKey::V5 { .. },
        ) => {
            return Err(unsupported_err!(
                "v5 session keys are unsupported with SEIPD v1 edata"
            ));
        }
        (
            ProtectedDataConfig::Seipd(SymEncryptedProtectedDataConfig::V1),
            PlainSessionKey::V6 { .. },
        ) => {
            bail!("v6 session keys are not allowed with SEIPD v1 edata")
        }
        (
            ProtectedDataConfig::Seipd(SymEncryptedProtectedDataConfig::V2 {
                sym_alg,
                aead,
                chunk_size,
                salt,
            }),
            key,
        ) => {
            let PlainSessionKey::V6 { key } = key else {
                bail!("only v6 session keys are allowed with SEIPD v2 edata");
            };
            ensure!(
                key.len() == sym_alg.key_size(),
                "Unexpected session key length for {sym_alg:?}"
            );
            Decryption::Aead(Box::new(AeadDecryption::rfc9580(
                *sym_alg,
                *aead,
                *chunk_size,
                salt,
                key.as_ref(),
            )?))
        }
        (
            ProtectedDataConfig::GnupgAead(GnupgAeadDataConfig {
                sym_alg,
                aead,
                chunk_size,
                iv,
            }),
            key,
        ) => {
            let key = match key {
                PlainSessionKey::V3_4 { sym_alg: alg, key } => {
                    ensure!(alg == sym_alg, "Mismatching symmetric key algorithm");
                    key
                }
                PlainSessionKey::V5 { key } => key,
                PlainSessionKey::V6 { .. } => {
                    bail!("v6 session keys are not allowed with GnupgAead edata")
                }
            };
            ensure!(
                key.len() == sym_alg.key_size(),
                "Unexpected session key length for {sym_alg:?}"
            );
            Decryption::Aead(Box::new(AeadDecryption::gnupg(
                *sym_alg,
                *aead,
                *chunk_size,
                iv,
                key.as_ref(),
            )?))
        }
    })
}

/// Serves the ciphertext `seen` so far, then records more from `source`.
struct Replay<'s, R> {
    seen: &'s mut Vec<u8>,
    pos: usize,
    source: &'s mut R,
}

impl<R: BufRead> Read for Replay<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = {
            let available = self.fill_buf()?;
            let n = available.len().min(buf.len());
            buf.get_mut(..n)
                .unwrap_or_default()
                .copy_from_slice(available.get(..n).unwrap_or_default());
            n
        };
        self.consume(n);
        Ok(n)
    }
}

impl<R: BufRead> BufRead for Replay<'_, R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.pos >= self.seen.len() {
            let buf = self.source.fill_buf()?;
            let n = buf.len();
            self.seen.extend_from_slice(buf);
            self.source.consume(n);
        }
        Ok(self.seen.get(self.pos..).unwrap_or_default())
    }

    fn consume(&mut self, amt: usize) {
        self.pos = self.pos.saturating_add(amt).min(self.seen.len());
    }
}
