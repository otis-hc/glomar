//! Reading the legacy Symmetrically Encrypted Data packet.

use std::io::{self, BufRead, Read};

use super::PacketBodyReader;
use crate::composed::PlainSessionKey;
use crate::crypto::sym::CfbDecryption;
use crate::errors::Result;
use crate::packet::PacketHeader;
use crate::types::Seipdv1ReadMode;

/// The body of a Symmetrically Encrypted Data packet: ciphertext until
/// [`Self::decrypt`] (glomar: a struct, not rPGP's state enum).
#[derive(Debug)]
pub struct SymEncryptedDataReader<R: BufRead> {
    source: PacketBodyReader<R>,
    decryption: Option<CfbDecryption>,
}

impl<R: BufRead> SymEncryptedDataReader<R> {
    /// Reads `source`.
    ///
    /// # Errors
    ///
    /// Never; the signature is rPGP's.
    pub const fn new(source: PacketBodyReader<R>) -> Result<Self> {
        Ok(Self {
            source,
            decryption: None,
        })
    }

    /// Decrypts from here on with `session_key`.
    ///
    /// # Errors
    ///
    /// Unless it is a v3 or v4 session key, or if decryption already
    /// started.
    pub fn decrypt(&mut self, session_key: &PlainSessionKey) -> Result<()> {
        ensure!(self.decryption.is_none(), "already decrypting");
        let PlainSessionKey::V3_4 { sym_alg, key } = session_key else {
            bail!("SymEncryptedData needs a v3 or v4 session key");
        };
        self.decryption = Some(CfbDecryption::new(
            *sym_alg,
            false,
            Seipdv1ReadMode::Streaming,
            key.as_ref(),
        )?);
        Ok(())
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

impl<R: BufRead> BufRead for SymEncryptedDataReader<R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        match &mut self.decryption {
            Some(d) => d.fill_buf(&mut self.source),
            None => self.source.fill_buf(),
        }
    }

    fn consume(&mut self, amt: usize) {
        match &mut self.decryption {
            Some(d) => d.consume(amt),
            None => self.source.consume(amt),
        }
    }
}

impl<R: BufRead> Read for SymEncryptedDataReader<R> {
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
