//! Hashing a message's data for its signatures, one-pass or prefixed.

use std::io::{self, BufRead, Read};

use glomar::zeroize::Zeroizing;

use super::{MessageReader, PacketBodyReader};
use crate::composed::{Message, RingResult, TheRing};
use crate::errors::{Error, Result};
use crate::packet::{
    DataHasher, OnePassSignature, OpsVersionSpecific, Packet, PacketParser, PacketTrait, Signature,
    SignatureType, SignatureVersionSpecific, V5Literal,
};

const BUFFER_SIZE: usize = 8 * 1024;

/// A signature packet before the data.
#[derive(Debug)]
pub enum SignaturePacket {
    /// A One-Pass Signature; the signature follows the data.
    Ops {
        /// The packet.
        signature: OnePassSignature,
    },
    /// A signature itself.
    Signature {
        /// The packet.
        signature: Signature,
    },
}

/// A signature over the data, with its One-Pass Signature if any.
#[derive(Debug)]
pub enum FullSignaturePacket {
    /// Announced by a One-Pass Signature.
    Ops {
        /// The One-Pass Signature.
        ops: OnePassSignature,
        /// The signature.
        signature: Signature,
    },
    /// Before the data.
    Signature {
        /// The signature.
        signature: Signature,
    },
}

impl FullSignaturePacket {
    /// The signature.
    #[must_use]
    pub const fn signature(&self) -> &Signature {
        match self {
            Self::Ops { signature, .. } | Self::Signature { signature } => signature,
        }
    }
}

impl SignaturePacket {
    /// The hasher, unless the hash, version or salt is unusable; that
    /// signature then fails to verify instead of failing the message.
    fn new_hasher(&self) -> Option<DataHasher> {
        let (hash, salt, typ) = match self {
            Self::Ops { signature } => {
                let salt = match signature.version_specific() {
                    OpsVersionSpecific::V6 { salt, .. } => Some(salt.as_ref()),
                    _ => None,
                };
                (signature.hash_algorithm(), salt, signature.typ())
            }
            Self::Signature { signature } => {
                let config = signature.config()?;
                let salt = match &config.version_specific {
                    SignatureVersionSpecific::V6 { salt } => Some(salt.as_slice()),
                    _ => None,
                };
                (config.hash_alg, salt, config.typ)
            }
        };
        DataHasher::new(hash, salt, typ == SignatureType::Text).ok()
    }
}

#[derive(Debug)]
enum State {
    Reading {
        packets: Vec<SignaturePacket>,
        hashers: Vec<Option<DataHasher>>,
        started: bool,
    },
    Done {
        digests: Vec<Option<Box<[u8]>>>,
        signatures: Vec<FullSignaturePacket>,
    },
}

/// A signed message's data, hashed as it is read (glomar: a struct, not
/// rPGP's state enum).
pub struct SignatureManyReader<'a> {
    state: State,
    source: Box<Message<'a>>,
    buffer: Zeroizing<Box<[u8]>>,
    available: std::ops::Range<usize>,
}

impl std::fmt::Debug for SignatureManyReader<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignatureManyReader")
            .field("signatures", &self.num_signatures())
            .field("done", &self.is_done())
            .finish_non_exhaustive()
    }
}

impl<'a> SignatureManyReader<'a> {
    pub(crate) fn new(packets: Vec<SignaturePacket>, source: Box<Message<'a>>) -> Self {
        let hashers = packets.iter().map(SignaturePacket::new_hasher).collect();
        Self {
            state: State::Reading {
                packets,
                hashers,
                started: false,
            },
            source,
            buffer: Zeroizing::new(vec![0; BUFFER_SIZE].into_boxed_slice()),
            available: 0..0,
        }
    }

    /// The number of signatures.
    #[must_use]
    pub const fn num_signatures(&self) -> usize {
        match &self.state {
            State::Reading { packets, .. } => packets.len(),
            State::Done { digests, .. } => digests.len(),
        }
    }

    /// The number announced by One-Pass Signatures.
    #[must_use]
    pub fn num_one_pass_signatures(&self) -> usize {
        match &self.state {
            State::Reading { packets, .. } => packets
                .iter()
                .filter(|p| matches!(p, SignaturePacket::Ops { .. }))
                .count(),
            State::Done { signatures, .. } => signatures
                .iter()
                .filter(|p| matches!(p, FullSignaturePacket::Ops { .. }))
                .count(),
        }
    }

    /// The number before the data.
    #[must_use]
    pub fn num_regular_signatures(&self) -> usize {
        self.num_signatures()
            .saturating_sub(self.num_one_pass_signatures())
    }

    /// The hash for signature `index`, once the data was read.
    #[must_use]
    pub fn hash(&self, index: usize) -> Option<&[u8]> {
        match &self.state {
            State::Done { digests, .. } => digests.get(index)?.as_deref(),
            State::Reading { .. } => None,
        }
    }

    /// Signature `index`, once the data was read.
    pub fn signature(&self, index: usize) -> Option<&Signature> {
        match &self.state {
            State::Done { signatures, .. } => {
                signatures.get(index).map(FullSignaturePacket::signature)
            }
            State::Reading { .. } => None,
        }
    }

    /// The signatures, once the data was read.
    #[must_use]
    pub fn signatures(&self) -> Option<&[FullSignaturePacket]> {
        match &self.state {
            State::Done { signatures, .. } => Some(signatures),
            State::Reading { .. } => None,
        }
    }

    /// The signed message.
    #[must_use]
    pub fn get_ref(&self) -> &Message<'a> {
        &self.source
    }

    /// The signed message.
    pub fn get_mut(&mut self) -> &mut Message<'a> {
        &mut self.source
    }

    /// The innermost packet body.
    #[must_use]
    pub fn into_inner(self) -> PacketBodyReader<MessageReader<'a>> {
        self.source.into_inner()
    }

    /// Whether the data and signatures were read.
    #[must_use]
    pub const fn is_done(&self) -> bool {
        matches!(self.state, State::Done { .. })
    }

    pub(crate) fn decompress(self) -> Result<Self> {
        ensure!(
            matches!(self.state, State::Reading { started: false, .. }),
            "cannot decompress message that has already been read from"
        );
        Ok(Self {
            source: Box::new(self.source.decompress()?),
            ..self
        })
    }

    pub(crate) fn decrypt_the_ring(
        self,
        ring: TheRing<'_>,
        abort_early: bool,
    ) -> Result<(Self, RingResult)> {
        ensure!(
            matches!(self.state, State::Reading { started: false, .. }),
            "cannot decrypt message that has already been read from"
        );
        let (source, result) = self.source.decrypt_the_ring(ring, abort_early)?;
        Ok((
            Self {
                source: Box::new(source),
                ..self
            },
            result,
        ))
    }

    fn fill_inner(&mut self) -> io::Result<()> {
        if !self.available.is_empty() {
            return Ok(());
        }
        let State::Reading {
            hashers, started, ..
        } = &mut self.state
        else {
            return Ok(());
        };
        *started = true;
        let n = self.source.read(&mut self.buffer)?;
        self.available = 0..n;
        let data = self.buffer.get(..n).unwrap_or_default();
        for hasher in hashers.iter_mut().flatten() {
            hasher.update(data);
        }
        if n == 0 {
            self.finish().map_err(io::Error::other)?;
        }
        Ok(())
    }

    /// Reads the signatures after the data and closes the digests.
    fn finish(&mut self) -> Result<()> {
        let State::Reading {
            packets, hashers, ..
        } = std::mem::replace(
            &mut self.state,
            State::Done {
                digests: Vec::new(),
                signatures: Vec::new(),
            },
        )
        else {
            return Ok(());
        };
        let literal = self.source.literal_data_header().cloned();
        let num_ops = packets
            .iter()
            .filter(|p| matches!(p, SignaturePacket::Ops { .. }))
            .count();
        let mut trailing = Vec::with_capacity(num_ops);
        let stream = self.source.get_mut().get_mut();
        let mut parser = PacketParser::new(stream);
        while trailing.len() < num_ops {
            let packet = match parser.next() {
                None => {
                    return Err(Error::IO {
                        source: io::ErrorKind::UnexpectedEof.into(),
                        backtrace: None,
                    });
                }
                Some(Ok(Packet::Marker(_) | Packet::Padding(_))) => continue,
                Some(Err(Error::InvalidPacketContent { source }))
                    if matches!(*source, Error::Unsupported { .. }) =>
                {
                    continue;
                }
                Some(packet) => packet?,
            };
            match packet {
                Packet::Signature(sig) => trailing.push(sig),
                other => bail!("missing signature packet, found {:?} instead", other.tag()),
            }
        }
        let literal = literal
            .as_ref()
            .map_or(V5Literal::Detached, V5Literal::Header);
        let mut digests = Vec::with_capacity(packets.len());
        let mut signatures = Vec::with_capacity(packets.len());
        for (hasher, packet) in hashers.into_iter().zip(packets) {
            let (signature, ops) = match packet {
                // One-pass signatures nest: the last announced comes first.
                SignaturePacket::Ops { signature: ops } => {
                    let sig = trailing
                        .pop()
                        .ok_or_else(|| format_err!("missing signature packet"))?;
                    (sig, Some(ops))
                }
                SignaturePacket::Signature { signature } => (signature, None),
            };
            let announced = ops.as_ref().is_none_or(|ops| ops.matches(&signature));
            let hash = match (hasher, signature.config()) {
                (Some(hasher), Some(config)) if announced => {
                    Some(hasher.finish(config, literal)?.into_boxed_slice())
                }
                _ => None,
            };
            digests.push(hash);
            signatures.push(match ops {
                Some(ops) => FullSignaturePacket::Ops { ops, signature },
                None => FullSignaturePacket::Signature { signature },
            });
        }
        self.state = State::Done {
            digests,
            signatures,
        };
        Ok(())
    }
}

impl BufRead for SignatureManyReader<'_> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        self.fill_inner()?;
        Ok(self.buffer.get(self.available.clone()).unwrap_or_default())
    }

    fn consume(&mut self, amt: usize) {
        self.available.start = self
            .available
            .start
            .saturating_add(amt)
            .min(self.available.end);
    }
}

impl Read for SignatureManyReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        super::read_buffered(self, buf)
    }
}
