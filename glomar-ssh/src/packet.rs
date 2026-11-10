//! The binary packet protocol (RFC 4253 §6) and its protection: OpenSSH's
//! ChaCha20-Poly1305, AES-GCM (RFC 5647), and AES-CTR with HMAC, either
//! encrypt-then-MAC (OpenSSH's `PROTOCOL` §1.5) or RFC 4253's MAC-then-
//! encrypt.

use glomar::aead::chacha20_poly1305_openssh as chacha;
use glomar::aead::{Aad, LessSafeKey, Nonce, UnboundKey};
use glomar::cipher::{EncryptingKey, EncryptionContext, UnboundCipherKey};
use glomar::hmac;
use zeroize::Zeroizing;

use crate::cipher::Mode;
use crate::{Error, cipher, mac};

/// OpenSSH's `PACKET_MAX_SIZE`; RFC 4253 §6.1 requires 35000.
pub(crate) const MAX_PACKET_LEN: usize = 256 * 1024;
const MIN_PADDING: usize = 4;

/// Key material for one direction, from RFC 4253 §7.2.
pub(crate) struct DirectionKeys {
    pub(crate) cipher: cipher::Name,
    pub(crate) mac: mac::Name,
    pub(crate) iv: Zeroizing<Vec<u8>>,
    pub(crate) key: Zeroizing<Vec<u8>>,
    pub(crate) mac_key: Zeroizing<Vec<u8>>,
}

impl DirectionKeys {
    /// The lengths of IV, key and MAC key to derive.
    pub(crate) fn lengths(cipher: cipher::Name, mac: mac::Name) -> Result<[usize; 3], Error> {
        let mode = cipher.mode().ok_or(Error::UnknownAlgo)?;
        let mac_len = if mode.is_aead() {
            0
        } else {
            mac.hmac()
                .ok_or(Error::UnknownAlgo)?
                .0
                .digest_algorithm()
                .output_len()
        };
        Ok([mode.iv_len(), mode.key_len(), mac_len])
    }
}

pub(crate) struct Mac {
    key: hmac::Key,
    etm: bool,
    len: usize,
}

impl Mac {
    fn new(name: mac::Name, key: &[u8]) -> Result<Self, Error> {
        let (alg, etm) = name.hmac().ok_or(Error::UnknownAlgo)?;
        Ok(Self {
            key: hmac::Key::new(alg, key),
            etm,
            len: alg.digest_algorithm().output_len(),
        })
    }

    fn context(&self, seq: u32, data: &[u8]) -> hmac::Context {
        let mut ctx = hmac::Context::with_key(&self.key);
        ctx.update(&seq.to_be_bytes());
        ctx.update(data);
        ctx
    }

    fn verify(&self, seq: u32, data: &[u8], tag: &[u8]) -> Result<(), Error> {
        let computed = self.context(seq, data).sign();
        glomar::constant_time::verify_slices_are_equal(computed.as_ref(), tag)
            .map_err(|_| Error::PacketAuth)
    }
}

/// AES-CTR with a counter carried across packets.
pub(crate) struct Ctr {
    key: EncryptingKey,
    counter: u128,
    mac: Mac,
}

impl Ctr {
    fn new(alg: &'static glomar::cipher::Algorithm, keys: &DirectionKeys) -> Result<Self, Error> {
        let iv: [u8; 16] = keys
            .iv
            .as_slice()
            .try_into()
            .map_err(|_| Error::Inconsistent)?;
        Ok(Self {
            key: EncryptingKey::ctr(UnboundCipherKey::new(alg, &keys.key)?)?,
            counter: u128::from_be_bytes(iv),
            mac: Mac::new(keys.mac, &keys.mac_key)?,
        })
    }

    /// XORs the keystream from the current counter, without advancing it.
    fn apply(&self, data: &mut [u8]) -> Result<(), Error> {
        let context = EncryptionContext::Iv128(self.counter.to_be_bytes().into());
        self.key.less_safe_encrypt(data, context)?;
        Ok(())
    }

    fn advance(&mut self, len: usize) {
        let blocks = u128::try_from(len >> 4).unwrap_or(0);
        self.counter = self.counter.wrapping_add(blocks);
    }
}

/// AES-GCM with RFC 5647 §7.1's invocation counter.
pub(crate) struct Gcm {
    key: LessSafeKey,
    iv: [u8; 12],
}

impl Gcm {
    fn new(alg: &'static glomar::aead::Algorithm, keys: &DirectionKeys) -> Result<Self, Error> {
        Ok(Self {
            key: LessSafeKey::new(UnboundKey::new(alg, &keys.key)?),
            iv: keys
                .iv
                .as_slice()
                .try_into()
                .map_err(|_| Error::Inconsistent)?,
        })
    }

    fn next_nonce(&mut self) -> Nonce {
        let nonce = Nonce::assume_unique_for_key(self.iv);
        let (_, counter) = self.iv.split_at_mut(4);
        if let Ok(counter) = <&mut [u8; 8]>::try_from(counter) {
            *counter = u64::from_be_bytes(*counter).wrapping_add(1).to_be_bytes();
        }
        nonce
    }
}

/// Seals outgoing packets.
pub(crate) enum Sealer {
    Clear,
    ChaCha(Box<chacha::SealingKey>),
    Gcm(Box<Gcm>),
    Ctr(Box<Ctr>),
}

/// Opens incoming packets.
pub(crate) enum Opener {
    Clear,
    ChaCha(Box<chacha::OpeningKey>),
    Gcm(Box<Gcm>),
    Ctr(Box<Ctr>),
}

fn chacha_key(keys: &DirectionKeys) -> Result<&[u8; chacha::KEY_LEN], Error> {
    keys.key
        .as_slice()
        .try_into()
        .map_err(|_| Error::Inconsistent)
}

impl Sealer {
    pub(crate) fn new(keys: &DirectionKeys) -> Result<Self, Error> {
        Ok(match keys.cipher.mode().ok_or(Error::UnknownAlgo)? {
            Mode::ChaCha20Poly1305 => {
                Self::ChaCha(Box::new(chacha::SealingKey::new(chacha_key(keys)?)))
            }
            Mode::Gcm(alg) => Self::Gcm(Box::new(Gcm::new(alg, keys)?)),
            Mode::Ctr(alg) => Self::Ctr(Box::new(Ctr::new(alg, keys)?)),
        })
    }

    /// Whether the length field is outside the padded, block-aligned part.
    const fn length_outside(&self) -> bool {
        match self {
            Self::Clear => false,
            Self::ChaCha(_) | Self::Gcm(_) => true,
            Self::Ctr(ctr) => ctr.mac.etm,
        }
    }

    const fn block_size(&self) -> usize {
        match self {
            Self::Clear | Self::ChaCha(_) => 8,
            Self::Gcm(_) | Self::Ctr(_) => 16,
        }
    }

    /// Appends `payload` as a sealed packet to `out`.
    pub(crate) fn seal(
        &mut self,
        seq: u32,
        payload: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), Error> {
        let block = self.block_size();
        let outside = if self.length_outside() { 4 } else { 0 };
        let unpadded = payload.len().saturating_add(5).saturating_sub(outside);
        let mut padding = block.saturating_sub(unpadded & block.saturating_sub(1));
        if padding < MIN_PADDING {
            padding = padding.saturating_add(block);
        }
        let packet_len = payload.len().saturating_add(1).saturating_add(padding);
        if packet_len > MAX_PACKET_LEN {
            return Err(Error::PacketSize(packet_len));
        }

        let start = out.len();
        out.extend_from_slice(&crate::wire::len_u32(packet_len).to_be_bytes());
        out.push(u8::try_from(padding).map_err(|_| Error::Inconsistent)?);
        out.extend_from_slice(payload);
        let mut pad = [0u8; 32];
        let pad = pad.get_mut(..padding).ok_or(Error::Inconsistent)?;
        glomar::rand::fill(pad)?;
        out.extend_from_slice(pad);

        let packet = out.get_mut(start..).ok_or(Error::Inconsistent)?;
        match self {
            Self::Clear => {}
            Self::ChaCha(key) => {
                let mut tag = [0; chacha::TAG_LEN];
                key.seal_in_place(seq, packet, &mut tag);
                out.extend_from_slice(&tag);
            }
            Self::Gcm(gcm) => {
                let (len, body) = packet.split_at_mut(4);
                let nonce = gcm.next_nonce();
                let tag = gcm
                    .key
                    .seal_in_place_separate_tag(nonce, Aad::from(&*len), body)?;
                out.extend_from_slice(tag.as_ref());
            }
            Self::Ctr(ctr) => {
                if ctr.mac.etm {
                    let body = packet.get_mut(4..).ok_or(Error::Inconsistent)?;
                    ctr.apply(body)?;
                    ctr.advance(body.len());
                    let tag = ctr.mac.context(seq, packet).sign();
                    out.extend_from_slice(tag.as_ref());
                } else {
                    let tag = ctr.mac.context(seq, packet).sign();
                    ctr.apply(packet)?;
                    ctr.advance(packet.len());
                    out.extend_from_slice(tag.as_ref());
                }
            }
        }
        Ok(())
    }
}

impl Opener {
    pub(crate) fn new(keys: &DirectionKeys) -> Result<Self, Error> {
        Ok(match keys.cipher.mode().ok_or(Error::UnknownAlgo)? {
            Mode::ChaCha20Poly1305 => {
                Self::ChaCha(Box::new(chacha::OpeningKey::new(chacha_key(keys)?)))
            }
            Mode::Gcm(alg) => Self::Gcm(Box::new(Gcm::new(alg, keys)?)),
            Mode::Ctr(alg) => Self::Ctr(Box::new(Ctr::new(alg, keys)?)),
        })
    }

    const fn tag_len(&self) -> usize {
        match self {
            Self::Clear => 0,
            Self::ChaCha(_) | Self::Gcm(_) => 16,
            Self::Ctr(ctr) => ctr.mac.len,
        }
    }

    /// The packet length, without consuming anything, once enough of
    /// `input` is there to read it.
    fn packet_len(&self, seq: u32, input: &[u8]) -> Result<Option<usize>, Error> {
        let (len, block, outside): ([u8; 4], usize, bool) = match self {
            Self::Clear | Self::Gcm(_) | Self::ChaCha(_) => {
                let Some(len) = input.first_chunk::<4>() else {
                    return Ok(None);
                };
                match self {
                    Self::ChaCha(key) => (key.decrypt_packet_length(seq, *len), 8, true),
                    Self::Gcm(_) => (*len, 16, true),
                    _ => (*len, 8, false),
                }
            }
            Self::Ctr(ctr) if ctr.mac.etm => {
                let Some(len) = input.first_chunk::<4>() else {
                    return Ok(None);
                };
                (*len, 16, true)
            }
            Self::Ctr(ctr) => {
                let Some(first) = input.first_chunk::<16>() else {
                    return Ok(None);
                };
                let mut first = Zeroizing::new(*first);
                ctr.apply(first.as_mut_slice())?;
                let len = first.first_chunk::<4>().copied().unwrap_or_default();
                (len, 16, false)
            }
        };
        let len = usize::try_from(u32::from_be_bytes(len)).map_err(|_| Error::Inconsistent)?;
        let aligned = if outside { len } else { len.saturating_add(4) };
        if len > MAX_PACKET_LEN {
            return Err(Error::PacketSize(len));
        }
        if len < MIN_PADDING.saturating_add(1) || aligned & block.saturating_sub(1) != 0 {
            return Err(Error::Inconsistent);
        }
        Ok(Some(len))
    }

    /// Opens the packet at the front of `input`: how many bytes it took and
    /// its payload, or `None` if more input is needed.
    pub(crate) fn open(
        &mut self,
        seq: u32,
        input: &[u8],
    ) -> Result<Option<(usize, Vec<u8>)>, Error> {
        let Some(len) = self.packet_len(seq, input)? else {
            return Ok(None);
        };
        let end = len.saturating_add(4);
        let total = end.saturating_add(self.tag_len());
        let (Some(packet), Some(tag)) = (input.get(..end), input.get(end..total)) else {
            return Ok(None);
        };
        let mut plain = Zeroizing::new(packet.to_vec());
        let body: &[u8] = match self {
            Self::Clear => plain.get_mut(4..).ok_or(Error::Inconsistent)?,
            Self::ChaCha(key) => {
                let tag = tag.try_into().map_err(|_| Error::Inconsistent)?;
                key.open_in_place(seq, &mut plain, tag)
                    .map_err(|_| Error::PacketAuth)?
            }
            Self::Gcm(gcm) => {
                plain.extend_from_slice(tag);
                let nonce = gcm.next_nonce();
                let (len, rest) = plain.split_at_mut(4);
                &*gcm
                    .key
                    .open_in_place(nonce, Aad::from(&*len), rest)
                    .map_err(|_| Error::PacketAuth)?
            }
            Self::Ctr(ctr) if ctr.mac.etm => {
                ctr.mac.verify(seq, packet, tag)?;
                let body = plain.get_mut(4..).ok_or(Error::Inconsistent)?;
                ctr.apply(body)?;
                ctr.advance(body.len());
                body
            }
            Self::Ctr(ctr) => {
                ctr.apply(&mut plain)?;
                ctr.mac.verify(seq, &plain, tag)?;
                ctr.advance(plain.len());
                plain.get_mut(4..).ok_or(Error::Inconsistent)?
            }
        };
        let (&padding, rest) = body.split_first().ok_or(Error::Inconsistent)?;
        let payload_len = rest
            .len()
            .checked_sub(usize::from(padding))
            .filter(|_| usize::from(padding) >= MIN_PADDING)
            .ok_or(Error::Inconsistent)?;
        let payload = rest.get(..payload_len).ok_or(Error::Inconsistent)?.to_vec();
        Ok(Some((total, payload)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn random(len: usize) -> Zeroizing<Vec<u8>> {
        Zeroizing::new((0..len).map(|_| rand::random()).collect())
    }

    fn keys(cipher: cipher::Name, mac: mac::Name) -> [DirectionKeys; 2] {
        let [iv, key, mac_len] = DirectionKeys::lengths(cipher, mac).unwrap();
        let (iv, key, mac_key) = (random(iv), random(key), random(mac_len));
        [0, 1].map(|_| DirectionKeys {
            cipher,
            mac,
            iv: iv.clone(),
            key: key.clone(),
            mac_key: mac_key.clone(),
        })
    }

    #[test]
    fn seal_open_round_trip_and_tamper() {
        for cipher in cipher::ALL_CIPHERS {
            for mac in mac::ALL_MAC_ALGORITHMS {
                let [a, b] = keys(**cipher, **mac);
                let (mut sealer, mut opener) = (Sealer::new(&a).unwrap(), Opener::new(&b).unwrap());
                let mut wire = Vec::new();
                let payloads: Vec<_> = (0..8)
                    .map(|_| random(rand::random_range(0..2000)))
                    .collect();
                for (seq, payload) in (0u32..).zip(&payloads) {
                    sealer.seal(seq, payload, &mut wire).unwrap();
                }
                // Byte by byte, as from a slow socket.
                let mut offset = 0;
                for (seq, payload) in (0u32..).zip(&payloads) {
                    let mut available = offset;
                    let (consumed, plaintext) = loop {
                        if let Some(done) = opener.open(seq, &wire[offset..available]).unwrap() {
                            break done;
                        }
                        available += 1;
                    };
                    assert_eq!(plaintext, **payload, "{cipher} {mac}");
                    offset += consumed;
                }
                assert_eq!(offset, wire.len());

                // Any flipped bit fails, or for MAC-then-encrypt CTR may
                // also corrupt the length.
                let [tx, rx] = keys(**cipher, **mac);
                let (mut sealer, mut opener) =
                    (Sealer::new(&tx).unwrap(), Opener::new(&rx).unwrap());
                let mut wire = Vec::new();
                sealer.seal(0, &random(100), &mut wire).unwrap();
                let i = rand::random_range(0..wire.len());
                wire[i] ^= 1 << rand::random_range(0..8);
                assert!(
                    !matches!(opener.open(0, &wire), Ok(Some(_))),
                    "{cipher} {mac}"
                );
            }
        }
    }
}
