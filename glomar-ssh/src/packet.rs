//! The binary packet protocol (RFC 4253 §6) and its protection: OpenSSH's
//! ChaCha20-Poly1305, AES-GCM (RFC 5647), and block ciphers in CTR (RFC
//! 4344) or CBC mode with an HMAC or UMAC, either encrypt-then-MAC
//! (OpenSSH's `PROTOCOL` §1.5) or RFC 4253's MAC-then-encrypt.

use glomar::aead::chacha20_poly1305_openssh as chacha;
use glomar::aead::{Aad, LessSafeKey, Nonce, Tag, UnboundKey};
use glomar::cipher::{
    DecryptingKey, DecryptionContext, EncryptingKey, EncryptionContext, UnboundCipherKey,
};
use glomar::zeroize::{Zeroize as _, Zeroizing};
use glomar::{hmac, umac};

use crate::cipher::Mode;
use crate::{Error, cipher, mac};

/// OpenSSH's `PACKET_MAX_SIZE`; RFC 4253 §6.1 requires 35000.
pub(crate) const MAX_PACKET_LEN: usize = 256 * 1024;
const MIN_PADDING: usize = 4;

/// Random padding, drawn in batches: an RNG call per packet costs small
/// packets ~5% of their CPU.
pub(crate) struct Padding {
    pool: Zeroizing<[u8; 512]>,
    used: usize,
}

impl Padding {
    pub(crate) const fn new() -> Self {
        Self {
            pool: Zeroizing::new([0; 512]),
            used: 512,
        }
    }

    fn take(&mut self, len: usize) -> Result<&[u8], Error> {
        if self.used.saturating_add(len) > self.pool.len() {
            glomar::rand::fill(&mut self.pool[..])?;
            self.used = 0;
        }
        let start = self.used;
        self.used = start.saturating_add(len);
        self.pool.get(start..self.used).ok_or(Error::Inconsistent)
    }
}
/// HMAC-SHA-512's.
const MAX_TAG_LEN: usize = 64;

/// RFC 4344 §3.2: rekey 64-bit block ciphers every `2^16` blocks.
const SMALL_BLOCK_REKEY_BYTES: usize = 8 << 16;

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
            mac.mac().ok_or(Error::UnknownAlgo)?.key_len()
        };
        Ok([mode.iv_len(), mode.key_len(), mac_len])
    }
}

enum MacKey {
    Hmac(Box<hmac::Key>),
    Umac(Box<umac::Key>),
}

pub(crate) struct Mac {
    key: MacKey,
    etm: bool,
    len: usize,
}

impl Mac {
    fn new(name: mac::Name, key: &[u8]) -> Result<Self, Error> {
        let m = name.mac().ok_or(Error::UnknownAlgo)?;
        let key = match m.kind {
            mac::Kind::Hmac(alg) => MacKey::Hmac(Box::new(hmac::Key::new(alg, key))),
            mac::Kind::Umac(alg) => MacKey::Umac(Box::new(umac::Key::new(alg, key)?)),
        };
        Ok(Self {
            key,
            etm: m.etm,
            len: m.tag_len,
        })
    }

    /// The tag of packet `seq`. HMAC covers `seq || data`; UMAC takes
    /// `seq` as a 64-bit nonce (OpenSSH's `PROTOCOL` §1.6).
    fn tag(&self, seq: u32, data: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        let mut tag = match &self.key {
            MacKey::Hmac(key) => {
                let mut ctx = hmac::Context::with_key(key);
                ctx.update(&seq.to_be_bytes());
                ctx.update(data);
                ctx.sign().as_ref().to_vec()
            }
            MacKey::Umac(key) => umac::sign(key, &u64::from(seq).to_be_bytes(), data)?
                .as_ref()
                .to_vec(),
        };
        tag.truncate(self.len);
        Ok(Zeroizing::new(tag))
    }

    fn verify(&self, seq: u32, data: &[u8], tag: &[u8]) -> Result<(), Error> {
        let computed = self.tag(seq, data)?;
        glomar::constant_time::verify_slices_are_equal(&computed, tag)
            .map_err(|_| Error::PacketAuth)
    }
}

enum BlockKey {
    Encrypt(EncryptingKey),
    Decrypt(DecryptingKey),
}

/// A block cipher in CTR or CBC mode, its counter or chaining block
/// carried across packets.
pub(crate) struct Unauth {
    key: BlockKey,
    cbc: bool,
    block: usize,
    /// The counter or the last ciphertext block, in the first `block` bytes.
    iv: [u8; 16],
    mac: Mac,
    /// A MAC failed and [`Self::discard`] is hiding which length it had.
    failed: bool,
}

impl Unauth {
    fn new(mode: Mode, keys: &DirectionKeys, seal: bool) -> Result<Self, Error> {
        let (Mode::Ctr(alg) | Mode::Cbc(alg)) = mode else {
            return Err(Error::Inconsistent);
        };
        let cbc = matches!(mode, Mode::Cbc(_));
        let unbound = || UnboundCipherKey::new(alg, &keys.key);
        let key = match (cbc, seal) {
            (false, _) => BlockKey::Encrypt(EncryptingKey::ctr(unbound()?)?),
            (true, true) => BlockKey::Encrypt(EncryptingKey::cbc(unbound()?)?),
            (true, false) => BlockKey::Decrypt(DecryptingKey::cbc(unbound()?)?),
        };
        let block = alg.block_len();
        let mut iv = [0; 16];
        iv.get_mut(..block)
            .filter(|_| keys.iv.len() == block)
            .ok_or(Error::Inconsistent)?
            .copy_from_slice(&keys.iv);
        Ok(Self {
            key,
            cbc,
            block,
            iv,
            mac: Mac::new(keys.mac, &keys.mac_key)?,
            failed: false,
        })
    }

    /// CVE-2008-5161: an encrypted length or its MAC must fail after as
    /// many bytes whatever the length was, or CBC leaks plaintext bits.
    const fn discard(&self, input: &[u8]) -> Result<(), Error> {
        let discard = MAX_PACKET_LEN
            .saturating_add(4)
            .saturating_add(self.mac.len);
        if input.len() < discard {
            Ok(())
        } else {
            Err(Error::PacketAuth)
        }
    }

    fn context(&self) -> Result<EncryptionContext, Error> {
        if self.block == 16 {
            return Ok(EncryptionContext::Iv128(self.iv.into()));
        }
        let iv: [u8; 8] = self.iv.first_chunk().copied().ok_or(Error::Inconsistent)?;
        Ok(EncryptionContext::Iv64(iv.into()))
    }

    /// Runs the cipher over `data` from the current state, without
    /// advancing it.
    fn run(&self, data: &mut [u8]) -> Result<(), Error> {
        let context = self.context()?;
        match &self.key {
            BlockKey::Encrypt(key) => {
                key.less_safe_encrypt(data, context)?;
            }
            BlockKey::Decrypt(key) => {
                key.decrypt(data, DecryptionContext::from(context))?;
            }
        }
        Ok(())
    }

    /// The last block of `data`, as the state stores it.
    fn last_block(&self, data: &[u8]) -> Result<[u8; 16], Error> {
        let last = data
            .len()
            .checked_sub(self.block)
            .and_then(|i| data.get(i..))
            .ok_or(Error::Inconsistent)?;
        let mut out = [0; 16];
        out.get_mut(..self.block)
            .ok_or(Error::Inconsistent)?
            .copy_from_slice(last);
        Ok(out)
    }

    /// Encrypts or decrypts `data`, whole blocks, and advances the state.
    fn apply(&mut self, data: &mut [u8]) -> Result<(), Error> {
        let input = self.last_block(data)?;
        self.run(data)?;
        let blocks = data.len().checked_div(self.block).unwrap_or_default();
        self.iv = match (&self.key, self.cbc) {
            (BlockKey::Encrypt(_), true) => self.last_block(data)?,
            (BlockKey::Decrypt(_), _) => input,
            (BlockKey::Encrypt(_), false) if self.block == 16 => u128::from_be_bytes(self.iv)
                .wrapping_add(u128::try_from(blocks).unwrap_or_default())
                .to_be_bytes(),
            (BlockKey::Encrypt(_), false) => {
                let (counter, _) = self.iv.split_at(8);
                let counter = u64::from_be_bytes(counter.try_into().unwrap_or_default());
                let mut iv = [0; 16];
                if let Some(c) = iv.first_chunk_mut::<8>() {
                    *c = counter
                        .wrapping_add(u64::try_from(blocks).unwrap_or_default())
                        .to_be_bytes();
                }
                iv
            }
        };
        Ok(())
    }

    /// Bytes to send or receive before RFC 4344 §3.2 wants a rekey.
    const fn rekey_bytes(&self) -> Option<usize> {
        if self.block < 16 {
            Some(SMALL_BLOCK_REKEY_BYTES)
        } else {
            None
        }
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
    Block(Box<Unauth>),
}

/// Opens incoming packets.
pub(crate) enum Opener {
    Clear,
    ChaCha(Box<chacha::OpeningKey>),
    Gcm(Box<Gcm>),
    Block(Box<Unauth>),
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
            Mode::Gcm(alg, _) => Self::Gcm(Box::new(Gcm::new(alg, keys)?)),
            mode => Self::Block(Box::new(Unauth::new(mode, keys, true)?)),
        })
    }

    /// Whether the length field is outside the padded, block-aligned part.
    const fn length_outside(&self) -> bool {
        match self {
            Self::Clear => false,
            Self::ChaCha(_) | Self::Gcm(_) => true,
            Self::Block(b) => b.mac.etm,
        }
    }

    const fn block_size(&self) -> usize {
        match self {
            Self::Clear | Self::ChaCha(_) => 8,
            Self::Gcm(_) => 16,
            Self::Block(b) => b.block,
        }
    }

    /// Bytes to send before the cipher wants a rekey, if it limits them.
    pub(crate) const fn rekey_bytes(&self) -> Option<usize> {
        match self {
            Self::Block(b) => b.rekey_bytes(),
            _ => None,
        }
    }

    /// Appends `payload` as a sealed packet to `out`.
    pub(crate) fn seal(
        &mut self,
        seq: u32,
        payload: &[u8],
        padding_source: &mut Padding,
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

        // All at once: growing later would free a copy of the plaintext.
        out.reserve(packet_len.saturating_add(4).saturating_add(MAX_TAG_LEN));
        let start = out.len();
        out.extend_from_slice(&crate::wire::len_u32(packet_len).to_be_bytes());
        out.push(u8::try_from(padding).map_err(|_| Error::Inconsistent)?);
        out.extend_from_slice(payload);
        out.extend_from_slice(padding_source.take(padding)?);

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
            Self::Block(b) => {
                let tag = if b.mac.etm {
                    b.apply(packet.get_mut(4..).ok_or(Error::Inconsistent)?)?;
                    b.mac.tag(seq, packet)?
                } else {
                    let tag = b.mac.tag(seq, packet)?;
                    b.apply(packet)?;
                    tag
                };
                out.extend_from_slice(&tag);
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
            Mode::Gcm(alg, _) => Self::Gcm(Box::new(Gcm::new(alg, keys)?)),
            mode => Self::Block(Box::new(Unauth::new(mode, keys, false)?)),
        })
    }

    const fn tag_len(&self) -> usize {
        match self {
            Self::Clear => 0,
            Self::ChaCha(_) | Self::Gcm(_) => 16,
            Self::Block(b) => b.mac.len,
        }
    }

    /// Bytes to receive before the cipher wants a rekey, if it limits them.
    pub(crate) const fn rekey_bytes(&self) -> Option<usize> {
        match self {
            Self::Block(b) => b.rekey_bytes(),
            _ => None,
        }
    }

    /// The packet length, without consuming anything, once enough of
    /// `input` is there to read it.
    fn packet_len(&self, seq: u32, input: &[u8]) -> Result<Option<usize>, Error> {
        if let Self::Block(b) = self
            && b.failed
        {
            return b.discard(input).map(|()| None);
        }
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
            Self::Block(b) if b.mac.etm => {
                let Some(len) = input.first_chunk::<4>() else {
                    return Ok(None);
                };
                (*len, b.block, true)
            }
            Self::Block(b) => {
                let Some(first) = input.get(..b.block) else {
                    return Ok(None);
                };
                let mut first = Zeroizing::new(first.to_vec());
                b.run(&mut first)?;
                let len = first.first_chunk::<4>().copied().unwrap_or_default();
                (len, b.block, false)
            }
        };
        let len = usize::try_from(u32::from_be_bytes(len)).map_err(|_| Error::Inconsistent)?;
        let aligned = if outside { len } else { len.saturating_add(4) };
        let valid = (MIN_PADDING.saturating_add(1)..=MAX_PACKET_LEN).contains(&len)
            && aligned & block.saturating_sub(1) == 0;
        if valid {
            return Ok(Some(len));
        }
        if let Self::Block(b) = self
            && !b.mac.etm
        {
            return b.discard(input).map(|()| None);
        }
        if len > MAX_PACKET_LEN {
            return Err(Error::PacketSize(len));
        }
        Err(Error::Inconsistent)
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
        let mut plain = packet.to_vec();
        if let Err(e) = self.decrypt(seq, &mut plain, tag) {
            plain.zeroize();
            if let (Self::Block(b), Error::PacketAuth) = (self, &e)
                && b.cbc
                && !b.mac.etm
            {
                b.failed = true;
                return b.discard(input).map(|()| None);
            }
            return Err(e);
        }
        let Some(payload_end) = plain
            .get(4)
            .map(|&padding| usize::from(padding))
            .filter(|&padding| padding >= MIN_PADDING)
            .and_then(|padding| end.checked_sub(padding))
            .filter(|&payload_end| payload_end >= 5)
        else {
            plain.zeroize();
            return Err(Error::Inconsistent);
        };
        // The payload keeps the packet's buffer, so there is one copy.
        plain.truncate(payload_end);
        plain.drain(..5);
        Ok(Some((total, plain)))
    }

    /// Authenticates `packet` and decrypts it in place.
    fn decrypt(&mut self, seq: u32, packet: &mut [u8], tag: &[u8]) -> Result<(), Error> {
        match self {
            Self::Clear => {}
            Self::ChaCha(key) => {
                let tag = tag.try_into().map_err(|_| Error::Inconsistent)?;
                key.open_in_place(seq, packet, tag)
                    .map_err(|_| Error::PacketAuth)?;
            }
            Self::Gcm(gcm) => {
                let tag = Tag::try_from(tag).map_err(|_| Error::Inconsistent)?;
                let nonce = gcm.next_nonce();
                let (len, body) = packet.split_at_mut(4);
                gcm.key
                    .open_in_place_separate_tag(nonce, Aad::from(&*len), tag, body, 0..)
                    .map_err(|_| Error::PacketAuth)?;
            }
            Self::Block(b) if b.mac.etm => {
                b.mac.verify(seq, packet, tag)?;
                b.apply(packet.get_mut(4..).ok_or(Error::Inconsistent)?)?;
            }
            Self::Block(b) => {
                b.apply(packet)?;
                b.mac.verify(seq, packet, tag)?;
            }
        }
        Ok(())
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
            let macs: Vec<_> = if cipher.mode().unwrap().is_aead() {
                vec![&mac::NONE]
            } else {
                mac::ALL_MAC_ALGORITHMS
                    .iter()
                    .copied()
                    .filter(|m| m.mac().is_some())
                    .collect()
            };
            for mac in macs {
                let [a, b] = keys(**cipher, *mac);
                let (mut sealer, mut opener) = (Sealer::new(&a).unwrap(), Opener::new(&b).unwrap());
                let mut wire = Vec::new();
                let payloads: Vec<_> = (0..8)
                    .map(|_| random(rand::random_range(0..2000)))
                    .collect();
                for (seq, payload) in (0u32..).zip(&payloads) {
                    sealer
                        .seal(seq, payload, &mut Padding::new(), &mut wire)
                        .unwrap();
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

                // Any flipped bit fails, or for MAC-then-encrypt may also
                // corrupt the length.
                let [tx, rx] = keys(**cipher, *mac);
                let (mut sealer, mut opener) =
                    (Sealer::new(&tx).unwrap(), Opener::new(&rx).unwrap());
                let mut wire = Vec::new();
                sealer
                    .seal(0, &random(100), &mut Padding::new(), &mut wire)
                    .unwrap();
                let i = rand::random_range(0..wire.len());
                wire[i] ^= 1 << rand::random_range(0..8);
                assert!(
                    !matches!(opener.open(0, &wire), Ok(Some(_))),
                    "{cipher} {mac}"
                );
            }
        }
    }

    #[test]
    fn cbc_failures_hide_the_length() {
        let [tx, rx] = keys(cipher::AES_128_CBC, mac::HMAC_SHA256);
        let discard = MAX_PACKET_LEN + 4 + 32;

        let bad_length = loop {
            let wire = random(discard);
            if Opener::new(&rx).unwrap().packet_len(0, &wire).is_err() {
                break wire;
            }
        };
        let mut bad_mac = Vec::new();
        Sealer::new(&tx)
            .unwrap()
            .seal(
                0,
                &random(rand::random_range(1..2000)),
                &mut Padding::new(),
                &mut bad_mac,
            )
            .unwrap();
        let last = bad_mac.len() - 1;
        bad_mac[last] ^= 1;
        let sealed = bad_mac.len();
        bad_mac.resize(discard, rand::random());

        for (wire, first) in [(&*bad_length, discard - 1), (&bad_mac, sealed)] {
            let mut opener = Opener::new(&rx).unwrap();
            assert!(matches!(opener.open(0, &wire[..first]), Ok(None)));
            assert!(matches!(opener.open(0, &wire[..discard - 1]), Ok(None)));
            assert!(matches!(opener.open(0, wire), Err(Error::PacketAuth)));
        }
    }
}
