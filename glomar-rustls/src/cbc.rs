//! TLS 1.2's MAC-then-encrypt CBC suites (RFC 5246 section 6.2.3.2), over
//! [`glomar::tls_cbc`], whose opener runs in constant time (Lucky Thirteen).
//!
//! rustls has no CBC record layer, so these ride its AEAD interface. RFC 5246
//! section 6.3's key block is `MAC_write_key`s, then `write_key`s; rustls
//! splits it into two "keys" and two "fixed IVs", so the MAC keys come as the
//! keys and the cipher keys as the IVs. The record IVs are random.
//!
//! rustls's keys hold at most 32 bytes, and HMAC-SHA-384's are 48. So a key
//! holds a MAC key's first 32 bytes and its "IV" the rest, then the cipher
//! key; [`SHA384_KEY_BLOCK`] reorders the key block to match.

use glomar::rand::SystemRandom;
use glomar::tls_cbc::{self, Header, OpeningKey, SealingKey};
use glomar::zeroize::{Zeroize as _, Zeroizing};
use rustls::crypto::ActiveKeyExchange;
use rustls::crypto::cipher::{
    AeadKey, InboundOpaqueMessage, InboundPlainMessage, KeyBlockShape, MessageDecrypter,
    MessageEncrypter, OutboundOpaqueMessage, OutboundPlainMessage, PrefixedPayload,
    Tls12AeadAlgorithm, UnsupportedOperationError,
};
use rustls::crypto::tls12::{Prf, PrfUsingHmac};
use rustls::{ConnectionTrafficSecrets, Error};

use crate::hash;

/// RFC 5246 section 6.2.1.
const MAX_FRAGMENT_LEN: usize = 1 << 14;

pub(crate) struct Cbc {
    alg: &'static tls_cbc::Algorithm,
    pub(crate) confidentiality_limit: u64,
}

/// AES and Camellia: `2^24` full records is `2^34` blocks, a CBC collision
/// chance near `2^-60`.
pub(crate) static AES_128_CBC_SHA: Cbc = Cbc::wide(&tls_cbc::AES_128_CBC_SHA);
pub(crate) static AES_256_CBC_SHA: Cbc = Cbc::wide(&tls_cbc::AES_256_CBC_SHA);
pub(crate) static AES_128_CBC_SHA256: Cbc = Cbc::wide(&tls_cbc::AES_128_CBC_SHA256);
pub(crate) static AES_256_CBC_SHA256: Cbc = Cbc::wide(&tls_cbc::AES_256_CBC_SHA256);
pub(crate) static CAMELLIA_128_CBC_SHA: Cbc = Cbc::wide(&tls_cbc::CAMELLIA_128_CBC_SHA);
pub(crate) static CAMELLIA_256_CBC_SHA: Cbc = Cbc::wide(&tls_cbc::CAMELLIA_256_CBC_SHA);
pub(crate) static CAMELLIA_128_CBC_SHA256: Cbc = Cbc::wide(&tls_cbc::CAMELLIA_128_CBC_SHA256);
pub(crate) static CAMELLIA_256_CBC_SHA256: Cbc = Cbc::wide(&tls_cbc::CAMELLIA_256_CBC_SHA256);
pub(crate) static AES_256_CBC_SHA384: Cbc = Cbc::wide(&tls_cbc::AES_256_CBC_SHA384);
pub(crate) static CAMELLIA_256_CBC_SHA384: Cbc = Cbc::wide(&tls_cbc::CAMELLIA_256_CBC_SHA384);
pub(crate) static ARIA_128_CBC_SHA256: Cbc = Cbc::wide(&tls_cbc::ARIA_128_CBC_SHA256);
pub(crate) static ARIA_256_CBC_SHA384: Cbc = Cbc::wide(&tls_cbc::ARIA_256_CBC_SHA384);
pub(crate) static SEED_CBC_SHA: Cbc = Cbc::wide(&tls_cbc::SEED_CBC_SHA);

/// Triple DES's 64-bit blocks collide after about `2^32` (Sweet32): `2^13`
/// full records is `2^24` blocks, a collision chance near `2^-16`. rustls
/// then closes the connection, as TLS 1.2 cannot rekey.
pub(crate) static DES_EDE3_CBC_SHA: Cbc = Cbc {
    alg: &tls_cbc::DES_EDE3_CBC_SHA,
    confidentiality_limit: 1 << 13,
};

/// rustls's `AeadKey::MAX_LEN`.
const MAX_KEY_LEN: usize = 32;

impl Cbc {
    const fn wide(alg: &'static tls_cbc::Algorithm) -> Self {
        Self {
            alg,
            confidentiality_limit: 1 << 24,
        }
    }

    /// The MAC key, rejoined, and the cipher key.
    fn keys(&self, key: &AeadKey, iv: &[u8]) -> Option<(Zeroizing<Vec<u8>>, Vec<u8>)> {
        let mac_rest = self.alg.mac_key_len().checked_sub(key.as_ref().len())?;
        let (mac_rest, enc_key) = iv.split_at_checked(mac_rest)?;
        let mac_key = Zeroizing::new([key.as_ref(), mac_rest].concat());
        Some((mac_key, enc_key.to_vec()))
    }
}

impl Tls12AeadAlgorithm for Cbc {
    fn encrypter(&self, key: AeadKey, iv: &[u8], _: &[u8]) -> Box<dyn MessageEncrypter> {
        // rustls hands over exactly the key block's shape, so only a broken
        // caller (or a Triple DES key with equal parts) gets `None`, and
        // then every record fails.
        let sealer = self.keys(&key, iv).and_then(|(mac_key, enc_key)| {
            SealingKey::new(self.alg, &mac_key, &Zeroizing::new(enc_key)).ok()
        });
        Box::new(Sealer(sealer))
    }

    fn decrypter(&self, key: AeadKey, iv: &[u8]) -> Box<dyn MessageDecrypter> {
        let opener = self.keys(&key, iv).and_then(|(mac_key, enc_key)| {
            OpeningKey::new(self.alg, &mac_key, &Zeroizing::new(enc_key)).ok()
        });
        Box::new(Opener(opener))
    }

    fn key_block_shape(&self) -> KeyBlockShape {
        let key = self.alg.mac_key_len().min(MAX_KEY_LEN);
        KeyBlockShape {
            enc_key_len: key,
            fixed_iv_len: self
                .alg
                .mac_key_len()
                .saturating_sub(key)
                .saturating_add(self.alg.enc_key_len()),
            explicit_nonce_len: 0,
        }
    }

    /// kTLS has no MAC-then-encrypt.
    fn extract_keys(
        &self,
        _: AeadKey,
        _: &[u8],
        _: &[u8],
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Err(UnsupportedOperationError)
    }
}

/// The SHA-384 PRF, with the `CBC_SHA384` suites' key block reordered from
/// `mac_c || mac_s || enc_c || enc_s` to rustls's
/// `mac_c[..32] || mac_s[..32] || mac_c[32..] || enc_c || mac_s[32..] || enc_s`.
pub(crate) static SHA384_KEY_BLOCK: KeyBlockPrf = KeyBlockPrf {
    prf: PrfUsingHmac(&hash::HMAC_SHA384),
    mac_key_len: 48,
    enc_key_len: 32,
};

pub(crate) struct KeyBlockPrf {
    prf: PrfUsingHmac<'static>,
    mac_key_len: usize,
    enc_key_len: usize,
}

impl Prf for KeyBlockPrf {
    fn for_key_exchange(
        &self,
        output: &mut [u8; 48],
        kx: Box<dyn ActiveKeyExchange>,
        peer_pub_key: &[u8],
        label: &[u8],
        seed: &[u8],
    ) -> Result<(), Error> {
        self.prf
            .for_key_exchange(output, kx, peer_pub_key, label, seed)
    }

    fn for_secret(&self, output: &mut [u8], secret: &[u8], label: &[u8], seed: &[u8]) {
        self.prf.for_secret(output, secret, label, seed);
        let block_len = self
            .mac_key_len
            .checked_add(self.enc_key_len)
            .and_then(|half| half.checked_mul(2));
        // Unreachable failure, but garbage keys beat a silently wrong layout.
        if label == b"key expansion"
            && block_len == Some(output.len())
            && self.reorder(output).is_none()
        {
            output.fill(0);
        }
    }
}

impl KeyBlockPrf {
    fn reorder(&self, output: &mut [u8]) -> Option<()> {
        let block = Zeroizing::new(output.to_vec());
        let (client_mac, rest) = block.split_at_checked(self.mac_key_len)?;
        let (server_mac, rest) = rest.split_at_checked(self.mac_key_len)?;
        let (client_key, server_key) = rest.split_at_checked(self.enc_key_len)?;
        let (client_head, client_tail) = client_mac.split_at_checked(MAX_KEY_LEN)?;
        let (server_head, server_tail) = server_mac.split_at_checked(MAX_KEY_LEN)?;
        let parts = [
            client_head,
            server_head,
            client_tail,
            client_key,
            server_tail,
            server_key,
        ];
        for (o, &b) in output.iter_mut().zip(parts.into_iter().flatten()) {
            *o = b;
        }
        Some(())
    }
}

fn header(seq: u64, typ: rustls::ContentType, version: rustls::ProtocolVersion) -> Header {
    Header {
        seq,
        content_type: u8::from(typ),
        version: u16::from(version),
    }
}

struct Sealer(Option<SealingKey>);

impl MessageEncrypter for Sealer {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let key = self.0.as_ref().ok_or(Error::EncryptError)?;
        let plaintext = Zeroizing::new(msg.payload.to_vec());
        let sealed_len = key.sealed_len(plaintext.len());
        let mut payload = PrefixedPayload::with_capacity(sealed_len);
        payload.extend_from_slice(&vec![0; sealed_len]);
        let sealed = key.seal(
            &SystemRandom::new(),
            header(seq, msg.typ, msg.version),
            &plaintext,
            payload.as_mut(),
        );
        if sealed.is_err() {
            payload.as_mut().zeroize();
            return Err(Error::EncryptError);
        }
        Ok(OutboundOpaqueMessage::new(msg.typ, msg.version, payload))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        self.0
            .as_ref()
            .map_or(payload_len, |key| key.sealed_len(payload_len))
    }
}

struct Opener(Option<OpeningKey>);

impl MessageDecrypter for Opener {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let key = self.0.as_ref().ok_or(Error::DecryptError)?;
        let iv_len = key.algorithm().record_iv_len();
        let header = header(seq, msg.typ, msg.version);
        let len = key
            .open_in_place(header, &mut msg.payload)
            .map_err(|_| Error::DecryptError)?
            .len();
        if len > MAX_FRAGMENT_LEN {
            return Err(Error::PeerSentOversizedRecord);
        }
        Ok(msg.into_plain_message_range(iv_len..iv_len.saturating_add(len)))
    }
}
