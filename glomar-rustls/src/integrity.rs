//! RFC 9150's integrity-only TLS 1.3 records: `TLSInnerPlaintext` in the
//! clear, then `HMAC(write_key, nonce || additional_data ||
//! TLSInnerPlaintext)`.
//!
//! The key and IV are both hash-length (RFC 9150 section 6), 64 bytes for
//! SHA-256, past rustls's 32-byte `AeadKey`. So the suite's HKDF answers
//! rustls's `key` request with the traffic secret itself, and the record
//! layer derives RFC 8446 section 7.3's `key` and `iv` from it.

use glomar::zeroize::Zeroizing;
use glomar::{hkdf, hmac};
use rustls::crypto::cipher::{
    AeadKey, InboundOpaqueMessage, InboundPlainMessage, Iv, MessageDecrypter, MessageEncrypter,
    OutboundOpaqueMessage, OutboundPlainMessage, PrefixedPayload, Tls13AeadAlgorithm,
    UnsupportedOperationError, make_tls13_aad,
};
use rustls::crypto::hmac::Tag;
use rustls::crypto::tls13::{Hkdf, HkdfExpander, HkdfUsingHmac, OkmBlock, OutputLengthError};
use rustls::{ConnectionTrafficSecrets, ContentType, Error, ProtocolVersion};

use crate::hash;

/// `TLS_SHA256_SHA256`'s HKDF and record protection.
pub(crate) struct Sha256;

const HASH_LEN: usize = 32;
const LABEL_PREFIX: &[u8] = b"tls13 ";
/// RFC 8446 section 7.1's `HkdfLabel`s for the traffic `key` and `iv`,
/// hash-length, with an empty context.
const KEY_INFO: [&[u8]; 6] = [&[0, 32], &[9], LABEL_PREFIX, b"key", &[0], &[]];
const IV_INFO: [&[u8]; 6] = [&[0, 32], &[8], LABEL_PREFIX, b"iv", &[0], &[]];

impl Hkdf for Sha256 {
    fn extract_from_zero_ikm(&self, salt: Option<&[u8]>) -> Box<dyn HkdfExpander> {
        self.extract_from_secret(salt, &[0; HASH_LEN])
    }

    fn extract_from_secret(&self, salt: Option<&[u8]>, secret: &[u8]) -> Box<dyn HkdfExpander> {
        let salt = OkmBlock::new(salt.unwrap_or(&[0; HASH_LEN]));
        let prk = self.hmac_sign(&salt, secret);
        self.expander_for_okm(&OkmBlock::new(prk.as_ref()))
    }

    fn expander_for_okm(&self, okm: &OkmBlock) -> Box<dyn HkdfExpander> {
        Box::new(Expander {
            inner: HkdfUsingHmac(&hash::HMAC_SHA256).expander_for_okm(okm),
            secret: OkmBlock::new(okm.as_ref()),
        })
    }

    fn hmac_sign(&self, key: &OkmBlock, message: &[u8]) -> Tag {
        HkdfUsingHmac(&hash::HMAC_SHA256).hmac_sign(key, message)
    }
}

struct Expander {
    inner: Box<dyn HkdfExpander>,
    secret: OkmBlock,
}

impl HkdfExpander for Expander {
    fn expand_slice(&self, info: &[&[u8]], output: &mut [u8]) -> Result<(), OutputLengthError> {
        if info != KEY_INFO {
            return self.inner.expand_slice(info, output);
        }
        let secret = self.secret.as_ref();
        if output.len() != secret.len() {
            return Err(OutputLengthError);
        }
        output.copy_from_slice(secret);
        Ok(())
    }

    fn expand_block(&self, info: &[&[u8]]) -> OkmBlock {
        self.inner.expand_block(info)
    }

    fn hash_len(&self) -> usize {
        self.inner.hash_len()
    }
}

impl Tls13AeadAlgorithm for Sha256 {
    fn encrypter(&self, secret: AeadKey, _: Iv) -> Box<dyn MessageEncrypter> {
        Box::new(RecordKey::new(&secret))
    }

    fn decrypter(&self, secret: AeadKey, _: Iv) -> Box<dyn MessageDecrypter> {
        Box::new(RecordKey::new(&secret))
    }

    fn key_len(&self) -> usize {
        HASH_LEN
    }

    /// kTLS has no integrity-only records.
    fn extract_keys(
        &self,
        _: AeadKey,
        _: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Err(UnsupportedOperationError)
    }
}

struct RecordKey {
    /// `None` if HKDF failed, and then every record fails: a zero key would
    /// let anyone forge records.
    key: Option<hmac::Key>,
    iv: Zeroizing<[u8; HASH_LEN]>,
}

impl RecordKey {
    fn new(secret: &AeadKey) -> Self {
        let prk = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, secret.as_ref());
        let expand = |info: &[&[u8]], out: &mut [u8]| {
            prk.expand(info, Len).and_then(|okm| okm.fill(out)).is_ok()
        };
        let mut key = Zeroizing::new([0; HASH_LEN]);
        let mut iv = Zeroizing::new([0; HASH_LEN]);
        let derived = expand(&KEY_INFO, key.as_mut()) && expand(&IV_INFO, iv.as_mut());
        Self {
            key: derived.then(|| hmac::Key::new(hmac::HMAC_SHA256, key.as_ref())),
            iv,
        }
    }

    /// RFC 8446 section 5.3: the IV, its last 8 bytes XOR `seq`
    /// big-endian.
    fn nonce(&self, seq: u64) -> [u8; HASH_LEN] {
        let mut nonce = *self.iv;
        for (n, s) in nonce.iter_mut().skip(HASH_LEN - 8).zip(seq.to_be_bytes()) {
            *n ^= s;
        }
        nonce
    }

    fn tag(&self, seq: u64, record_len: usize, inner: &[u8]) -> Option<hmac::Tag> {
        let mut ctx = hmac::Context::with_key(self.key.as_ref()?);
        ctx.update(&self.nonce(seq));
        ctx.update(&make_tls13_aad(record_len));
        ctx.update(inner);
        Some(ctx.sign())
    }
}

struct Len;

impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        HASH_LEN
    }
}

impl MessageEncrypter for RecordKey {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let total_len = self.encrypted_payload_len(msg.payload.len());
        let mut payload = PrefixedPayload::with_capacity(total_len);
        payload.extend_from_chunks(&msg.payload);
        payload.extend_from_slice(&msg.typ.to_array());
        let tag = self
            .tag(seq, total_len, payload.as_ref())
            .ok_or(Error::EncryptError)?;
        payload.extend_from_slice(tag.as_ref());
        // TLS 1.3 records carry the legacy 0x0303 version (RFC 8446 section 5.1).
        Ok(OutboundOpaqueMessage::new(
            ContentType::ApplicationData,
            ProtocolVersion::TLSv1_2,
            payload,
        ))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len.saturating_add(1).saturating_add(HASH_LEN)
    }
}

impl MessageDecrypter for RecordKey {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let payload = &mut msg.payload;
        let record_len = payload.len();
        let inner_len = record_len
            .checked_sub(HASH_LEN)
            .ok_or(Error::DecryptError)?;
        let (inner, received) = payload.split_at(inner_len);
        let expected = self
            .tag(seq, record_len, inner)
            .ok_or(Error::DecryptError)?;
        if glomar::constant_time::verify_slices_are_equal(expected.as_ref(), received).is_err() {
            return Err(Error::DecryptError);
        }
        payload.truncate(inner_len);
        msg.into_tls13_unpadded_message()
    }
}

#[cfg(test)]
mod tests {
    use glomar::hmac;
    use rustls::crypto::tls13::OkmBlock;

    use crate::cipher_suite::TLS13_SHA256_SHA256;

    /// rustls's own traffic-key derivation hands the record layer the
    /// secret, whose `key` and `iv` are then RFC 8446's, hash-length, each
    /// one HMAC block: `HMAC(secret, HkdfLabel || 0x01)`.
    #[test]
    fn record_key_is_rfc8446_key_and_iv() -> Result<(), &'static str> {
        let suite = TLS13_SHA256_SHA256.tls13().ok_or("not TLS 1.3")?;
        let secret: [u8; 32] = rand::random();
        let expander = suite
            .hkdf_provider
            .expander_for_okm(&OkmBlock::new(&secret));
        let key = rustls::internal::derive_traffic_key(expander.as_ref(), suite.aead_alg);
        assert_eq!(key.as_ref(), secret);

        let secret_key = hmac::Key::new(hmac::HMAC_SHA256, &secret);
        let iv = hmac::sign(&secret_key, b"\x00\x20\x08tls13 iv\x00\x01");
        let write_key = hmac::sign(&secret_key, b"\x00\x20\x09tls13 key\x00\x01");
        let record = super::RecordKey::new(&key);
        assert_eq!(record.iv.as_ref(), iv.as_ref());

        let seq: u64 = rand::random();
        let mut nonce = record.iv.to_vec();
        for (n, s) in nonce.iter_mut().skip(24).zip(seq.to_be_bytes()) {
            *n ^= s;
        }
        let inner: [u8; 20] = rand::random();
        let aad = [23, 3, 3, 0, 52];
        let tag = hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA256, write_key.as_ref()),
            &[&nonce[..], &aad, &inner].concat(),
        );
        let ours = record.tag(seq, 52, &inner).ok_or("no record key")?;
        assert_eq!(ours.as_ref(), tag.as_ref());
        Ok(())
    }
}
