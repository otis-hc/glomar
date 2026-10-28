use rustls::crypto::cipher::{
    AeadKey, InboundOpaqueMessage, InboundPlainMessage, Iv, MessageDecrypter, MessageEncrypter,
    Nonce, OutboundOpaqueMessage, OutboundPlainMessage, PrefixedPayload, Tls13AeadAlgorithm,
    UnsupportedOperationError, make_tls13_aad,
};
use rustls::crypto::tls13::HkdfUsingHmac;
use rustls::{
    CipherSuite, CipherSuiteCommon, ConnectionTrafficSecrets, ContentType, Error, ProtocolVersion,
    SupportedCipherSuite, Tls13CipherSuite,
};
use tachyon_crypto::aead;

use crate::{hash, quic};

/// `TLS_AES_256_GCM_SHA384`.
pub static TLS13_AES_256_GCM_SHA384: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS13_AES_256_GCM_SHA384,
            hash_provider: &hash::SHA384,
            // draft-irtf-cfrg-aead-limits-08, section 5.1.1.
            confidentiality_limit: 1 << 24,
        },
        hkdf_provider: &HkdfUsingHmac(&hash::HMAC_SHA384),
        aead_alg: &Aead {
            alg: &aead::AES_256_GCM,
            secrets: Some(|key, iv| ConnectionTrafficSecrets::Aes256Gcm { key, iv }),
        },
        quic: Some(&quic::KeyBuilder {
            packet_alg: &aead::AES_256_GCM,
            header_alg: &aead::quic::AES_256,
            confidentiality_limit: 1 << 23,
            integrity_limit: 1 << 52,
        }),
    });

/// `TLS_AES_128_GCM_SHA256`.
pub static TLS13_AES_128_GCM_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
            hash_provider: &hash::SHA256,
            confidentiality_limit: 1 << 24,
        },
        hkdf_provider: &HkdfUsingHmac(&hash::HMAC_SHA256),
        aead_alg: &Aead {
            alg: &aead::AES_128_GCM,
            secrets: Some(|key, iv| ConnectionTrafficSecrets::Aes128Gcm { key, iv }),
        },
        quic: Some(&quic::KeyBuilder {
            packet_alg: &aead::AES_128_GCM,
            header_alg: &aead::quic::AES_128,
            confidentiality_limit: 1 << 23,
            integrity_limit: 1 << 52,
        }),
    });

/// `TLS_CHACHA20_POLY1305_SHA256`.
pub static TLS13_CHACHA20_POLY1305_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            hash_provider: &hash::SHA256,
            // draft-irtf-cfrg-aead-limits-08, section 5.2.1.
            confidentiality_limit: u64::MAX,
        },
        hkdf_provider: &HkdfUsingHmac(&hash::HMAC_SHA256),
        aead_alg: &Aead {
            alg: &aead::CHACHA20_POLY1305,
            secrets: Some(|key, iv| ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv }),
        },
        quic: Some(&quic::KeyBuilder {
            packet_alg: &aead::CHACHA20_POLY1305,
            header_alg: &aead::quic::CHACHA20,
            // More than the 2^62 packet numbers QUIC has.
            confidentiality_limit: u64::MAX,
            integrity_limit: 1 << 36,
        }),
    });

/// `TLS_AES_128_CCM_SHA256`.
pub static TLS13_AES_128_CCM_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS13_AES_128_CCM_SHA256,
            hash_provider: &hash::SHA256,
            // draft-irtf-cfrg-aead-limits-08, section 5.3.1: CBC-MAC and CTR
            // each process the record, halving GCM's limit.
            confidentiality_limit: 1 << 23,
        },
        hkdf_provider: &HkdfUsingHmac(&hash::HMAC_SHA256),
        aead_alg: &Aead {
            alg: &aead::AES_128_CCM,
            secrets: None,
        },
        quic: Some(&quic::KeyBuilder {
            packet_alg: &aead::AES_128_CCM,
            header_alg: &aead::quic::AES_128,
            // 2^21.5, rounded down.
            confidentiality_limit: 2_965_820,
            integrity_limit: 2_965_820,
        }),
    });

/// `TLS_AES_128_CCM_8_SHA256`, for constrained devices only: its 64-bit tag
/// is why IANA does not recommend it.
pub static TLS13_AES_128_CCM_8_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS13_AES_128_CCM_8_SHA256,
            hash_provider: &hash::SHA256,
            // draft-irtf-cfrg-aead-limits-08, section 5.4.
            confidentiality_limit: 1 << 23,
        },
        hkdf_provider: &HkdfUsingHmac(&hash::HMAC_SHA256),
        aead_alg: &Aead {
            alg: &aead::AES_128_CCM_8,
            secrets: None,
        },
        // RFC 9001 section 5.3: QUIC must not negotiate it.
        quic: None,
    });

struct Aead {
    alg: &'static aead::Algorithm,
    /// `None` where rustls has no [`ConnectionTrafficSecrets`] variant.
    secrets: Option<fn(AeadKey, Iv) -> ConnectionTrafficSecrets>,
}

impl Aead {
    fn record_key(&self, key: &AeadKey, iv: Iv) -> RecordKey {
        RecordKey {
            // rustls hands over exactly `key_len()` bytes, so only a broken
            // caller gets `None`, and then every record fails.
            key: aead::UnboundKey::new(self.alg, key.as_ref())
                .ok()
                .map(aead::LessSafeKey::new),
            iv,
            tag_len: self.alg.tag_len(),
        }
    }
}

impl Tls13AeadAlgorithm for Aead {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        Box::new(self.record_key(&key, iv))
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        Box::new(self.record_key(&key, iv))
    }

    fn key_len(&self) -> usize {
        self.alg.key_len()
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        self.secrets
            .map(|secrets| secrets(key, iv))
            .ok_or(UnsupportedOperationError)
    }
}

/// One direction's record protection, RFC 8446 section 5.2.
struct RecordKey {
    key: Option<aead::LessSafeKey>,
    iv: Iv,
    tag_len: usize,
}

impl RecordKey {
    fn nonce(&self, seq: u64) -> aead::Nonce {
        aead::Nonce::assume_unique_for_key(Nonce::new(&self.iv, seq).0)
    }
}

impl MessageEncrypter for RecordKey {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let key = self.key.as_ref().ok_or(Error::EncryptError)?;
        let total_len = self.encrypted_payload_len(msg.payload.len());
        let mut payload = PrefixedPayload::with_capacity(total_len);
        payload.extend_from_chunks(&msg.payload);
        payload.extend_from_slice(&msg.typ.to_array());

        let aad = aead::Aad::from(make_tls13_aad(total_len));
        key.seal_in_place_append_tag(self.nonce(seq), aad, &mut payload)
            .map_err(|_| Error::EncryptError)?;

        // TLS 1.3 records carry the legacy 0x0303 version (RFC 8446 section 5.1).
        Ok(OutboundOpaqueMessage::new(
            ContentType::ApplicationData,
            ProtocolVersion::TLSv1_2,
            payload,
        ))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        // Content type byte, then the tag.
        payload_len.saturating_add(1).saturating_add(self.tag_len)
    }
}

impl MessageDecrypter for RecordKey {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let key = self.key.as_ref().ok_or(Error::DecryptError)?;
        let payload = &mut msg.payload;
        let aad = aead::Aad::from(make_tls13_aad(payload.len()));
        let plain_len = key
            .open_in_place(self.nonce(seq), aad, payload)
            .map_err(|_| Error::DecryptError)?
            .len();
        payload.truncate(plain_len);
        msg.into_tls13_unpadded_message()
    }
}
