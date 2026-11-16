use glomar::aead;
use rustls::crypto::cipher::{
    AeadKey, InboundOpaqueMessage, InboundPlainMessage, Iv, MessageDecrypter, MessageEncrypter,
    OutboundOpaqueMessage, OutboundPlainMessage, PrefixedPayload, Tls13AeadAlgorithm,
    UnsupportedOperationError, make_tls13_aad,
};
use rustls::crypto::tls13::HkdfUsingHmac;

use crate::wide_iv::WideIvHkdf;
use rustls::{
    CipherSuite, CipherSuiteCommon, ConnectionTrafficSecrets, ContentType, Error, ProtocolVersion,
    SupportedCipherSuite, Tls13CipherSuite,
};

use crate::{hash, integrity, quic};

/// Suites IANA lists with no name in rustls.
mod code {
    use rustls::CipherSuite;

    pub(super) const TLS_AEGIS_128L_SHA256: CipherSuite = CipherSuite::Unknown(0x1307);
    pub(super) const TLS_ASCONAEAD128_ASCONHASH256: CipherSuite = CipherSuite::Unknown(0x006e);
    pub(super) const TLS_ASCONAEAD128_SHA256: CipherSuite = CipherSuite::Unknown(0x006f);
    pub(super) const TLS_AES_128_GCM_ASCONHASH256: CipherSuite = CipherSuite::Unknown(0x0070);
    pub(super) const TLS_AES_128_CCM_ASCONHASH256: CipherSuite = CipherSuite::Unknown(0x0071);
    pub(super) const TLS_SM4_GCM_SM3: CipherSuite = CipherSuite::Unknown(0x00c6);
    pub(super) const TLS_SM4_CCM_SM3: CipherSuite = CipherSuite::Unknown(0x00c7);
    pub(super) const TLS_SHA256_SHA256: CipherSuite = CipherSuite::Unknown(0xc0b4);
}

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
            iv_in_key: false,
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
            iv_in_key: false,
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
            iv_in_key: false,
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
            iv_in_key: false,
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
            iv_in_key: false,
        },
        // RFC 9001 section 5.3: QUIC must not negotiate it.
        quic: None,
    });

/// `TLS_AEGIS_128L_SHA256` (draft-denis-tls-aegis), with a 16-byte record
/// IV (RFC 8446 section 5.3's `max(8, N_MIN)`). Not for QUIC.
pub static TLS13_AEGIS_128L_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: code::TLS_AEGIS_128L_SHA256,
            hash_provider: &hash::SHA256,
            // No birthday bound (draft-irtf-cfrg-aegis-aead-18 section 10.3).
            confidentiality_limit: u64::MAX,
        },
        hkdf_provider: &WideIvHkdf::new(&hash::HMAC_SHA256, &aead::AEGIS_128L),
        aead_alg: &Aead::wide_iv(&aead::AEGIS_128L),
        quic: None,
    });

/// `TLS_ASCONAEAD128_SHA256` (SP 800-232), with a 16-byte record IV like
/// [`TLS13_AEGIS_128L_SHA256`]. No published test vectors pin the record
/// layout; it matches no implementation yet. Not for QUIC.
pub static TLS13_ASCONAEAD128_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: code::TLS_ASCONAEAD128_SHA256,
            hash_provider: &hash::SHA256,
            confidentiality_limit: ASCON_RECORDS,
        },
        hkdf_provider: &WideIvHkdf::new(&hash::HMAC_SHA256, &aead::ASCON_AEAD128),
        aead_alg: &Aead::wide_iv(&aead::ASCON_AEAD128),
        quic: None,
    });

/// `TLS_ASCONAEAD128_ASCONHASH256`: [`TLS13_ASCONAEAD128_SHA256`] with
/// Ascon-Hash256 for the transcript and HKDF over
/// [`glomar::hmac::HMAC_ASCON_HASH256`]. Matches no implementation yet.
pub static TLS13_ASCONAEAD128_ASCONHASH256: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: code::TLS_ASCONAEAD128_ASCONHASH256,
            hash_provider: &hash::ASCON_HASH256,
            confidentiality_limit: ASCON_RECORDS,
        },
        hkdf_provider: &WideIvHkdf::new(&hash::HMAC_ASCON_HASH256, &aead::ASCON_AEAD128),
        aead_alg: &Aead::wide_iv(&aead::ASCON_AEAD128),
        quic: None,
    });

/// `TLS_AES_128_GCM_ASCONHASH256`: [`TLS13_AES_128_GCM_SHA256`]'s records
/// with Ascon-Hash256's key schedule. Matches no implementation yet.
pub static TLS13_AES_128_GCM_ASCONHASH256: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: code::TLS_AES_128_GCM_ASCONHASH256,
            hash_provider: &hash::ASCON_HASH256,
            confidentiality_limit: 1 << 24,
        },
        hkdf_provider: &HkdfUsingHmac(&hash::HMAC_ASCON_HASH256),
        aead_alg: &Aead {
            alg: &aead::AES_128_GCM,
            secrets: Some(|key, iv| ConnectionTrafficSecrets::Aes128Gcm { key, iv }),
            iv_in_key: false,
        },
        quic: None,
    });

/// `TLS_AES_128_CCM_ASCONHASH256`: [`TLS13_AES_128_CCM_SHA256`]'s records
/// with Ascon-Hash256's key schedule. Matches no implementation yet.
pub static TLS13_AES_128_CCM_ASCONHASH256: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: code::TLS_AES_128_CCM_ASCONHASH256,
            hash_provider: &hash::ASCON_HASH256,
            confidentiality_limit: 1 << 23,
        },
        hkdf_provider: &HkdfUsingHmac(&hash::HMAC_ASCON_HASH256),
        aead_alg: &Aead {
            alg: &aead::AES_128_CCM,
            secrets: None,
            iv_in_key: false,
        },
        quic: None,
    });

/// `TLS_SM4_GCM_SM3` (RFC 8998), with SM3 for the transcript and HKDF over
/// [`glomar::hmac::HMAC_SM3`]. Not for QUIC: no RFC defines SM4 header
/// protection.
pub static TLS13_SM4_GCM_SM3: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: code::TLS_SM4_GCM_SM3,
            hash_provider: &hash::SM3,
            // A 128-bit block, so AES-GCM's.
            confidentiality_limit: 1 << 24,
        },
        hkdf_provider: &HkdfUsingHmac(&hash::HMAC_SM3),
        aead_alg: &Aead {
            alg: &aead::SM4_GCM,
            secrets: None,
            iv_in_key: false,
        },
        quic: None,
    });

/// `TLS_SM4_CCM_SM3` (RFC 8998), as [`TLS13_SM4_GCM_SM3`] with SM4-CCM.
pub static TLS13_SM4_CCM_SM3: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: code::TLS_SM4_CCM_SM3,
            hash_provider: &hash::SM3,
            confidentiality_limit: 1 << 23,
        },
        hkdf_provider: &HkdfUsingHmac(&hash::HMAC_SM3),
        aead_alg: &Aead {
            alg: &aead::SM4_CCM,
            secrets: None,
            iv_in_key: false,
        },
        quic: None,
    });

/// `TLS_SHA256_SHA256` (RFC 9150): **integrity only**.
///
/// Records, from the server's certificate on, cross the wire in the clear,
/// authenticated by HMAC-SHA-256. For networks where data must be
/// inspectable but not forgeable, never where secrecy matters. Not for
/// QUIC.
pub static TLS13_SHA256_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: code::TLS_SHA256_SHA256,
            hash_provider: &hash::SHA256,
            // Nothing to keep confidential, and HMAC has no nonce bound.
            confidentiality_limit: u64::MAX,
        },
        hkdf_provider: &integrity::Sha256,
        aead_alg: &integrity::Sha256,
        quic: None,
    });

/// SP 800-232's `2^54` bytes per key over full `2^14`-byte records, each
/// charged a block more by glomar's own limit.
const ASCON_RECORDS: u64 = 1 << 39;

struct Aead {
    alg: &'static aead::Algorithm,
    /// `None` where rustls has no [`ConnectionTrafficSecrets`] variant.
    secrets: Option<fn(AeadKey, Iv) -> ConnectionTrafficSecrets>,
    /// The key ends with the record IV, as long as the nonce, which
    /// [`WideIvHkdf`] puts there; rustls's own `Iv` is ignored.
    iv_in_key: bool,
}

impl Aead {
    const fn wide_iv(alg: &'static aead::Algorithm) -> Self {
        Self {
            alg,
            secrets: None,
            iv_in_key: true,
        }
    }

    fn record_key(&self, key: &AeadKey, iv: &Iv) -> RecordKey {
        let (key, iv) = if self.iv_in_key {
            key.as_ref().split_at(self.alg.key_len())
        } else {
            (key.as_ref(), iv.as_ref())
        };
        let mut record_iv = [0; MAX_IV_LEN];
        if let Some(r) = record_iv.get_mut(..iv.len()) {
            r.copy_from_slice(iv);
        }
        RecordKey {
            // rustls hands over exactly `key_len()` bytes, so only a broken
            // caller gets `None`, and then every record fails.
            key: aead::UnboundKey::new(self.alg, key)
                .ok()
                .map(aead::LessSafeKey::new),
            iv: record_iv,
            iv_len: iv.len().min(MAX_IV_LEN),
            tag_len: self.alg.tag_len(),
        }
    }
}

/// AEGIS-128L's and Ascon-AEAD128's nonces.
const MAX_IV_LEN: usize = 16;

impl Tls13AeadAlgorithm for Aead {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        Box::new(self.record_key(&key, &iv))
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        Box::new(self.record_key(&key, &iv))
    }

    fn key_len(&self) -> usize {
        if self.iv_in_key {
            self.alg.key_len().saturating_add(self.alg.nonce_len())
        } else {
            self.alg.key_len()
        }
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
    iv: [u8; MAX_IV_LEN],
    iv_len: usize,
    tag_len: usize,
}

impl RecordKey {
    /// The IV, its last 8 bytes XOR `seq` big-endian (RFC 8446 section
    /// 5.3).
    fn nonce(&self, seq: u64) -> Result<aead::Nonce, ()> {
        let mut nonce = self.iv;
        let nonce = nonce.get_mut(..self.iv_len).ok_or(())?;
        let tail = nonce.len().checked_sub(8).ok_or(())?;
        for (n, s) in nonce.iter_mut().skip(tail).zip(seq.to_be_bytes()) {
            *n ^= s;
        }
        aead::Nonce::try_assume_unique_for_key(nonce).map_err(|_| ())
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
        let nonce = self.nonce(seq).map_err(|()| Error::EncryptError)?;
        key.seal_in_place_append_tag(nonce, aad, &mut payload)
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
            .open_in_place(
                self.nonce(seq).map_err(|()| Error::DecryptError)?,
                aad,
                payload,
            )
            .map_err(|_| Error::DecryptError)?
            .len();
        payload.truncate(plain_len);
        msg.into_tls13_unpadded_message()
    }
}
