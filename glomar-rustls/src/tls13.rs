use glomar::aead;
use glomar::gost::{TlsTree, TlsTreeParameters};
use glomar::zeroize::Zeroizing;
use rustls::crypto::cipher::{
    AeadKey, InboundOpaqueMessage, InboundPlainMessage, Iv, MessageDecrypter, MessageEncrypter,
    OutboundOpaqueMessage, OutboundPlainMessage, PrefixedPayload, Tls13AeadAlgorithm,
    UnsupportedOperationError, make_tls13_aad,
};
use rustls::crypto::hmac::Hmac;
use rustls::crypto::tls13::HkdfUsingHmac;

use rustls::{
    CipherSuite, CipherSuiteCommon, ConnectionTrafficSecrets, ContentType, Error, ProtocolVersion,
    SupportedCipherSuite, Tls13CipherSuite,
};

use crate::wide_iv::{self, WideIvHkdf};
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
    pub(super) const TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_L: CipherSuite =
        CipherSuite::Unknown(0xc103);
    pub(super) const TLS_GOSTR341112_256_WITH_MAGMA_MGM_L: CipherSuite =
        CipherSuite::Unknown(0xc104);
    pub(super) const TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_S: CipherSuite =
        CipherSuite::Unknown(0xc105);
    pub(super) const TLS_GOSTR341112_256_WITH_MAGMA_MGM_S: CipherSuite =
        CipherSuite::Unknown(0xc106);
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
        aead_alg: &Aead::new(
            &aead::AES_256_GCM,
            Some(|key, iv| ConnectionTrafficSecrets::Aes256Gcm { key, iv }),
        ),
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
        aead_alg: &Aead::new(
            &aead::AES_128_GCM,
            Some(|key, iv| ConnectionTrafficSecrets::Aes128Gcm { key, iv }),
        ),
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
        aead_alg: &Aead::new(
            &aead::CHACHA20_POLY1305,
            Some(|key, iv| ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv }),
        ),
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
        aead_alg: &Aead::new(&aead::AES_128_CCM, None),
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
        aead_alg: &Aead::new(&aead::AES_128_CCM_8, None),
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
        hkdf_provider: &WideIvHkdf(&hash::HMAC_SHA256),
        aead_alg: &Aead::wide_iv(&aead::AEGIS_128L, &hash::HMAC_SHA256),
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
        hkdf_provider: &WideIvHkdf(&hash::HMAC_SHA256),
        aead_alg: &Aead::wide_iv(&aead::ASCON_AEAD128, &hash::HMAC_SHA256),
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
        hkdf_provider: &WideIvHkdf(&hash::HMAC_ASCON_HASH256),
        aead_alg: &Aead::wide_iv(&aead::ASCON_AEAD128, &hash::HMAC_ASCON_HASH256),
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
        aead_alg: &Aead::new(
            &aead::AES_128_GCM,
            Some(|key, iv| ConnectionTrafficSecrets::Aes128Gcm { key, iv }),
        ),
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
        aead_alg: &Aead::new(&aead::AES_128_CCM, None),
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
        aead_alg: &Aead::new(&aead::SM4_GCM, None),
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
        aead_alg: &Aead::new(&aead::SM4_CCM, None),
        quic: None,
    });

/// `TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_L` (RFC 9367): Kuznyechik in
/// MGM, with Streebog-256 for the transcript and HKDF, and a 16-byte record
/// IV like [`TLS13_AEGIS_128L_SHA256`].
///
/// `TLSTREE` derives a key for every 8192 records, so a connection has no
/// limit of its own. Not for QUIC: no RFC defines GOST header protection.
pub static TLS13_GOSTR341112_256_WITH_KUZNYECHIK_MGM_L: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: code::TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_L,
            hash_provider: &hash::STREEBOG_256,
            confidentiality_limit: u64::MAX,
        },
        hkdf_provider: &WideIvHkdf(&hash::HMAC_STREEBOG_256),
        aead_alg: &Aead::tree(&aead::KUZNYECHIK_MGM, TlsTreeParameters::KUZNYECHIK_MGM_L),
        quic: None,
    });

/// `TLS_GOSTR341112_256_WITH_MAGMA_MGM_L` (RFC 9367): as
/// [`TLS13_GOSTR341112_256_WITH_KUZNYECHIK_MGM_L`] with Magma, whose blocks,
/// IVs and tags are of 8 bytes. A key for every 128 records.
pub static TLS13_GOSTR341112_256_WITH_MAGMA_MGM_L: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: code::TLS_GOSTR341112_256_WITH_MAGMA_MGM_L,
            hash_provider: &hash::STREEBOG_256,
            confidentiality_limit: u64::MAX,
        },
        hkdf_provider: &WideIvHkdf(&hash::HMAC_STREEBOG_256),
        aead_alg: &Aead::tree(&aead::MAGMA_MGM, TlsTreeParameters::MAGMA_MGM_L),
        quic: None,
    });

/// `TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_S` (RFC 9367): as
/// [`TLS13_GOSTR341112_256_WITH_KUZNYECHIK_MGM_L`], with a key for every 8
/// records and `2^42` records per traffic key.
pub static TLS13_GOSTR341112_256_WITH_KUZNYECHIK_MGM_S: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: code::TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_S,
            hash_provider: &hash::STREEBOG_256,
            confidentiality_limit: (1 << 42) - SNMAX_MARGIN,
        },
        hkdf_provider: &WideIvHkdf(&hash::HMAC_STREEBOG_256),
        aead_alg: &Aead::tree(&aead::KUZNYECHIK_MGM, TlsTreeParameters::KUZNYECHIK_MGM_S),
        quic: None,
    });

/// `TLS_GOSTR341112_256_WITH_MAGMA_MGM_S` (RFC 9367): as
/// [`TLS13_GOSTR341112_256_WITH_MAGMA_MGM_L`], with a key for every record
/// and `2^39` records per traffic key.
pub static TLS13_GOSTR341112_256_WITH_MAGMA_MGM_S: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: code::TLS_GOSTR341112_256_WITH_MAGMA_MGM_S,
            hash_provider: &hash::STREEBOG_256,
            confidentiality_limit: (1 << 39) - SNMAX_MARGIN,
        },
        hkdf_provider: &WideIvHkdf(&hash::HMAC_STREEBOG_256),
        aead_alg: &Aead::tree(&aead::MAGMA_MGM, TlsTreeParameters::MAGMA_MGM_S),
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
        hkdf_provider: &WideIvHkdf(&hash::HMAC_SHA256),
        aead_alg: &integrity::Sha256,
        quic: None,
    });

/// SP 800-232's `2^54` bytes per key over full `2^14`-byte records, each
/// charged a block more by glomar's own limit.
const ASCON_RECORDS: u64 = 1 << 39;

/// Records kept back from RFC 9367's `SNMAX`, for the key update itself and
/// alerts, as rustls keeps some back from `2^64`.
const SNMAX_MARGIN: u64 = 1 << 16;

struct Aead {
    alg: &'static aead::Algorithm,
    /// `None` where rustls has no [`ConnectionTrafficSecrets`] variant.
    secrets: Option<fn(AeadKey, Iv) -> ConnectionTrafficSecrets>,
    /// The HMAC to derive the record key and IV with, the latter as long as
    /// the nonce, from the traffic secret that [`WideIvHkdf`] gives as the
    /// key; rustls's own `Iv` is ignored.
    wide_iv: Option<&'static dyn Hmac>,
    /// The traffic key is the root of record keys (RFC 9367 section 4.1.2).
    tree: Option<TlsTreeParameters>,
}

impl Aead {
    const fn new(
        alg: &'static aead::Algorithm,
        secrets: Option<fn(AeadKey, Iv) -> ConnectionTrafficSecrets>,
    ) -> Self {
        Self {
            alg,
            secrets,
            wide_iv: None,
            tree: None,
        }
    }

    const fn wide_iv(alg: &'static aead::Algorithm, hmac: &'static dyn Hmac) -> Self {
        Self {
            alg,
            secrets: None,
            wide_iv: Some(hmac),
            tree: None,
        }
    }

    const fn tree(alg: &'static aead::Algorithm, parameters: TlsTreeParameters) -> Self {
        Self {
            tree: Some(parameters),
            ..Self::wide_iv(alg, &hash::HMAC_STREEBOG_256)
        }
    }

    fn record_key(&self, key: &AeadKey, iv: &Iv) -> RecordKey {
        let mut wide_key = Zeroizing::new([0; aead::MAX_KEY_LEN]);
        let mut record_iv = [0; MAX_IV_LEN];
        let iv_len = match self.wide_iv {
            Some(_) => self.alg.nonce_len(),
            None => iv.as_ref().len(),
        };
        // rustls hands over exactly `key_len()` bytes, so only a broken
        // caller gets `None`, and then every record fails.
        let key = record_iv.get_mut(..iv_len).and_then(|record_iv| {
            if let Some(hmac) = self.wide_iv {
                let wide_key = wide_key.get_mut(..self.alg.key_len())?;
                wide_iv::traffic_key(hmac, key.as_ref(), wide_key, record_iv).ok()?;
                Some(&*wide_key)
            } else {
                record_iv.copy_from_slice(iv.as_ref());
                Some(key.as_ref())
            }
        });
        let mut rekeying = self.tree.zip(key).and_then(|(parameters, root)| {
            Some(Rekeying {
                alg: self.alg,
                tree: TlsTree::new(parameters, root.try_into().ok()?),
                seq: 0,
            })
        });
        let key = rekeying
            .as_mut()
            .map_or_else(|| less_safe_key(self.alg, key?), |rekeying| rekeying.key(0));
        RecordKey {
            key,
            rekeying,
            iv: record_iv,
            iv_len,
            tag_len: self.alg.tag_len(),
        }
    }
}

/// AEGIS-128L's, Ascon-AEAD128's and Kuznyechik-MGM's nonces.
const MAX_IV_LEN: usize = 16;

impl Tls13AeadAlgorithm for Aead {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        Box::new(self.record_key(&key, &iv))
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        Box::new(self.record_key(&key, &iv))
    }

    fn key_len(&self) -> usize {
        match self.wide_iv {
            Some(_) => wide_iv::SECRET_LEN,
            None => self.alg.key_len(),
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

fn less_safe_key(alg: &'static aead::Algorithm, key: &[u8]) -> Option<aead::LessSafeKey> {
    aead::UnboundKey::new(alg, key)
        .ok()
        .map(aead::LessSafeKey::new)
}

/// RFC 9367's `TLSTREE`, which gives records their keys.
struct Rekeying {
    alg: &'static aead::Algorithm,
    tree: TlsTree,
    /// The record whose key is the current one.
    seq: u64,
}

impl Rekeying {
    /// The key for record `seq`; `None` past the suite's `SNMAX`.
    fn key(&mut self, seq: u64) -> Option<aead::LessSafeKey> {
        self.seq = seq;
        less_safe_key(self.alg, self.tree.key(seq).ok()?)
    }
}

/// One direction's record protection, RFC 8446 section 5.2.
struct RecordKey {
    key: Option<aead::LessSafeKey>,
    rekeying: Option<Rekeying>,
    iv: [u8; MAX_IV_LEN],
    iv_len: usize,
    tag_len: usize,
}

impl RecordKey {
    /// The key for record `seq`, and its nonce: the IV, its last 8 bytes XOR
    /// `seq` big-endian (RFC 8446 section 5.3). MGM's loses its first bit
    /// (RFC 9367 section 4.1.1).
    fn at(&mut self, seq: u64) -> Option<(&aead::LessSafeKey, aead::Nonce)> {
        let mut nonce = self.iv;
        let nonce = nonce.get_mut(..self.iv_len)?;
        let tail = nonce.len().checked_sub(8)?;
        for (n, s) in nonce.iter_mut().skip(tail).zip(seq.to_be_bytes()) {
            *n ^= s;
        }
        if let Some(rekeying) = &mut self.rekeying {
            *nonce.first_mut()? &= 0x7f;
            if !rekeying.tree.same_key(rekeying.seq, seq) {
                self.key = rekeying.key(seq);
            }
        }
        let key = self.key.as_ref()?;
        Some((key, aead::Nonce::try_assume_unique_for_key(nonce).ok()?))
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

        let aad = aead::Aad::from(make_tls13_aad(total_len));
        let (key, nonce) = self.at(seq).ok_or(Error::EncryptError)?;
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
        let (key, nonce) = self.at(seq).ok_or(Error::DecryptError)?;
        let payload = &mut msg.payload;
        let aad = aead::Aad::from(make_tls13_aad(payload.len()));
        let plain_len = key
            .open_in_place(nonce, aad, payload)
            .map_err(|_| Error::DecryptError)?
            .len();
        payload.truncate(plain_len);
        msg.into_tls13_unpadded_message()
    }
}

#[cfg(test)]
mod tests {
    use rustls::crypto::cipher::{
        AeadKey, InboundOpaqueMessage, Iv, MessageDecrypter, OutboundChunks, OutboundPlainMessage,
    };
    use rustls::crypto::tls13::OkmBlock;
    use rustls::{ContentType, ProtocolVersion, SupportedCipherSuite};

    use super::{
        TLS13_GOSTR341112_256_WITH_KUZNYECHIK_MGM_S as KUZNYECHIK_S,
        TLS13_GOSTR341112_256_WITH_MAGMA_MGM_L as MAGMA_L,
        TLS13_GOSTR341112_256_WITH_MAGMA_MGM_S as MAGMA_S,
    };

    type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

    fn hex(s: &str) -> Vec<u8> {
        s.as_bytes()
            .chunks(2)
            .filter_map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
            .collect()
    }

    fn decrypter(suite: SupportedCipherSuite, secret: &[u8]) -> Result<Box<dyn MessageDecrypter>> {
        let suite = suite.tls13().ok_or("not TLS 1.3")?;
        let expander = suite.hkdf_provider.expander_for_okm(&OkmBlock::new(secret));
        let key: AeadKey = rustls::internal::derive_traffic_key(expander.as_ref(), suite.aead_alg);
        Ok(suite.aead_alg.decrypter(key, Iv::from([0; 12])))
    }

    /// RFC 9367 appendices A.1 and A.2: the server's first handshake
    /// records, from its traffic secret.
    #[test]
    fn rfc9367_records() -> Result {
        let finished = "1400002096145b6168e01c4cf2995096ee12c86b1f531f960a489de9c3442a2433e9aeee";
        for (suite, secret, records) in [
            (
                KUZNYECHIK_S,
                "70a5f2463df60dbaa2368b67fd45aeff7c1a0ba42d8abd72415ecd1d94e9ef54",
                &[(
                    "940e5d2c753ae5febd20012cc9e3eb24a379841e02abbe",
                    "080000020000",
                )][..],
            ),
            (
                MAGMA_L,
                "4ef868e55b27f8888a6f82daa70b011bdab1779510f08878a0222b3e2c76e683",
                &[
                    ("4967a7e1ae7bfb375a0f4b25459117", "080000020000"),
                    (
                        "3bfb2aeadbc349fd89afb8e481f8426bcc6b7f5d975fe05e5b28755c00bf353fca6a48e9f0145993c40ce06f37",
                        finished,
                    ),
                ],
            ),
        ] {
            let mut decrypter = decrypter(suite, &hex(secret))?;
            for (seq, (record, plaintext)) in (0..).zip(records) {
                let mut record = hex(record);
                let message = InboundOpaqueMessage::new(
                    ContentType::ApplicationData,
                    ProtocolVersion::TLSv1_2,
                    &mut record,
                );
                let message = decrypter.decrypt(message, seq)?;
                assert_eq!(message.typ, ContentType::Handshake);
                assert_eq!(message.payload, hex(plaintext));
            }
        }
        Ok(())
    }

    /// Past `SNMAX` there is no record key; below each suite's limit there is.
    #[test]
    fn records_stop_at_snmax() -> Result {
        for (suite, last) in [(KUZNYECHIK_S, (1 << 42) - 1), (MAGMA_S, (1 << 39) - 1)] {
            assert!(
                suite
                    .tls13()
                    .ok_or("not TLS 1.3")?
                    .common
                    .confidentiality_limit
                    < last
            );
            let mut encrypter = {
                let suite = suite.tls13().ok_or("not TLS 1.3")?;
                suite
                    .aead_alg
                    .encrypter(AeadKey::from(rand::random::<[u8; 32]>()), Iv::from([0; 12]))
            };
            let mut encrypts = |seq| {
                let message = OutboundPlainMessage {
                    typ: ContentType::ApplicationData,
                    version: ProtocolVersion::TLSv1_3,
                    payload: OutboundChunks::Single(b"data"),
                };
                encrypter.encrypt(message, seq).is_ok()
            };
            assert!(encrypts(last));
            assert!(!encrypts(last + 1));
        }
        Ok(())
    }
}
