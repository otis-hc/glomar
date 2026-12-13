use glomar::aead;
use rustls::crypto::KeyExchangeAlgorithm;
use rustls::crypto::cipher::{
    AeadKey, InboundOpaqueMessage, InboundPlainMessage, Iv, KeyBlockShape, MessageDecrypter,
    MessageEncrypter, NONCE_LEN, Nonce, OutboundOpaqueMessage, OutboundPlainMessage,
    PrefixedPayload, Tls12AeadAlgorithm, UnsupportedOperationError, make_tls12_aad,
};
use rustls::crypto::tls12::PrfUsingHmac;
use rustls::{
    CipherSuite, CipherSuiteCommon, ConnectionTrafficSecrets, Error, SignatureScheme,
    SupportedCipherSuite, Tls12CipherSuite,
};

use crate::cbc::{
    AES_128_CBC_SHA, AES_128_CBC_SHA256, AES_256_CBC_SHA, AES_256_CBC_SHA256, AES_256_CBC_SHA384,
    ARIA_128_CBC_SHA256, ARIA_256_CBC_SHA384, CAMELLIA_128_CBC_SHA, CAMELLIA_128_CBC_SHA256,
    CAMELLIA_256_CBC_SHA, CAMELLIA_256_CBC_SHA256, CAMELLIA_256_CBC_SHA384, DES_EDE3_CBC_SHA,
    SEED_CBC_SHA,
};
use crate::{cbc, hash};

macro_rules! suites {
    ($($(#[$doc:meta])* $name:ident: $kx:ident $sign:ident, $prf:ident, $aead:ident;)+) => {$(
        $(#[$doc])*
        pub static $name: SupportedCipherSuite = SupportedCipherSuite::Tls12(&Tls12CipherSuite {
            common: CipherSuiteCommon {
                suite: CipherSuite::$name,
                hash_provider: $prf.hash,
                confidentiality_limit: $aead.confidentiality_limit,
            },
            prf_provider: $prf.prf,
            kx: KeyExchangeAlgorithm::$kx,
            sign: $sign,
            aead_alg: &$aead,
        });
    )+};
}

suites! {
    /// `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384` (RFC 5289).
    TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384: ECDHE ECDSA, SHA384, AES_256_GCM;

    /// `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256` (RFC 5289).
    TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256: ECDHE ECDSA, SHA256, AES_128_GCM;

    /// `TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256` (RFC 7905).
    TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256: ECDHE ECDSA, SHA256, CHACHA20_POLY1305;

    /// `TLS_ECDHE_ECDSA_WITH_AES_256_CCM` (RFC 7251). CCM suites use SHA-256
    /// regardless of key size (RFC 6655 section 3).
    TLS_ECDHE_ECDSA_WITH_AES_256_CCM: ECDHE ECDSA, SHA256, AES_256_CCM;

    /// `TLS_ECDHE_ECDSA_WITH_AES_128_CCM` (RFC 7251).
    TLS_ECDHE_ECDSA_WITH_AES_128_CCM: ECDHE ECDSA, SHA256, AES_128_CCM;

    /// `TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8` (RFC 7251), for constrained
    /// devices only: IANA does not recommend its 64-bit tag.
    TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8: ECDHE ECDSA, SHA256, AES_256_CCM_8;

    /// `TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8` (RFC 7251), for constrained
    /// devices only: IANA does not recommend its 64-bit tag.
    TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8: ECDHE ECDSA, SHA256, AES_128_CCM_8;

    /// `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384` (RFC 5289).
    TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384: ECDHE RSA, SHA384, AES_256_GCM;

    /// `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` (RFC 5289).
    TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256: ECDHE RSA, SHA256, AES_128_GCM;

    /// `TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256` (RFC 7905).
    TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256: ECDHE RSA, SHA256, CHACHA20_POLY1305;

    /// `TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_GCM_SHA384` (RFC 6367).
    TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_GCM_SHA384: ECDHE ECDSA, SHA384, CAMELLIA_256_GCM;

    /// `TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_GCM_SHA256` (RFC 6367).
    TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_GCM_SHA256: ECDHE ECDSA, SHA256, CAMELLIA_128_GCM;

    /// `TLS_ECDHE_RSA_WITH_CAMELLIA_256_GCM_SHA384` (RFC 6367).
    TLS_ECDHE_RSA_WITH_CAMELLIA_256_GCM_SHA384: ECDHE RSA, SHA384, CAMELLIA_256_GCM;

    /// `TLS_ECDHE_RSA_WITH_CAMELLIA_128_GCM_SHA256` (RFC 6367).
    TLS_ECDHE_RSA_WITH_CAMELLIA_128_GCM_SHA256: ECDHE RSA, SHA256, CAMELLIA_128_GCM;

    /// `TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384` (RFC 6209).
    TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384: ECDHE ECDSA, SHA384, ARIA_256_GCM;

    /// `TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256` (RFC 6209).
    TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256: ECDHE ECDSA, SHA256, ARIA_128_GCM;

    /// `TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384` (RFC 6209).
    TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384: ECDHE RSA, SHA384, ARIA_256_GCM;

    /// `TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256` (RFC 6209).
    TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256: ECDHE RSA, SHA256, ARIA_128_GCM;

    /// `TLS_DHE_RSA_WITH_AES_256_GCM_SHA384` (RFC 5288).
    TLS_DHE_RSA_WITH_AES_256_GCM_SHA384: DHE RSA, SHA384, AES_256_GCM;

    /// `TLS_DHE_RSA_WITH_AES_128_GCM_SHA256` (RFC 5288).
    TLS_DHE_RSA_WITH_AES_128_GCM_SHA256: DHE RSA, SHA256, AES_128_GCM;

    /// `TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256` (RFC 7905).
    TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256: DHE RSA, SHA256, CHACHA20_POLY1305;

    /// `TLS_DHE_RSA_WITH_AES_256_CCM` (RFC 6655).
    TLS_DHE_RSA_WITH_AES_256_CCM: DHE RSA, SHA256, AES_256_CCM;

    /// `TLS_DHE_RSA_WITH_AES_128_CCM` (RFC 6655).
    TLS_DHE_RSA_WITH_AES_128_CCM: DHE RSA, SHA256, AES_128_CCM;

    /// `TLS_DHE_RSA_WITH_AES_256_CCM_8` (RFC 6655), for constrained devices
    /// only: IANA does not recommend its 64-bit tag.
    TLS_DHE_RSA_WITH_AES_256_CCM_8: DHE RSA, SHA256, AES_256_CCM_8;

    /// `TLS_DHE_RSA_WITH_AES_128_CCM_8` (RFC 6655), for constrained devices
    /// only: IANA does not recommend its 64-bit tag.
    TLS_DHE_RSA_WITH_AES_128_CCM_8: DHE RSA, SHA256, AES_128_CCM_8;

    /// `TLS_DHE_RSA_WITH_CAMELLIA_256_GCM_SHA384` (RFC 6367).
    TLS_DHE_RSA_WITH_CAMELLIA_256_GCM_SHA384: DHE RSA, SHA384, CAMELLIA_256_GCM;

    /// `TLS_DHE_RSA_WITH_CAMELLIA_128_GCM_SHA256` (RFC 6367).
    TLS_DHE_RSA_WITH_CAMELLIA_128_GCM_SHA256: DHE RSA, SHA256, CAMELLIA_128_GCM;

    /// `TLS_DHE_RSA_WITH_ARIA_256_GCM_SHA384` (RFC 6209).
    TLS_DHE_RSA_WITH_ARIA_256_GCM_SHA384: DHE RSA, SHA384, ARIA_256_GCM;

    /// `TLS_DHE_RSA_WITH_ARIA_128_GCM_SHA256` (RFC 6209).
    TLS_DHE_RSA_WITH_ARIA_128_GCM_SHA256: DHE RSA, SHA256, ARIA_128_GCM;

    // MAC-then-encrypt CBC (RFC 5246 section 6.2.3.2), legacy peers only. The
    // `SHA384` suites take the SHA-384 PRF; the rest take TLS 1.2's SHA-256 PRF,
    // as RFC 5246 section 5 sets for suites defined before it.

    /// `TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384` (RFC 5289).
    TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384: ECDHE ECDSA, SHA384_CBC, AES_256_CBC_SHA384;

    /// `TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384` (RFC 6367).
    TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384: ECDHE ECDSA, SHA384_CBC, CAMELLIA_256_CBC_SHA384;

    /// `TLS_ECDHE_ECDSA_WITH_ARIA_256_CBC_SHA384` (RFC 6209).
    TLS_ECDHE_ECDSA_WITH_ARIA_256_CBC_SHA384: ECDHE ECDSA, SHA384_CBC, ARIA_256_CBC_SHA384;

    /// `TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA` (RFC 8422).
    TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA: ECDHE ECDSA, SHA256, AES_256_CBC_SHA;

    /// `TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA` (RFC 8422).
    TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA: ECDHE ECDSA, SHA256, AES_128_CBC_SHA;

    /// `TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256` (RFC 5289).
    TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256: ECDHE ECDSA, SHA256, AES_128_CBC_SHA256;

    /// `TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256` (RFC 6367).
    TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256: ECDHE ECDSA, SHA256, CAMELLIA_128_CBC_SHA256;

    /// `TLS_ECDHE_ECDSA_WITH_ARIA_128_CBC_SHA256` (RFC 6209).
    TLS_ECDHE_ECDSA_WITH_ARIA_128_CBC_SHA256: ECDHE ECDSA, SHA256, ARIA_128_CBC_SHA256;

    /// `TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA` (RFC 8422).
    TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA: ECDHE ECDSA, SHA256, DES_EDE3_CBC_SHA;

    /// `TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384` (RFC 5289).
    TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384: ECDHE RSA, SHA384_CBC, AES_256_CBC_SHA384;

    /// `TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384` (RFC 6367).
    TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384: ECDHE RSA, SHA384_CBC, CAMELLIA_256_CBC_SHA384;

    /// `TLS_ECDHE_RSA_WITH_ARIA_256_CBC_SHA384` (RFC 6209).
    TLS_ECDHE_RSA_WITH_ARIA_256_CBC_SHA384: ECDHE RSA, SHA384_CBC, ARIA_256_CBC_SHA384;

    /// `TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA` (RFC 8422).
    TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA: ECDHE RSA, SHA256, AES_256_CBC_SHA;

    /// `TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA` (RFC 8422).
    TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA: ECDHE RSA, SHA256, AES_128_CBC_SHA;

    /// `TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256` (RFC 5289).
    TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256: ECDHE RSA, SHA256, AES_128_CBC_SHA256;

    /// `TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256` (RFC 6367).
    TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256: ECDHE RSA, SHA256, CAMELLIA_128_CBC_SHA256;

    /// `TLS_ECDHE_RSA_WITH_ARIA_128_CBC_SHA256` (RFC 6209).
    TLS_ECDHE_RSA_WITH_ARIA_128_CBC_SHA256: ECDHE RSA, SHA256, ARIA_128_CBC_SHA256;

    /// `TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA` (RFC 8422).
    TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA: ECDHE RSA, SHA256, DES_EDE3_CBC_SHA;

    /// `TLS_DHE_RSA_WITH_AES_256_CBC_SHA256` (RFC 5246).
    TLS_DHE_RSA_WITH_AES_256_CBC_SHA256: DHE RSA, SHA256, AES_256_CBC_SHA256;

    /// `TLS_DHE_RSA_WITH_AES_128_CBC_SHA256` (RFC 5246).
    TLS_DHE_RSA_WITH_AES_128_CBC_SHA256: DHE RSA, SHA256, AES_128_CBC_SHA256;

    /// `TLS_DHE_RSA_WITH_AES_256_CBC_SHA` (RFC 5246).
    TLS_DHE_RSA_WITH_AES_256_CBC_SHA: DHE RSA, SHA256, AES_256_CBC_SHA;

    /// `TLS_DHE_RSA_WITH_AES_128_CBC_SHA` (RFC 5246).
    TLS_DHE_RSA_WITH_AES_128_CBC_SHA: DHE RSA, SHA256, AES_128_CBC_SHA;

    /// `TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256` (RFC 5932).
    TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256: DHE RSA, SHA256, CAMELLIA_256_CBC_SHA256;

    /// `TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256` (RFC 5932).
    TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256: DHE RSA, SHA256, CAMELLIA_128_CBC_SHA256;

    /// `TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA` (RFC 5932).
    TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA: DHE RSA, SHA256, CAMELLIA_256_CBC_SHA;

    /// `TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA` (RFC 5932).
    TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA: DHE RSA, SHA256, CAMELLIA_128_CBC_SHA;

    /// `TLS_DHE_RSA_WITH_ARIA_256_CBC_SHA384` (RFC 6209).
    TLS_DHE_RSA_WITH_ARIA_256_CBC_SHA384: DHE RSA, SHA384_CBC, ARIA_256_CBC_SHA384;

    /// `TLS_DHE_RSA_WITH_ARIA_128_CBC_SHA256` (RFC 6209).
    TLS_DHE_RSA_WITH_ARIA_128_CBC_SHA256: DHE RSA, SHA256, ARIA_128_CBC_SHA256;

    /// `TLS_DHE_RSA_WITH_SEED_CBC_SHA` (RFC 4162).
    TLS_DHE_RSA_WITH_SEED_CBC_SHA: DHE RSA, SHA256, SEED_CBC_SHA;

    /// `TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA` (RFC 5246).
    TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA: DHE RSA, SHA256, DES_EDE3_CBC_SHA;
}

/// Most preferred first, as in TLS 1.3.
static ECDSA: &[SignatureScheme] = &[
    SignatureScheme::ED25519,
    SignatureScheme::ED448,
    SignatureScheme::ECDSA_NISTP521_SHA512,
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::ECDSA_NISTP256_SHA256,
];

static RSA: &[SignatureScheme] = &[
    SignatureScheme::RSA_PSS_SHA512,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::RSA_PKCS1_SHA512,
    SignatureScheme::RSA_PKCS1_SHA384,
    SignatureScheme::RSA_PKCS1_SHA256,
];

/// A suite's handshake hash and the PRF over its HMAC.
struct Prf {
    hash: &'static hash::Hash,
    prf: &'static dyn rustls::crypto::tls12::Prf,
}

static SHA256: Prf = Prf {
    hash: &hash::SHA256,
    prf: &PrfUsingHmac(&hash::HMAC_SHA256),
};

static SHA384: Prf = Prf {
    hash: &hash::SHA384,
    prf: &PrfUsingHmac(&hash::HMAC_SHA384),
};

/// For the `CBC_SHA384` suites, whose MAC keys rustls can't carry whole.
static SHA384_CBC: Prf = Prf {
    hash: &hash::SHA384,
    prf: &cbc::SHA384_KEY_BLOCK,
};

// Confidentiality limits from draft-irtf-cfrg-aead-limits-08, as in TLS 1.3.
static AES_128_GCM: Aead = Aead {
    alg: &aead::AES_128_GCM,
    explicit_nonce_len: 8,
    confidentiality_limit: 1 << 24,
    secrets: Some(|key, iv| ConnectionTrafficSecrets::Aes128Gcm { key, iv }),
};

static AES_256_GCM: Aead = Aead {
    alg: &aead::AES_256_GCM,
    explicit_nonce_len: 8,
    confidentiality_limit: 1 << 24,
    secrets: Some(|key, iv| ConnectionTrafficSecrets::Aes256Gcm { key, iv }),
};

// RFC 6367 section 3.1: GCM with RFC 5288's nonce, so AES-GCM's limit.
static CAMELLIA_128_GCM: Aead = Aead {
    alg: &aead::CAMELLIA_128_GCM,
    explicit_nonce_len: 8,
    confidentiality_limit: 1 << 24,
    secrets: None,
};

static CAMELLIA_256_GCM: Aead = Aead {
    alg: &aead::CAMELLIA_256_GCM,
    explicit_nonce_len: 8,
    confidentiality_limit: 1 << 24,
    secrets: None,
};

// RFC 6209 section 2.2: GCM with RFC 5288's nonce, so AES-GCM's limit.
static ARIA_128_GCM: Aead = Aead {
    alg: &aead::ARIA_128_GCM,
    explicit_nonce_len: 8,
    confidentiality_limit: 1 << 24,
    secrets: None,
};

static ARIA_256_GCM: Aead = Aead {
    alg: &aead::ARIA_256_GCM,
    explicit_nonce_len: 8,
    confidentiality_limit: 1 << 24,
    secrets: None,
};

static CHACHA20_POLY1305: Aead = Aead {
    alg: &aead::CHACHA20_POLY1305,
    explicit_nonce_len: 0,
    confidentiality_limit: u64::MAX,
    secrets: Some(|key, iv| ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv }),
};

static AES_128_CCM: Aead = Aead::ccm(&aead::AES_128_CCM);
static AES_256_CCM: Aead = Aead::ccm(&aead::AES_256_CCM);
static AES_128_CCM_8: Aead = Aead::ccm(&aead::AES_128_CCM_8);
static AES_256_CCM_8: Aead = Aead::ccm(&aead::AES_256_CCM_8);

/// The record nonce is a fixed IV from the key block followed by an
/// explicit part sent with each record: 4 + 8 bytes for GCM (RFC 5288, and
/// RFC 6367 for Camellia) and CCM (RFC 6655), 12 + 0 for ChaCha20-Poly1305
/// (RFC 7905).
struct Aead {
    alg: &'static aead::Algorithm,
    explicit_nonce_len: usize,
    confidentiality_limit: u64,
    /// `None` where rustls has no [`ConnectionTrafficSecrets`] variant.
    secrets: Option<fn(AeadKey, Iv) -> ConnectionTrafficSecrets>,
}

impl Aead {
    const fn ccm(alg: &'static aead::Algorithm) -> Self {
        Self {
            alg,
            explicit_nonce_len: 8,
            confidentiality_limit: 1 << 23,
            secrets: None,
        }
    }

    const fn fixed_iv_len(&self) -> usize {
        NONCE_LEN.saturating_sub(self.explicit_nonce_len)
    }

    fn record_key(&self, key: &AeadKey, fixed_iv: &[u8], explicit: &[u8]) -> RecordKey {
        RecordKey {
            // rustls hands over exactly `enc_key_len` bytes, so only a broken
            // caller gets `None`, and then every record fails.
            key: aead::UnboundKey::new(self.alg, key.as_ref())
                .ok()
                .map(aead::LessSafeKey::new),
            iv: iv(fixed_iv, explicit),
            fixed_iv_len: self.fixed_iv_len(),
            tag_len: self.alg.tag_len(),
        }
    }
}

/// `fixed || explicit`, zero-padded to [`NONCE_LEN`].
fn iv(fixed: &[u8], explicit: &[u8]) -> Iv {
    let mut iv = [0; NONCE_LEN];
    for (out, &byte) in iv.iter_mut().zip(fixed.iter().chain(explicit)) {
        *out = byte;
    }
    Iv::from(iv)
}

impl Tls12AeadAlgorithm for Aead {
    /// `explicit` is a random start for the explicit nonce, which then
    /// counts by XOR with the sequence number, as rustls's own providers do.
    fn encrypter(&self, key: AeadKey, iv: &[u8], explicit: &[u8]) -> Box<dyn MessageEncrypter> {
        Box::new(self.record_key(&key, iv, explicit))
    }

    fn decrypter(&self, key: AeadKey, iv: &[u8]) -> Box<dyn MessageDecrypter> {
        Box::new(self.record_key(&key, iv, &[]))
    }

    fn key_block_shape(&self) -> KeyBlockShape {
        KeyBlockShape {
            enc_key_len: self.alg.key_len(),
            fixed_iv_len: self.fixed_iv_len(),
            explicit_nonce_len: self.explicit_nonce_len,
        }
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        fixed_iv: &[u8],
        explicit: &[u8],
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        self.secrets
            .map(|secrets| secrets(key, iv(fixed_iv, explicit)))
            .ok_or(UnsupportedOperationError)
    }
}

/// One direction's record protection, RFC 5246 section 6.2.3.3.
struct RecordKey {
    key: Option<aead::LessSafeKey>,
    iv: Iv,
    fixed_iv_len: usize,
    tag_len: usize,
}

/// RFC 5246 section 6.2.1.
const MAX_FRAGMENT_LEN: usize = 1 << 14;

impl RecordKey {
    const fn explicit_nonce_len(&self) -> usize {
        NONCE_LEN.saturating_sub(self.fixed_iv_len)
    }
}

impl MessageEncrypter for RecordKey {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let key = self.key.as_ref().ok_or(Error::EncryptError)?;
        let nonce = Nonce::new(&self.iv, seq).0;
        let mut payload =
            PrefixedPayload::with_capacity(self.encrypted_payload_len(msg.payload.len()));
        payload.extend_from_slice(nonce.get(self.fixed_iv_len..).unwrap_or_default());
        payload.extend_from_chunks(&msg.payload);

        let aad = aead::Aad::from(make_tls12_aad(seq, msg.typ, msg.version, msg.payload.len()));
        let plaintext = payload
            .as_mut()
            .get_mut(self.explicit_nonce_len()..)
            .ok_or(Error::EncryptError)?;
        let tag = key
            .seal_in_place_separate_tag(aead::Nonce::assume_unique_for_key(nonce), aad, plaintext)
            .map_err(|_| Error::EncryptError)?;
        payload.extend_from_slice(tag.as_ref());

        Ok(OutboundOpaqueMessage::new(msg.typ, msg.version, payload))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len
            .saturating_add(self.explicit_nonce_len())
            .saturating_add(self.tag_len)
    }
}

impl MessageDecrypter for RecordKey {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let key = self.key.as_ref().ok_or(Error::DecryptError)?;
        let explicit_len = self.explicit_nonce_len();
        let (explicit, sealed) = msg
            .payload
            .split_at_mut_checked(explicit_len)
            .ok_or(Error::DecryptError)?;
        let plain_len = sealed
            .len()
            .checked_sub(self.tag_len)
            .ok_or(Error::DecryptError)?;

        let mut nonce = Nonce::new(&self.iv, seq).0;
        for (out, &byte) in nonce
            .iter_mut()
            .skip(self.fixed_iv_len)
            .zip(explicit.iter())
        {
            *out = byte;
        }
        let aad = aead::Aad::from(make_tls12_aad(seq, msg.typ, msg.version, plain_len));
        key.open_in_place(aead::Nonce::assume_unique_for_key(nonce), aad, sealed)
            .map_err(|_| Error::DecryptError)?;

        if plain_len > MAX_FRAGMENT_LEN {
            return Err(Error::PeerSentOversizedRecord);
        }
        Ok(msg.into_plain_message_range(explicit_len..explicit_len.saturating_add(plain_len)))
    }
}
