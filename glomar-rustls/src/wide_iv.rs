//! TLS 1.3 record IVs longer than rustls's 12 bytes.
//!
//! RFC 8446 section 5.3 sizes the IV `max(8, N_MIN)`: 16 bytes for AEGIS-128L
//! and Ascon-AEAD128. rustls always derives a 12-byte `iv`, so the suite's
//! HKDF answers rustls's `key` request with `key || iv` at their real
//! lengths, and the AEAD splits them. Both halves are exactly the
//! `HKDF-Expand-Label`s RFC 8446 section 7.3 asks for.

use glomar::aead;
use rustls::crypto::hmac::{Hmac, Tag};
use rustls::crypto::tls13::{Hkdf, HkdfExpander, HkdfUsingHmac, OkmBlock, OutputLengthError};

pub(crate) struct WideIvHkdf {
    hkdf: HkdfUsingHmac<'static>,
    key_len: usize,
    iv_len: usize,
}

impl WideIvHkdf {
    pub(crate) const fn new(hmac: &'static dyn Hmac, aead: &'static aead::Algorithm) -> Self {
        Self {
            hkdf: HkdfUsingHmac(hmac),
            key_len: aead.key_len(),
            iv_len: aead.nonce_len(),
        }
    }

    fn wrap(&self, inner: Box<dyn HkdfExpander>) -> Box<dyn HkdfExpander> {
        Box::new(Expander {
            inner,
            key_len: self.key_len,
            iv_len: self.iv_len,
        })
    }
}

impl Hkdf for WideIvHkdf {
    fn extract_from_zero_ikm(&self, salt: Option<&[u8]>) -> Box<dyn HkdfExpander> {
        self.wrap(self.hkdf.extract_from_zero_ikm(salt))
    }

    fn extract_from_secret(&self, salt: Option<&[u8]>, secret: &[u8]) -> Box<dyn HkdfExpander> {
        self.wrap(self.hkdf.extract_from_secret(salt, secret))
    }

    fn expander_for_okm(&self, okm: &OkmBlock) -> Box<dyn HkdfExpander> {
        self.wrap(self.hkdf.expander_for_okm(okm))
    }

    fn hmac_sign(&self, key: &OkmBlock, message: &[u8]) -> Tag {
        self.hkdf.hmac_sign(key, message)
    }
}

struct Expander {
    inner: Box<dyn HkdfExpander>,
    key_len: usize,
    iv_len: usize,
}

impl Expander {
    /// RFC 8446 section 7.1's `HKDF-Expand-Label(secret, label, "", len)`.
    fn expand_label(&self, label: &[u8], output: &mut [u8]) -> Result<(), OutputLengthError> {
        let len = u16::try_from(output.len()).map_err(|_| OutputLengthError)?;
        let label_len = u8::try_from(LABEL_PREFIX.len().saturating_add(label.len()))
            .map_err(|_| OutputLengthError)?;
        let info: [&[u8]; 6] = [
            &len.to_be_bytes(),
            &[label_len],
            LABEL_PREFIX,
            label,
            &[0],
            &[],
        ];
        self.inner.expand_slice(&info, output)
    }

    /// Whether `info` is rustls's traffic-key label, for `key || iv`.
    fn is_traffic_key(&self, info: &[&[u8]]) -> bool {
        let Ok(wide) = u16::try_from(self.key_len.saturating_add(self.iv_len)) else {
            return false;
        };
        matches!(info, [len, _, LABEL_PREFIX, b"key", [0], []] if *len == wide.to_be_bytes())
    }
}

const LABEL_PREFIX: &[u8] = b"tls13 ";

impl HkdfExpander for Expander {
    fn expand_slice(&self, info: &[&[u8]], output: &mut [u8]) -> Result<(), OutputLengthError> {
        if !self.is_traffic_key(info) {
            return self.inner.expand_slice(info, output);
        }
        let (key, rest) = output
            .split_at_mut_checked(self.key_len)
            .ok_or(OutputLengthError)?;
        let (iv, rest) = rest
            .split_at_mut_checked(self.iv_len)
            .ok_or(OutputLengthError)?;
        rest.fill(0);
        self.expand_label(b"key", key)?;
        self.expand_label(b"iv", iv)
    }

    fn expand_block(&self, info: &[&[u8]]) -> OkmBlock {
        self.inner.expand_block(info)
    }

    fn hash_len(&self) -> usize {
        self.inner.hash_len()
    }
}

#[cfg(test)]
mod tests {
    use glomar::hmac;
    use rustls::crypto::tls13::OkmBlock;

    use crate::cipher_suite::{
        TLS13_AEGIS_128L_SHA256, TLS13_ASCONAEAD128_ASCONHASH256, TLS13_ASCONAEAD128_SHA256,
    };

    type Result = std::result::Result<(), &'static str>;

    fn hex(s: &str) -> Vec<u8> {
        s.as_bytes()
            .chunks(2)
            .filter_map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
            .collect()
    }

    /// draft-denis-tls-aegis-07 appendix A.1.1's client handshake keys.
    #[test]
    fn aegis_128l_draft_vector() -> Result {
        let suite = TLS13_AEGIS_128L_SHA256.tls13().ok_or("not TLS 1.3")?;
        let secret = hex("6e60b228fdd7c8b08ac50e5018fa79ec3f8cd2ee023386111b0d7a2027e5c1b8");
        let expander = suite
            .hkdf_provider
            .expander_for_okm(&OkmBlock::new(&secret));
        let key = rustls::internal::derive_traffic_key(expander.as_ref(), suite.aead_alg);
        assert_eq!(
            key.as_ref(),
            hex("2474bdcd8e8c8dff18af9e169e4470ea42fe48bd086cc5ddaf43be4500d0c7f2"),
        );
        Ok(())
    }

    /// rustls's own traffic-key derivation yields RFC 8446's 16-byte `key`
    /// and `iv`, each one HMAC block: `HMAC(secret, HkdfLabel || 0x01)`.
    #[test]
    fn traffic_key_is_key_then_iv() -> Result {
        for (suite, alg) in [
            (TLS13_AEGIS_128L_SHA256, hmac::HMAC_SHA256),
            (TLS13_ASCONAEAD128_SHA256, hmac::HMAC_SHA256),
            (TLS13_ASCONAEAD128_ASCONHASH256, hmac::HMAC_ASCON_HASH256),
        ] {
            let suite = suite.tls13().ok_or("not TLS 1.3")?;
            let secret: [u8; 32] = rand::random();
            let label = |info: &[u8]| {
                let tag = hmac::sign(&hmac::Key::new(alg, &secret), info);
                tag.as_ref().iter().take(16).copied().collect::<Vec<u8>>()
            };
            let key_then_iv = [
                label(b"\x00\x10\x09tls13 key\x00\x01"),
                label(b"\x00\x10\x08tls13 iv\x00\x01"),
            ]
            .concat();

            let expander = suite
                .hkdf_provider
                .expander_for_okm(&OkmBlock::new(&secret));
            let key = rustls::internal::derive_traffic_key(expander.as_ref(), suite.aead_alg);
            assert_eq!(key.as_ref(), key_then_iv, "{:?}", suite.common.suite);
        }
        Ok(())
    }
}
