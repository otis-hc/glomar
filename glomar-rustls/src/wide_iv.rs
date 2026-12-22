//! TLS 1.3 traffic keys and IVs longer than rustls's 32 and 12 bytes.
//!
//! RFC 8446 section 5.3 sizes the IV `max(8, N_MIN)`: 16 bytes for AEGIS-128L
//! and Ascon-AEAD128, the cipher's block for GOST; and RFC 9150's are of the
//! hash's length. So the suite's HKDF answers rustls's `key` request with
//! the traffic secret itself, 32 bytes for every suite here, and the record
//! layer derives RFC 8446 section 7.3's `key` and `iv` from it.

use rustls::crypto::hmac::{Hmac, Tag};
use rustls::crypto::tls13::{Hkdf, HkdfExpander, HkdfUsingHmac, OkmBlock, OutputLengthError};

/// The length of the traffic secret, and of rustls's longest key.
pub(crate) const SECRET_LEN: usize = 32;

const LABEL_PREFIX: &[u8] = b"tls13 ";
/// RFC 8446 section 7.1's `HkdfLabel` for a [`SECRET_LEN`]-byte traffic
/// `key`, as rustls asks for it.
const KEY_INFO: [&[u8]; 6] = [&[0, 32], &[9], LABEL_PREFIX, b"key", &[0], &[]];

/// RFC 8446 section 7.3's `key` and `iv` for a traffic secret.
pub(crate) fn traffic_key(
    hmac: &'static dyn Hmac,
    secret: &[u8],
    key: &mut [u8],
    iv: &mut [u8],
) -> Result<(), OutputLengthError> {
    let expander = HkdfUsingHmac(hmac).expander_for_okm(&OkmBlock::new(secret));
    let expand = |label_len: u8, label: &[u8], out: &mut [u8]| {
        let len = u16::try_from(out.len()).map_err(|_| OutputLengthError)?;
        let len = len.to_be_bytes();
        expander.expand_slice(&[&len, &[label_len], LABEL_PREFIX, label, &[0], &[]], out)
    };
    expand(9, b"key", key)?;
    expand(8, b"iv", iv)
}

/// HKDF whose traffic `key` is the secret itself, for [`traffic_key`].
pub(crate) struct WideIvHkdf(pub(crate) &'static dyn Hmac);

impl Hkdf for WideIvHkdf {
    fn extract_from_zero_ikm(&self, salt: Option<&[u8]>) -> Box<dyn HkdfExpander> {
        HkdfUsingHmac(self.0).extract_from_zero_ikm(salt)
    }

    fn extract_from_secret(&self, salt: Option<&[u8]>, secret: &[u8]) -> Box<dyn HkdfExpander> {
        HkdfUsingHmac(self.0).extract_from_secret(salt, secret)
    }

    fn expander_for_okm(&self, okm: &OkmBlock) -> Box<dyn HkdfExpander> {
        Box::new(Expander {
            inner: HkdfUsingHmac(self.0).expander_for_okm(okm),
            secret: OkmBlock::new(okm.as_ref()),
        })
    }

    fn hmac_sign(&self, key: &OkmBlock, message: &[u8]) -> Tag {
        HkdfUsingHmac(self.0).hmac_sign(key, message)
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

#[cfg(test)]
mod tests {
    use glomar::hmac;
    use rustls::SupportedCipherSuite;
    use rustls::crypto::tls13::OkmBlock;

    use super::traffic_key;
    use crate::{ALL_CIPHER_SUITES, hash};

    type Result = std::result::Result<(), Box<dyn std::error::Error>>;

    fn hex(s: &str) -> Vec<u8> {
        s.as_bytes()
            .chunks(2)
            .filter_map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
            .collect()
    }

    /// draft-denis-tls-aegis-07 appendix A.1.1's client handshake keys.
    #[test]
    fn aegis_128l_draft_vector() -> Result {
        let secret = hex("6e60b228fdd7c8b08ac50e5018fa79ec3f8cd2ee023386111b0d7a2027e5c1b8");
        let (mut key, mut iv) = ([0; 16], [0; 16]);
        traffic_key(&hash::HMAC_SHA256, &secret, &mut key, &mut iv).map_err(|_| "output length")?;
        assert_eq!(key[..], hex("2474bdcd8e8c8dff18af9e169e4470ea"));
        assert_eq!(iv[..], hex("42fe48bd086cc5ddaf43be4500d0c7f2"));
        Ok(())
    }

    /// Each is one HMAC block, `HMAC(secret, HkdfLabel || 0x01)`; and
    /// rustls's own derivation hands exactly these suites the secret.
    #[test]
    fn traffic_key_comes_from_the_secret() -> Result {
        let secret: [u8; 32] = rand::random();
        let (mut key, mut iv) = ([0; 32], [0; 8]);
        traffic_key(&hash::HMAC_STREEBOG_256, &secret, &mut key, &mut iv)
            .map_err(|_| "output length")?;
        let hmac_key = hmac::Key::new(hmac::HMAC_STREEBOG_256, &secret);
        let block = |info: &[u8]| hmac::sign(&hmac_key, info);
        assert_eq!(key, block(b"\x00\x20\x09tls13 key\x00\x01").as_ref());
        assert!(
            block(b"\x00\x08\x08tls13 iv\x00\x01")
                .as_ref()
                .starts_with(&iv)
        );

        for suite in ALL_CIPHER_SUITES
            .iter()
            .filter_map(SupportedCipherSuite::tls13)
        {
            let secret = vec![7; suite.common.hash_provider.output_len()];
            let expander = suite
                .hkdf_provider
                .expander_for_okm(&OkmBlock::new(&secret));
            let key = rustls::internal::derive_traffic_key(expander.as_ref(), suite.aead_alg);
            let wide = matches!(
                u16::from(suite.common.suite),
                0x1307 | 0x006e | 0x006f | 0xc0b4 | 0xc103..=0xc106
            );
            assert_eq!(key.as_ref() == secret, wide, "{:?}", suite.common.suite);
        }
        Ok(())
    }
}
