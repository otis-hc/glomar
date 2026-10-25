//! PKCS#8 (RFC 5958) documents for Ed25519 (RFC 8410), in the exact
//! encodings `ring` reads and writes.
//!
//! Parsing is template matching, not general DER: only these two byte layouts
//! are accepted.

use crate::error::KeyRejected;
use crate::platform::zeroize::Zeroize;

/// v1 `PrivateKeyInfo` up to the 32-byte seed.
const V1_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];
/// v2 `OneAsymmetricKey` up to the seed; the public key follows it as an
/// implicitly tagged `[1] BIT STRING`.
const V2_PREFIX: [u8; 16] = [
    0x30, 0x51, 0x02, 0x01, 0x01, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];
const V2_PUBLIC_KEY_TAG: [u8; 3] = [0x81, 0x21, 0x00];

const V1_LEN: usize = 16 + 32;
const V2_LEN: usize = 16 + 32 + 3 + 32;

/// A serialized PKCS#8 v2 Ed25519 private key.
///
/// Contains the secret seed: store it as securely as the key itself.
#[derive(Clone)]
pub struct Document {
    bytes: [u8; V2_LEN],
}

impl Document {
    pub(crate) fn v2(seed: &[u8; 32], public_key: &[u8; 32]) -> Self {
        let mut bytes = [0; V2_LEN];
        let parts = V2_PREFIX
            .iter()
            .chain(seed)
            .chain(&V2_PUBLIC_KEY_TAG)
            .chain(public_key);
        bytes
            .iter_mut()
            .zip(parts)
            .for_each(|(dst, &src)| *dst = src);
        Self { bytes }
    }
}

impl AsRef<[u8]> for Document {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl core::fmt::Debug for Document {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Document").finish_non_exhaustive()
    }
}

impl Drop for Document {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

/// The parts of a parsed Ed25519 PKCS#8 document.
pub(crate) struct Parsed {
    pub(crate) seed: [u8; 32],
    /// Present in v2 documents only.
    pub(crate) public_key: Option<[u8; 32]>,
}

impl Drop for Parsed {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

/// Parses a v2 document, or also a v1 document when `allow_v1` is set.
pub(crate) fn parse(input: &[u8], allow_v1: bool) -> Result<Parsed, KeyRejected> {
    let (prefix, rest) = input
        .split_at_checked(16)
        .ok_or_else(KeyRejected::invalid_encoding)?;
    let (seed, public_key) = rest
        .split_at_checked(32)
        .ok_or_else(KeyRejected::invalid_encoding)?;
    let seed: [u8; 32] = seed
        .try_into()
        .map_err(|_| KeyRejected::invalid_encoding())?;

    if prefix == V1_PREFIX && input.len() == V1_LEN {
        return if allow_v1 {
            Ok(Parsed {
                seed,
                public_key: None,
            })
        } else {
            Err(KeyRejected::version_not_supported())
        };
    }
    let (tag, public_key) = public_key
        .split_at_checked(3)
        .ok_or_else(KeyRejected::invalid_encoding)?;
    if prefix != V2_PREFIX || tag != V2_PUBLIC_KEY_TAG || input.len() != V2_LEN {
        return Err(KeyRejected::invalid_encoding());
    }
    let public_key = public_key
        .try_into()
        .map_err(|_| KeyRejected::invalid_encoding())?;
    Ok(Parsed {
        seed,
        public_key: Some(public_key),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_rejects_every_truncation() {
        let (seed, public_key): ([u8; 32], [u8; 32]) = (rand::random(), rand::random());
        let doc = Document::v2(&seed, &public_key);
        let parsed = parse(doc.as_ref(), false).unwrap();
        assert_eq!((parsed.seed, parsed.public_key), (seed, Some(public_key)));

        for len in 0..V2_LEN {
            assert!(parse(&doc.as_ref()[..len], true).is_err(), "len {len}");
        }
    }
}
