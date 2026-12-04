//! PKCS#8 private keys (RFC 5958), plain or encrypted with PBES2
//! (RFC 8018 §6.2): PBKDF2 and AES-CBC, as `openssl pkcs8 -topk8` writes.

use core::num::NonZeroU32;

use glomar::cipher::{
    self, DecryptionContext, EncryptionContext, PaddedBlockDecryptingKey, PaddedBlockEncryptingKey,
    UnboundCipherKey,
};
use glomar::pbkdf2;
use glomar::zeroize::Zeroizing;

use super::der::{self, INTEGER, NULL, OCTET_STRING, OID, Reader, SEQUENCE};
use super::{Error, PrivateKey};

/// Over 15 times OWASP's 600 000 for PBKDF2-HMAC-SHA-256.
const MAX_ITERATIONS: u32 = 10_000_000;
const PBES2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d];
const PBKDF2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c];
const HMAC_WITH_SHA1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x07];
const HMAC_WITH_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09];
const HMAC_WITH_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x0a];
const HMAC_WITH_SHA512: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x0b];
const AES128_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02];
const AES192_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x16];
const AES256_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a];

const SALT_LEN: usize = 16;
const IV_LEN: usize = 16;

/// Parses a DER PKCS#8 document of an Ed25519, Ed448, ECDSA or RSA key.
///
/// It may be plain or, given `password`, encrypted with PBES2: PBKDF2 with
/// HMAC-SHA-1, -256, -384 or -512, and AES-128, -192 or -256 in CBC mode.
///
/// # Errors
///
/// [`Error::KeyIsEncrypted`] for an encrypted document without `password`
/// or with a wrong one, [`Error::UnsupportedKeyType`] for other encryption
/// schemes, and [`Error::KeyIsCorrupt`] for malformed or unsupported keys.
pub fn decode_pkcs8(ciphertext: &[u8], password: Option<&[u8]>) -> Result<PrivateKey, Error> {
    glomar::with_scrubbed_stack(|| {
        let mut doc = Reader::new(ciphertext);
        let mut info = Reader::new(doc.read(SEQUENCE).ok_or(Error::KeyIsCorrupt)?);
        // `PrivateKeyInfo` starts with its version, `EncryptedPrivateKeyInfo`
        // with its algorithm.
        let Some(algorithm) = info.optional(SEQUENCE) else {
            return PrivateKey::from_pkcs8_der(ciphertext);
        };
        let data = info.read(OCTET_STRING).ok_or(Error::KeyIsCorrupt)?;
        if !info.is_empty() || !doc.is_empty() {
            return Err(Error::KeyIsCorrupt);
        }
        let pbes2 = Pbes2::parse(algorithm)?;
        let password = password.ok_or(Error::KeyIsEncrypted)?;

        let mut key = Zeroizing::new(vec![0; pbes2.cipher.key_len()]);
        pbkdf2::derive(pbes2.prf, pbes2.iterations, pbes2.salt, password, &mut key);
        let cipher_key =
            UnboundCipherKey::new(pbes2.cipher, &key).map_err(|_| Error::KeyIsCorrupt)?;
        let cipher_key =
            PaddedBlockDecryptingKey::cbc_pkcs7(cipher_key).map_err(|_| Error::KeyIsCorrupt)?;
        let mut plain = Zeroizing::new(data.to_vec());
        let iv = DecryptionContext::Iv128(pbes2.iv.into());
        // Neither bad padding nor garbage tells a wrong password from a
        // corrupt document.
        let plain = cipher_key
            .decrypt(&mut plain, iv)
            .map_err(|_| Error::KeyIsEncrypted)?;
        PrivateKey::from_pkcs8_der(plain).map_err(|_| Error::KeyIsEncrypted)
    })
}

/// Encodes `key` as a DER PKCS#8 v1 document.
///
/// # Errors
///
/// [`Error::KeyIsCorrupt`] if encoding fails.
pub fn encode_pkcs8(key: &PrivateKey) -> Result<Vec<u8>, Error> {
    glomar::with_scrubbed_stack(|| Ok(key.to_pkcs8_der()?.to_vec()))
}

/// Encodes `key` as a DER PKCS#8 document encrypted with PBES2: `rounds`
/// iterations of PBKDF2 with HMAC-SHA-256 over a random 16-byte salt, and
/// AES-256-CBC, as OpenSSL 3 writes by default.
///
/// # Errors
///
/// [`Error::InvalidParameters`] if `rounds` is zero, or
/// [`Error::CouldNotReadKey`] if the RNG fails.
pub fn encode_pkcs8_encrypted(
    pass: &[u8],
    rounds: u32,
    key: &PrivateKey,
) -> Result<Vec<u8>, Error> {
    glomar::with_scrubbed_stack(|| {
        let iterations = NonZeroU32::new(rounds).ok_or(Error::InvalidParameters)?;
        let mut salt = [0; SALT_LEN];
        let mut iv = [0; IV_LEN];
        for random in [&mut salt[..], &mut iv] {
            glomar::rand::fill(random).map_err(|_| Error::CouldNotReadKey)?;
        }

        let mut cipher_key = Zeroizing::new([0; 32]);
        pbkdf2::derive(
            pbkdf2::PBKDF2_HMAC_SHA256,
            iterations,
            &salt,
            pass,
            &mut *cipher_key,
        );
        let failed = |_| Error::KeyIsCorrupt;
        let cipher_key = UnboundCipherKey::new(&cipher::AES_256, &*cipher_key).map_err(failed)?;
        let cipher_key = PaddedBlockEncryptingKey::cbc_pkcs7(cipher_key).map_err(failed)?;
        let plain = key.to_pkcs8_der()?;
        // With room for the padding, so that the plaintext isn't moved.
        let mut data = Zeroizing::new(Vec::with_capacity(plain.len().saturating_add(IV_LEN)));
        data.extend_from_slice(&plain);
        cipher_key
            .less_safe_encrypt(&mut *data, EncryptionContext::Iv128(iv.into()))
            .map_err(failed)?;

        let encode = || {
            sequence(&[
                &algorithm(rounds, &salt, &iv)?,
                &element(OCTET_STRING, &data)?,
            ])
        };
        encode().ok_or(Error::KeyIsCorrupt)
    })
}

/// PBES2's `AlgorithmIdentifier`, as [`encode_pkcs8_encrypted`] writes it.
fn algorithm(rounds: u32, salt: &[u8], iv: &[u8]) -> Option<Vec<u8>> {
    let prf = sequence(&[&element(OID, HMAC_WITH_SHA256)?, &element(NULL, &[])?])?;
    let mut params = element(OCTET_STRING, salt)?;
    der::put_unsigned(&mut params, &rounds.to_be_bytes())?;
    params.extend_from_slice(&prf);
    let kdf = sequence(&[&element(OID, PBKDF2)?, &element(SEQUENCE, &params)?])?;
    let scheme = sequence(&[&element(OID, AES256_CBC)?, &element(OCTET_STRING, iv)?])?;
    let pbes2 = sequence(&[&kdf, &scheme])?;
    sequence(&[&element(OID, PBES2)?, &pbes2])
}

fn element(tag: u8, contents: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    der::put(&mut out, tag, contents)?;
    Some(out)
}

fn sequence(parts: &[&[u8]]) -> Option<Vec<u8>> {
    element(SEQUENCE, &parts.concat())
}

/// PBES2's parameters (RFC 8018 §A.4), for PBKDF2 and AES-CBC.
struct Pbes2<'a> {
    prf: pbkdf2::Algorithm,
    iterations: NonZeroU32,
    salt: &'a [u8],
    cipher: &'static cipher::Algorithm,
    iv: [u8; IV_LEN],
}

impl<'a> Pbes2<'a> {
    /// Parses the `AlgorithmIdentifier` of an `EncryptedPrivateKeyInfo`.
    fn parse(algorithm: &'a [u8]) -> Result<Self, Error> {
        let unsupported = || Error::unsupported(b"PKCS#8 encryption");
        let mut algorithm = Reader::new(algorithm);
        if need(algorithm.read(OID))? != PBES2 {
            return Err(unsupported());
        }
        let mut params = Reader::new(need(algorithm.read(SEQUENCE))?);
        let mut kdf = Reader::new(need(params.read(SEQUENCE))?);
        let mut scheme = Reader::new(need(params.read(SEQUENCE))?);
        if need(kdf.read(OID))? != PBKDF2 {
            return Err(unsupported());
        }

        let mut kdf_params = Reader::new(need(kdf.read(SEQUENCE))?);
        let salt = need(kdf_params.read(OCTET_STRING))?;
        let iterations = need(kdf_params.u32().and_then(NonZeroU32::new))?;
        if iterations.get() > MAX_ITERATIONS {
            return Err(Error::InvalidParameters);
        }
        let key_len = if kdf_params.next_is(INTEGER) {
            Some(need(kdf_params.u32())?)
        } else {
            None
        };
        let prf = match kdf_params.optional(SEQUENCE) {
            None => HMAC_WITH_SHA1,
            Some(prf) => {
                let mut prf = Reader::new(prf);
                let oid = need(prf.read(OID))?;
                prf.optional(NULL);
                need(prf.is_empty().then_some(oid))?
            }
        };
        let prf = match prf {
            HMAC_WITH_SHA1 => pbkdf2::PBKDF2_HMAC_SHA1,
            HMAC_WITH_SHA256 => pbkdf2::PBKDF2_HMAC_SHA256,
            HMAC_WITH_SHA384 => pbkdf2::PBKDF2_HMAC_SHA384,
            HMAC_WITH_SHA512 => pbkdf2::PBKDF2_HMAC_SHA512,
            _ => return Err(unsupported()),
        };
        let cipher = match need(scheme.read(OID))? {
            AES128_CBC => &cipher::AES_128,
            AES192_CBC => &cipher::AES_192,
            AES256_CBC => &cipher::AES_256,
            _ => return Err(unsupported()),
        };
        let iv = need(scheme.read(OCTET_STRING).and_then(|iv| iv.try_into().ok()))?;

        let consumed = [&algorithm, &params, &kdf, &kdf_params, &scheme]
            .iter()
            .all(|r| r.is_empty());
        let key_len_matches =
            key_len.is_none_or(|len| usize::try_from(len).is_ok_and(|len| len == cipher.key_len()));
        need((consumed && key_len_matches).then_some(()))?;
        Ok(Self {
            prf,
            iterations,
            salt,
            cipher,
            iv,
        })
    }
}

fn need<T>(value: Option<T>) -> Result<T, Error> {
    value.ok_or(Error::KeyIsCorrupt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iteration_count_is_capped() {
        let parse = |rounds| {
            let der = algorithm(rounds, &[7; SALT_LEN], &[9; IV_LEN]).unwrap();
            let contents = Reader::new(&der).read(SEQUENCE).unwrap();
            Pbes2::parse(contents).map(|p| p.iterations.get())
        };
        let rounds = rand::random_range(1..=MAX_ITERATIONS);
        assert_eq!(parse(rounds).unwrap(), rounds);
        assert!(matches!(
            parse(rand::random_range(MAX_ITERATIONS + 1..=u32::MAX)),
            Err(Error::InvalidParameters)
        ));
    }
}
