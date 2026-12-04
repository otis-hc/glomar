//! PEM-style armor (RFC 7468), as OpenSSH and OpenSSL write keys, and
//! OpenSSL's legacy RFC 1421 encryption.

use glomar::cipher::{self, DecryptionContext, PaddedBlockDecryptingKey, UnboundCipherKey};
use glomar::digest;
use glomar::zeroize::Zeroizing;

use super::{Error, LineEnding};

/// The label and decoded contents of `-----BEGIN <label>-----` ...
/// `-----END <label>-----`, decrypted with `password` under RFC 1421
/// headers (`Proc-Type: 4,ENCRYPTED`), as OpenSSL's legacy
/// `openssl rsa -aes256` writes; `true` if it was encrypted.
///
/// # Errors
///
/// [`Error::CouldNotReadKey`] for malformed armor or base64,
/// [`Error::KeyIsEncrypted`] for encrypted contents without `password`,
/// and [`Error::UnsupportedKeyType`] for other headers or ciphers.
pub(super) fn decode<'a>(
    text: &'a str,
    password: Option<&[u8]>,
) -> Result<(&'a str, Zeroizing<Vec<u8>>, bool), Error> {
    let (label, rest) = text
        .trim()
        .strip_prefix("-----BEGIN ")
        .and_then(|rest| rest.split_once("-----"))
        .ok_or(Error::CouldNotReadKey)?;
    let body = rest
        .strip_suffix("-----")
        .and_then(|rest| rest.strip_suffix(label))
        .and_then(|rest| rest.strip_suffix("-----END "))
        .ok_or(Error::CouldNotReadKey)?;
    let (headers, body) = if body.contains(':') {
        split_headers(body.trim_start()).ok_or(Error::CouldNotReadKey)?
    } else {
        ("", body)
    };
    let der = crate::base64::decode(body.as_bytes()).ok_or(Error::CouldNotReadKey)?;
    let der = Zeroizing::new(der);
    if headers.is_empty() {
        return Ok((label, der, false));
    }
    if !matches!(label, "RSA PRIVATE KEY" | "EC PRIVATE KEY") {
        return Err(Error::unsupported(label.as_bytes()));
    }
    let plain = decrypt(headers, &der, password.ok_or(Error::KeyIsEncrypted)?)?;
    Ok((label, plain, true))
}

/// The headers up to the first blank line, and the rest.
fn split_headers(body: &str) -> Option<(&str, &str)> {
    let mut end = 0usize;
    for line in body.split_inclusive('\n') {
        end = end.checked_add(line.len())?;
        if line.trim().is_empty() {
            return Some((body.get(..end)?, body.get(end..)?));
        }
    }
    None
}

/// `DEK-Info: <cipher>,<hex IV>`, keyed by OpenSSL's `EVP_BytesToKey` with
/// MD5, one iteration, and the IV's first 8 bytes as salt.
fn decrypt(headers: &str, data: &[u8], password: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let unsupported = || Error::unsupported(b"PEM encryption");
    let (mut proc_type, mut dek_info) = (None, None);
    for line in headers.lines().map(str::trim).filter(|l| !l.is_empty()) {
        match line.split_once(':').ok_or(Error::CouldNotReadKey)? {
            ("Proc-Type", value) => proc_type = Some(value.trim()),
            ("DEK-Info", value) => dek_info = Some(value.trim()),
            _ => return Err(unsupported()),
        }
    }
    if proc_type != Some("4,ENCRYPTED") {
        return Err(unsupported());
    }
    let (name, iv) = dek_info
        .and_then(|d| d.split_once(','))
        .ok_or_else(unsupported)?;
    let alg = match name {
        "AES-128-CBC" => &cipher::AES_128,
        "AES-192-CBC" => &cipher::AES_192,
        "AES-256-CBC" => &cipher::AES_256,
        "DES-EDE3-CBC" => &cipher::DES_EDE3_FOR_LEGACY_USE_ONLY,
        _ => return Err(unsupported()),
    };
    let iv = hex(iv).ok_or(Error::CouldNotReadKey)?;
    let context = if let Ok(iv) = <[u8; 16]>::try_from(iv.as_slice()) {
        DecryptionContext::Iv128(iv.into())
    } else if let Ok(iv) = <[u8; 8]>::try_from(iv.as_slice()) {
        DecryptionContext::Iv64(iv.into())
    } else {
        return Err(Error::CouldNotReadKey);
    };
    let salt = iv.get(..8).ok_or(Error::CouldNotReadKey)?;
    let mut key = Zeroizing::new(Vec::with_capacity(alg.key_len().saturating_add(16)));
    while key.len() < alg.key_len() {
        let mut md5 = digest::Context::new(&digest::MD5_FOR_LEGACY_USE_ONLY);
        md5.update(key.get(key.len().saturating_sub(16)..).unwrap_or_default());
        md5.update(password);
        md5.update(salt);
        key.extend_from_slice(md5.finish().as_ref());
    }
    key.truncate(alg.key_len());
    let failed = |_| Error::KeyIsCorrupt;
    let key = UnboundCipherKey::new(alg, &key).map_err(failed)?;
    let key = PaddedBlockDecryptingKey::cbc_pkcs7(key).map_err(failed)?;
    let mut plain = Zeroizing::new(data.to_vec());
    let len = key
        .decrypt(&mut plain, context)
        .map_err(|_| Error::KeyIsEncrypted)?
        .len();
    plain.truncate(len);
    Ok(plain)
}

/// Lowercase or uppercase hex.
pub(super) fn hex(text: &str) -> Option<Vec<u8>> {
    let digit = |c: u8| {
        char::from(c)
            .to_digit(16)
            .and_then(|d| u8::try_from(d).ok())
    };
    text.as_bytes()
        .chunks(2)
        .map(|pair| match *pair {
            [hi, lo] => Some(digit(hi)?.checked_mul(16)?.checked_add(digit(lo)?)?),
            _ => None,
        })
        .collect()
}

/// `der` armored under `label`, in lines of `width` characters.
pub(super) fn encode(
    label: &str,
    der: &[u8],
    width: usize,
    line_ending: LineEnding,
) -> Result<Zeroizing<String>, Error> {
    let eol = line_ending.as_str();
    let encoded = Zeroizing::new(crate::base64::encode(der));
    let capacity = encoded
        .len()
        .saturating_add(label.len())
        .saturating_mul(2)
        .saturating_add(128);
    let mut out = Zeroizing::new(String::with_capacity(capacity));
    for part in ["-----BEGIN ", label, "-----", eol] {
        out.push_str(part);
    }
    for line in encoded.as_bytes().chunks(width) {
        out.push_str(core::str::from_utf8(line).map_err(|_| Error::KeyIsCorrupt)?);
        out.push_str(eol);
    }
    for part in ["-----END ", label, "-----", eol] {
        out.push_str(part);
    }
    Ok(out)
}
