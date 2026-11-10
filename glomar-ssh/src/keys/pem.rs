//! PEM-style armor (RFC 7468), as OpenSSH and OpenSSL write keys.

use zeroize::Zeroizing;

use super::{Error, LineEnding};

/// The label and decoded contents of `-----BEGIN <label>-----` ...
/// `-----END <label>-----`.
///
/// # Errors
///
/// [`Error::CouldNotReadKey`] for malformed armor or base64, and
/// [`Error::UnsupportedKeyType`] for RFC 1421 headers (`Proc-Type`), which
/// only OpenSSL's legacy PKCS#5 encryption writes.
pub(super) fn decode(text: &str) -> Result<(&str, Zeroizing<Vec<u8>>), Error> {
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
    if body.contains(':') {
        return Err(Error::unsupported(b"PKCS#5 encryption"));
    }
    let der = crate::base64::decode(body.as_bytes()).ok_or(Error::CouldNotReadKey)?;
    Ok((label, Zeroizing::new(der)))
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
    let mut out = Zeroizing::new(String::with_capacity(encoded.len().saturating_add(128)));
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
