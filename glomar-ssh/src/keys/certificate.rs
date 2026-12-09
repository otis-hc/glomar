//! OpenSSH certificates (`PROTOCOL.certkeys`).

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::{Algorithm, Error, Fingerprint, PublicKey};
use crate::wire::Reader;

/// The suffix of `alg`'s certificate algorithm names: OpenSSH's
/// (`PROTOCOL.certkeys`), or draft-ietf-sshm-cert's for the composites
/// (draft-ietf-sshm-composite-sigs §5.1).
pub(crate) const fn suffix(alg: Algorithm) -> &'static str {
    if alg.is_composite() {
        "-cert"
    } else {
        "-cert-v01@openssh.com"
    }
}

/// The algorithm a certificate type or certificate signature algorithm
/// name certifies, or `None` for any other name.
pub(crate) fn certified(name: &[u8]) -> Option<Algorithm> {
    ["-cert-v01@openssh.com", "-cert"].iter().find_map(|s| {
        let alg = Algorithm::from_bytes(name.strip_suffix(s.as_bytes())?).ok()?;
        (suffix(alg) == *s).then_some(alg)
    })
}

/// Whom a certificate is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CertType {
    /// A user, for authentication to servers.
    User,
    /// A host, for servers to prove themselves to clients.
    Host,
}

impl CertType {
    /// Whether it's [`Self::Host`].
    #[must_use]
    pub const fn is_host(self) -> bool {
        matches!(self, Self::Host)
    }

    /// Whether it's [`Self::User`].
    #[must_use]
    pub const fn is_user(self) -> bool {
        matches!(self, Self::User)
    }
}

/// An OpenSSH certificate: a key signed by a certificate authority.
///
/// It names the principals and times it's valid for. The authority's
/// signature is checked when parsed; whether to trust the authority is the
/// caller's decision, with [`Self::validate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Certificate(Box<Fields>);

#[derive(Clone, Debug, PartialEq, Eq)]
struct Fields {
    blob: Vec<u8>,
    key: PublicKey,
    nonce: Vec<u8>,
    serial: u64,
    cert_type: CertType,
    key_id: String,
    valid_principals: Vec<String>,
    valid_after: u64,
    valid_before: u64,
    critical_options: BTreeMap<String, String>,
    extensions: BTreeMap<String, String>,
    signature_key: PublicKey,
    comment: String,
}

impl Certificate {
    /// Parses an OpenSSH certificate line, as in `id_ed25519-cert.pub`:
    /// `<type> <base64> [comment]`.
    ///
    /// # Errors
    ///
    /// [`Error::CouldNotReadKey`] for a malformed line or more than one, or
    /// as [`Self::from_bytes`].
    pub fn from_openssh(line: &str) -> Result<Self, Error> {
        let (kind, encoded, comment) = super::split_line(line)?;
        let blob = crate::base64::decode(encoded.as_bytes()).ok_or(Error::CouldNotReadKey)?;
        let mut cert = Self::from_bytes(&blob)?;
        if cert.algorithm().to_certificate_type() != kind {
            return Err(Error::KeyIsCorrupt);
        }
        comment.clone_into(&mut cert.0.comment);
        Ok(cert)
    }

    /// The certificate as an OpenSSH line. Line breaks in the comment
    /// become spaces.
    ///
    /// # Errors
    ///
    /// Never; the `Result` matches `ssh-key`.
    pub fn to_openssh(&self) -> Result<String, Error> {
        Ok(super::join_line(
            &self.algorithm().to_certificate_type(),
            &self.0.blob,
            &self.0.comment,
        ))
    }

    /// Parses a certificate blob and checks the authority's signature.
    ///
    /// # Errors
    ///
    /// [`Error::UnsupportedKeyType`], [`Error::KeyIsCorrupt`] if malformed,
    /// or [`Error::InvalidSignature`] if the authority's signature is
    /// invalid or uses SHA-1.
    pub fn from_bytes(blob: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(blob);
        let name = r.string()?;
        let plain = certified(name)
            .filter(|alg| *alg == alg.key_type())
            .ok_or_else(|| Error::unsupported(name))?;
        let nonce = r.string()?.to_vec();
        let key = PublicKey::new(
            PublicKey::read_key_fields(plain.as_str().as_bytes(), &mut r)?,
            String::new(),
        );
        let serial = r.u64()?;
        let cert_type = match r.u32()? {
            1 => CertType::User,
            2 => CertType::Host,
            _ => return Err(Error::KeyIsCorrupt),
        };
        let key_id = utf8(r.string()?)?;
        let mut principals = Reader::new(r.string()?);
        let mut valid_principals = Vec::new();
        while !principals.rest().is_empty() {
            valid_principals.push(utf8(principals.string()?)?);
        }
        let (valid_after, valid_before) = (r.u64()?, r.u64()?);
        let critical_options = options(r.string()?)?;
        let extensions = options(r.string()?)?;
        let _reserved = r.string()?;
        let signature_key = PublicKey::from_bytes(r.string()?)?;
        let signed = blob
            .get(..blob.len().saturating_sub(r.rest().len()))
            .ok_or(Error::KeyIsCorrupt)?;
        let signature = r.string()?;
        r.finish()?;
        signature_key
            .verify(signed, signature)
            .map_err(|_| Error::InvalidSignature)?;
        Ok(Self(Box::new(Fields {
            blob: blob.to_vec(),
            key,
            nonce,
            serial,
            cert_type,
            key_id,
            valid_principals,
            valid_after,
            valid_before,
            critical_options,
            extensions,
            signature_key,
            comment: String::new(),
        })))
    }

    /// The certificate blob.
    ///
    /// # Errors
    ///
    /// Never; the `Result` matches `ssh-key`.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        Ok(self.0.blob.clone())
    }

    pub(crate) fn blob(&self) -> &[u8] {
        &self.0.blob
    }

    /// The certified key's type; RSA has no hash.
    #[must_use]
    pub const fn algorithm(&self) -> Algorithm {
        self.0.key.algorithm()
    }

    /// The certified key.
    #[must_use]
    pub const fn public_key(&self) -> &PublicKey {
        &self.0.key
    }

    /// The authority's nonce.
    #[must_use]
    pub fn nonce(&self) -> &[u8] {
        &self.0.nonce
    }

    /// The serial number.
    #[must_use]
    pub const fn serial(&self) -> u64 {
        self.0.serial
    }

    /// Whom it's for.
    #[must_use]
    pub const fn cert_type(&self) -> CertType {
        self.0.cert_type
    }

    /// The authority's identifier for it, as logged.
    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.0.key_id
    }

    /// The user or host names it's valid for. An empty list matches no one
    /// since OpenSSH 10.3, and matched anyone before: refuse it.
    #[must_use]
    pub fn valid_principals(&self) -> &[String] {
        &self.0.valid_principals
    }

    /// Valid from this Unix time.
    #[must_use]
    pub const fn valid_after(&self) -> u64 {
        self.0.valid_after
    }

    /// Valid until this Unix time.
    #[must_use]
    pub const fn valid_before(&self) -> u64 {
        self.0.valid_before
    }

    /// [`Self::valid_after`], or `None` for no bound (0).
    #[must_use]
    pub fn valid_after_time(&self) -> Option<SystemTime> {
        (self.0.valid_after != 0).then(|| unix_time(self.0.valid_after))
    }

    /// [`Self::valid_before`], or `None` for no bound (`u64::MAX`).
    #[must_use]
    pub fn valid_before_time(&self) -> Option<SystemTime> {
        (self.0.valid_before != u64::MAX).then(|| unix_time(self.0.valid_before))
    }

    /// Critical options, such as `force-command`, with their values.
    #[must_use]
    pub const fn critical_options(&self) -> &BTreeMap<String, String> {
        &self.0.critical_options
    }

    /// Extensions, such as `permit-pty`, with their values.
    #[must_use]
    pub const fn extensions(&self) -> &BTreeMap<String, String> {
        &self.0.extensions
    }

    /// The authority's key.
    #[must_use]
    pub const fn signature_key(&self) -> &PublicKey {
        &self.0.signature_key
    }

    /// The comment.
    #[must_use]
    pub fn comment(&self) -> &str {
        &self.0.comment
    }

    /// Replaces the comment.
    pub fn set_comment(&mut self, comment: impl Into<String>) {
        self.0.comment = comment.into();
    }

    /// Always succeeds: the signature was checked when parsed. As
    /// `ssh-key`'s.
    ///
    /// # Errors
    ///
    /// Never.
    pub const fn verify_signature(&self) -> Result<(), Error> {
        Ok(())
    }

    /// Whether it's valid now (see [`Self::validate_at`]).
    ///
    /// # Errors
    ///
    /// As [`Self::validate_at`].
    pub fn validate<'a, I>(&self, ca_fingerprints: I) -> Result<(), Error>
    where
        I: IntoIterator<Item = &'a Fingerprint>,
    {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        self.validate_at(now, ca_fingerprints)
    }

    /// Whether it's valid at `unix_timestamp` and signed by an authority
    /// in `ca_fingerprints`. Principals, the type and critical options are
    /// the caller's to check.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameters`] for an untrusted authority or outside
    /// the validity window.
    pub fn validate_at<'a, I>(&self, unix_timestamp: u64, ca_fingerprints: I) -> Result<(), Error>
    where
        I: IntoIterator<Item = &'a Fingerprint>,
    {
        let trusted = ca_fingerprints
            .into_iter()
            .any(|fp| self.0.signature_key.fingerprint(fp.algorithm()) == *fp);
        if !trusted || !self.valid_at(unix_timestamp) {
            return Err(Error::InvalidParameters);
        }
        Ok(())
    }

    pub(crate) const fn valid_at(&self, unix_timestamp: u64) -> bool {
        self.0.valid_after <= unix_timestamp && unix_timestamp < self.0.valid_before
    }

    /// Whether it's valid now.
    pub(crate) fn valid_now(&self) -> bool {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        self.valid_at(now)
    }
}

fn utf8(bytes: &[u8]) -> Result<String, Error> {
    String::from_utf8(bytes.to_vec()).map_err(|_| Error::KeyIsCorrupt)
}

fn unix_time(secs: u64) -> SystemTime {
    // The end of the year 9999: later, `SystemTime` may overflow.
    let secs = secs.min(253_402_300_799);
    UNIX_EPOCH
        .checked_add(Duration::from_secs(secs))
        .unwrap_or(UNIX_EPOCH)
}

/// Critical options or extensions: unique names in lexical order, each
/// with a value that is itself a `string`, or empty for a flag.
fn options(packed: &[u8]) -> Result<BTreeMap<String, String>, Error> {
    let mut r = Reader::new(packed);
    let mut options = BTreeMap::new();
    let mut last: Option<String> = None;
    while !r.rest().is_empty() {
        let name = utf8(r.string()?)?;
        let data = r.string()?;
        let value = if data.is_empty() {
            String::new()
        } else {
            let mut inner = Reader::new(data);
            let value = utf8(inner.string()?)?;
            inner.finish()?;
            value
        };
        if last.as_ref().is_some_and(|last| *last >= name) {
            return Err(Error::KeyIsCorrupt);
        }
        last = Some(name.clone());
        options.insert(name, value);
    }
    Ok(options)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::ssh_key::rand_core::OsRng;
    use crate::keys::{EcdsaCurve, HashAlg, PrivateKey};
    use crate::wire::Writer as _;

    /// A certificate for `key` by `ca`, valid from `after` to `before`.
    pub(crate) fn issue(
        ca: &PrivateKey,
        key: &PublicKey,
        cert_type: CertType,
        principals: &[&str],
        (after, before): (u64, u64),
    ) -> Certificate {
        let mut blob = Vec::new();
        blob.put_string(key.algorithm().to_certificate_type());
        blob.put_string((0..32).map(|_| rand::random::<u8>()).collect::<Vec<_>>());
        key.put_key_fields(&mut blob);
        blob.extend_from_slice(&rand::random::<u64>().to_be_bytes());
        blob.put_u32(if cert_type.is_user() { 1 } else { 2 });
        blob.put_string("key id");
        let mut packed = Vec::new();
        for p in principals {
            packed.put_string(p);
        }
        blob.put_string(packed);
        blob.extend_from_slice(&after.to_be_bytes());
        blob.extend_from_slice(&before.to_be_bytes());
        let mut critical = Vec::new();
        critical.put_string("force-command");
        let mut value = Vec::new();
        value.put_string("true");
        critical.put_string(value);
        blob.put_string(critical);
        let mut extensions = Vec::new();
        for name in ["permit-pty", "permit-user-rc"] {
            extensions.put_string(name);
            extensions.put_string("");
        }
        blob.put_string(extensions);
        blob.put_string("");
        blob.put_string(ca.public_key().blob());
        let signature = ca.sign(Some(HashAlg::Sha512), &blob).unwrap();
        blob.put_string(signature);
        Certificate::from_bytes(&blob).unwrap()
    }

    #[test]
    fn parse_validate_and_reject() {
        let ca = PrivateKey::random(
            &mut OsRng,
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP384,
            },
        )
        .unwrap();
        let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
        let now = rand::random_range(1_000_000..4_000_000_000);
        let cert = issue(
            &ca,
            key.public_key(),
            CertType::User,
            &["alice", "bob"],
            (now - 60, now + 60),
        );
        assert_eq!(cert.public_key(), key.public_key());
        assert_eq!(cert.valid_principals(), ["alice", "bob"]);
        assert_eq!(cert.critical_options()["force-command"], "true");
        assert_eq!(cert.extensions()["permit-pty"], "");
        assert!(unix_time(u64::MAX - rand::random_range(1..1000)) > unix_time(now));

        let trusted = ca.public_key().fingerprint(HashAlg::Sha256);
        let other = key.public_key().fingerprint(HashAlg::Sha256);
        cert.validate_at(now, [&trusted]).unwrap();
        assert!(cert.validate_at(now, [&other]).is_err());
        assert!(cert.validate_at(now + 60, [&trusted]).is_err());
        assert!(cert.validate_at(now - 61, [&trusted]).is_err());

        let line = cert.to_openssh().unwrap() + " a comment";
        let again = Certificate::from_openssh(&line).unwrap();
        assert_eq!(again.comment(), "a comment");
        assert_eq!(again.blob(), cert.blob());

        // Any flipped bit breaks the authority's signature or the format.
        let mut blob = cert.blob().to_vec();
        let i = rand::random_range(0..blob.len());
        blob[i] ^= 1 << rand::random_range(0..8);
        assert!(Certificate::from_bytes(&blob).is_err());
    }

    /// Composite keys certify, and are certified, under draft-ietf-sshm-cert's
    /// `-cert` names; each family keeps its own suffix.
    #[test]
    fn composite_certificates() {
        let ca = PrivateKey::random(&mut OsRng, Algorithm::MlDsa87P384).unwrap();
        let key = PrivateKey::random(&mut OsRng, Algorithm::MlDsa44Ed25519).unwrap();
        let now = rand::random_range(1_000_000..4_000_000_000);
        let cert = issue(&ca, key.public_key(), CertType::Host, &["h"], (0, now));
        let line = cert.to_openssh().unwrap();
        assert!(line.starts_with("ssh-mldsa44-ed25519-cert "));
        assert_eq!(
            Certificate::from_openssh(&line).unwrap().blob(),
            cert.blob()
        );
        assert_eq!(cert.signature_key(), ca.public_key());

        for name in ["ssh-mldsa87-p384-cert", "ssh-ed25519-cert-v01@openssh.com"] {
            assert_eq!(
                Algorithm::new_certificate(name)
                    .unwrap()
                    .to_certificate_type(),
                name
            );
        }
        for name in [
            "ssh-mldsa44-ed25519-cert-v01@openssh.com",
            "ssh-ed25519-cert",
        ] {
            assert!(Algorithm::new_certificate(name).is_err(), "{name}");
        }
    }
}
