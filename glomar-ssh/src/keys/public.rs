use std::fmt;

use glomar::signature::{self, DsaPublicKey, DsaSignatureFormat, UnparsedPublicKey};

use super::composite::{self, Kind};
use super::{Algorithm, EcdsaCurve, Error, HashAlg};
use crate::wire::{Reader, Writer as _};

/// The key material, as in the SSH public key blob (RFC 4253 §6.6,
/// RFC 5656 §3.1, RFC 8709 §4, draft-ietf-sshm-composite-sigs §4.1.3).
#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) enum KeyData {
    Ed25519([u8; 32]),
    Ed448([u8; 57]),
    /// An uncompressed SEC 1 point.
    Ecdsa {
        curve: EcdsaCurve,
        point: Vec<u8>,
    },
    /// Big-endian, without leading zeros.
    Rsa {
        e: Vec<u8>,
        n: Vec<u8>,
    },
    /// Big-endian, without leading zeros.
    Dsa {
        p: Vec<u8>,
        q: Vec<u8>,
        g: Vec<u8>,
        y: Vec<u8>,
    },
    Composite(composite::PublicKey),
}

/// An SSH public key, with its comment.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PublicKey {
    pub(crate) key: KeyData,
    comment: String,
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PublicKey({} {})",
            self.algorithm(),
            self.fingerprint(HashAlg::Sha256)
        )
    }
}

impl PublicKey {
    pub(crate) const fn new(key: KeyData, comment: String) -> Self {
        Self { key, comment }
    }

    /// Parses an OpenSSH public key line: `<type> <base64> [comment]`.
    ///
    /// # Errors
    ///
    /// [`Error::CouldNotReadKey`] for a malformed line or more than one,
    /// or a blob error.
    pub fn from_openssh(line: &str) -> Result<Self, Error> {
        let (kind, encoded, comment) = super::split_line(line)?;
        let blob = crate::base64::decode(encoded.as_bytes()).ok_or(Error::CouldNotReadKey)?;
        let mut key = Self::from_bytes(&blob)?;
        if key.algorithm().as_str() != kind {
            return Err(Error::KeyIsCorrupt);
        }
        comment.clone_into(&mut key.comment);
        Ok(key)
    }

    /// The key as an OpenSSH public key line. Line breaks in the comment
    /// become spaces.
    ///
    /// # Errors
    ///
    /// Never; the `Result` matches `ssh-key`.
    pub fn to_openssh(&self) -> Result<String, Error> {
        Ok(super::join_line(
            self.algorithm().as_str(),
            &self.blob(),
            &self.comment,
        ))
    }

    /// Parses an SSH public key blob.
    ///
    /// # Errors
    ///
    /// [`Error::UnsupportedKeyType`] or [`Error::KeyIsCorrupt`].
    pub fn from_bytes(blob: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(blob);
        let key = Self::read_key(&mut r)?;
        r.finish()?;
        Ok(Self::new(key, String::new()))
    }

    /// Reads the key-specific fields that follow the type name in blobs and
    /// in OpenSSH private keys.
    pub(crate) fn read_key(r: &mut Reader<'_>) -> Result<KeyData, Error> {
        let name = r.string()?;
        Self::read_key_fields(name, r)
    }

    /// The fields after the type name `name`, as also in certificates
    /// after their nonce.
    pub(crate) fn read_key_fields(name: &[u8], r: &mut Reader<'_>) -> Result<KeyData, Error> {
        match Algorithm::from_bytes(name)? {
            Algorithm::Ed25519 => Ok(KeyData::Ed25519(
                r.string()?.try_into().map_err(|_| Error::KeyIsCorrupt)?,
            )),
            Algorithm::Ed448 => Ok(KeyData::Ed448(
                r.string()?.try_into().map_err(|_| Error::KeyIsCorrupt)?,
            )),
            Algorithm::Ecdsa { curve } => {
                if EcdsaCurve::from_name(r.string()?)? != curve {
                    return Err(Error::KeyIsCorrupt);
                }
                let point = r.string()?;
                // Uncompressed points only, as OpenSSH writes.
                let expected = curve.field_size().saturating_mul(2).saturating_add(1);
                if point.len() != expected || point.first() != Some(&4) {
                    return Err(Error::KeyIsCorrupt);
                }
                Ok(KeyData::Ecdsa {
                    curve,
                    point: point.to_vec(),
                })
            }
            Algorithm::Rsa { hash: None } => {
                let e = r.mpint()?.to_vec();
                let n = r.mpint()?.to_vec();
                Ok(KeyData::Rsa { e, n })
            }
            Algorithm::Rsa { .. } => Err(Error::unsupported(name)),
            alg @ (Algorithm::MlDsa44Ed25519 | Algorithm::MlDsa87P384) => {
                let kind = Kind::from_algorithm(alg).ok_or(Error::KeyIsCorrupt)?;
                Ok(KeyData::Composite(composite::PublicKey::read(
                    kind,
                    r.string()?,
                )?))
            }
            Algorithm::Dsa => {
                let mut mpint = || r.mpint().map(<[u8]>::to_vec);
                Ok(KeyData::Dsa {
                    p: mpint()?,
                    q: mpint()?,
                    g: mpint()?,
                    y: mpint()?,
                })
            }
        }
    }

    /// The SSH public key blob.
    ///
    /// # Errors
    ///
    /// Never; the `Result` matches `ssh-key`.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        Ok(self.blob())
    }

    pub(crate) fn blob(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.put_string(self.algorithm().as_str());
        self.put_key_fields(&mut out);
        out
    }

    pub(crate) fn put_key_fields(&self, out: &mut Vec<u8>) {
        match &self.key {
            KeyData::Ed25519(key) => out.put_string(key),
            KeyData::Ed448(key) => out.put_string(key),
            KeyData::Ecdsa { curve, point } => {
                out.put_string(curve.as_str());
                out.put_string(point);
            }
            KeyData::Rsa { e, n } => {
                out.put_mpint(e);
                out.put_mpint(n);
            }
            KeyData::Dsa { p, q, g, y } => {
                for part in [p, q, g, y] {
                    out.put_mpint(part);
                }
            }
            KeyData::Composite(key) => out.put_string(key.encode()),
        }
    }

    /// The key type; RSA has no hash.
    #[must_use]
    pub const fn algorithm(&self) -> Algorithm {
        match &self.key {
            KeyData::Ed25519(_) => Algorithm::Ed25519,
            KeyData::Ed448(_) => Algorithm::Ed448,
            KeyData::Ecdsa { curve, .. } => Algorithm::Ecdsa { curve: *curve },
            KeyData::Rsa { .. } => Algorithm::Rsa { hash: None },
            KeyData::Dsa { .. } => Algorithm::Dsa,
            KeyData::Composite(key) => key.kind.algorithm(),
        }
    }

    /// The comment.
    #[must_use]
    pub fn comment(&self) -> &str {
        &self.comment
    }

    /// Replaces the comment.
    pub fn set_comment(&mut self, comment: impl Into<String>) {
        self.comment = comment.into();
    }

    /// The fingerprint of the blob, as `ssh-keygen -l` prints it.
    #[must_use]
    pub fn fingerprint(&self, hash_alg: HashAlg) -> Fingerprint {
        Fingerprint {
            hash_alg,
            digest: hash_alg.digest(&self.blob()),
        }
    }

    /// Whether the key material is equal, ignoring comments.
    pub(crate) fn same_key(&self, other: &Self) -> bool {
        self.key == other.key
    }

    /// Verifies an SSH signature blob (`string` algorithm, `string`
    /// signature) over `msg`. SHA-1's `ssh-rsa` and `ssh-dss` are refused.
    pub(crate) fn verify(&self, msg: &[u8], signature: &[u8]) -> Result<(), Error> {
        self.verify_inner(None, msg, signature)
    }

    /// [`Self::verify`] for a signature that must be of `negotiated`, an
    /// algorithm from our [`Preferred::key`](crate::Preferred), which may
    /// opt into `ssh-rsa` and `ssh-dss`.
    pub(crate) fn verify_as(
        &self,
        negotiated: Algorithm,
        msg: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        self.verify_inner(Some(negotiated), msg, signature)
    }

    fn verify_inner(
        &self,
        negotiated: Option<Algorithm>,
        msg: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        let mut r = Reader::new(signature);
        let name = r.string()?;
        let sig = r.string()?;
        r.finish()?;
        let alg = Algorithm::from_bytes(name).map_err(|_| Error::UnknownSignatureType {
            sig_type: String::from_utf8_lossy(name).into_owned(),
        })?;
        if alg.key_type() != self.algorithm() || negotiated.is_some_and(|n| n != alg) {
            return Err(Error::InvalidSignature);
        }
        let verified = match (&self.key, alg) {
            (KeyData::Ed25519(key), _) => {
                UnparsedPublicKey::new(&signature::ED25519, key).verify(msg, sig)
            }
            (KeyData::Ed448(key), _) => {
                UnparsedPublicKey::new(&signature::ED448, key).verify(msg, sig)
            }
            (KeyData::Ecdsa { curve, point }, _) => {
                let fixed = ecdsa_fixed(*curve, sig)?;
                UnparsedPublicKey::new(ecdsa_verification(*curve), point).verify(msg, &fixed)
            }
            (KeyData::Rsa { e, n }, _) => {
                let params = match alg {
                    Algorithm::Rsa {
                        hash: Some(HashAlg::Sha256),
                    } => &signature::RSA_PKCS1_2048_8192_SHA256,
                    Algorithm::Rsa {
                        hash: Some(HashAlg::Sha512),
                    } => &signature::RSA_PKCS1_2048_8192_SHA512,
                    _ if negotiated.is_some() => {
                        &signature::RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY
                    }
                    _ => {
                        return Err(Error::UnknownSignatureType {
                            sig_type: alg.as_str().to_owned(),
                        });
                    }
                };
                // OpenSSH accepts signatures shorter than the modulus.
                let mut padded = vec![0; n.len().saturating_sub(sig.len())];
                padded.extend_from_slice(sig);
                signature::RsaPublicKeyComponents { n, e }.verify(params, msg, &padded)
            }
            (KeyData::Dsa { .. }, _) if negotiated.is_none() => {
                return Err(Error::UnknownSignatureType {
                    sig_type: alg.as_str().to_owned(),
                });
            }
            // RFC 4253 §6.6: SHA-1, and `r || s` of 20 bytes each.
            (KeyData::Dsa { p, q, g, y }, _) => DsaPublicKey::from_components(p, q, g, y)
                .map_err(|_| Error::InvalidSignature)?
                .verify(
                    &glomar::digest::SHA1_FOR_LEGACY_USE_ONLY,
                    msg,
                    DsaSignatureFormat::Fixed,
                    sig,
                ),
            (KeyData::Composite(key), _) => return key.verify(msg, sig),
        };
        verified.map_err(|_| Error::InvalidSignature)
    }
}

pub(crate) fn ecdsa_verification(
    curve: EcdsaCurve,
) -> &'static signature::EcdsaVerificationAlgorithm {
    match curve {
        EcdsaCurve::NistP256 => &signature::ECDSA_P256_SHA256_FIXED,
        EcdsaCurve::NistP384 => &signature::ECDSA_P384_SHA384_FIXED,
        EcdsaCurve::NistP521 => &signature::ECDSA_P521_SHA512_FIXED,
    }
}

/// RFC 5656 §3.1.2's `mpint r, mpint s` as fixed-length `r || s`.
pub(super) fn ecdsa_fixed(curve: EcdsaCurve, sig: &[u8]) -> Result<Vec<u8>, Error> {
    let size = curve.field_size();
    let mut r = Reader::new(sig);
    let mut out = vec![0; size.saturating_mul(2)];
    for half in out.chunks_mut(size) {
        let value = r.mpint()?;
        let start = size
            .checked_sub(value.len())
            .ok_or(Error::InvalidSignature)?;
        half.get_mut(start..)
            .ok_or(Error::InvalidSignature)?
            .copy_from_slice(value);
    }
    r.finish()?;
    Ok(out)
}

/// A key fingerprint: `SHA256:` and the unpadded base64 digest.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Fingerprint {
    hash_alg: HashAlg,
    digest: Vec<u8>,
}

impl Fingerprint {
    /// The hash.
    #[must_use]
    pub const fn algorithm(&self) -> HashAlg {
        self.hash_alg
    }

    /// The raw digest.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.digest
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let prefix = match self.hash_alg {
            HashAlg::Sha256 => "SHA256",
            HashAlg::Sha512 => "SHA512",
        };
        let encoded = crate::base64::encode(&self.digest);
        write!(f, "{prefix}:{}", encoded.trim_end_matches('='))
    }
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::*;

    fn openssl(args: &[&str]) -> Vec<u8> {
        let out = Command::new("/usr/bin/openssl")
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        out.stdout
    }

    /// The `INTEGER` contents of a DER `SEQUENCE` of short definite lengths.
    fn der_integers(der: &[u8]) -> Vec<&[u8]> {
        let mut rest = &der[2..];
        let mut out = Vec::new();
        while let [0x02, len, tail @ ..] = rest {
            let (value, next) = tail.split_at(usize::from(*len));
            out.push(value);
            rest = next;
        }
        out
    }

    fn left_pad(v: &[u8], len: usize) -> Vec<u8> {
        let v = &v[v.len().saturating_sub(len)..];
        [vec![0; len - v.len()], v.to_vec()].concat()
    }

    #[test]
    fn key_lines_hold_one_key() {
        let key = || {
            crate::keys::PrivateKey::random(
                &mut crate::keys::ssh_key::rand_core::OsRng,
                Algorithm::Ed25519,
            )
            .unwrap()
            .public_key()
            .clone()
        };
        let (mut first, second) = (key(), key().to_openssh().unwrap());
        first.set_comment(format!("comment\r\n{second}"));
        let line = first.to_openssh().unwrap();
        assert!(!line.trim_end().contains(['\r', '\n']));
        assert!(PublicKey::from_openssh(&line).unwrap().same_key(&first));
        let both = format!("{}\n{second}", line.trim_end());
        assert!(PublicKey::from_openssh(&both).is_err());
    }

    /// `ssh-dss` signatures by OpenSSL, over random data, verify; tampered
    /// data does not.
    #[test]
    fn ssh_dss_verifies_openssl() {
        if !std::path::Path::new("/usr/bin/openssl").exists() {
            return;
        }
        let dir =
            std::env::temp_dir().join(format!("glomar-ssh-dss-{:016x}", rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        let path = |name: &str| dir.join(name).to_str().unwrap().to_owned();
        openssl(&[
            "genpkey",
            "-genparam",
            "-algorithm",
            "DSA",
            "-pkeyopt",
            "dsa_paramgen_bits:1024",
            "-pkeyopt",
            "dsa_paramgen_q_bits:160",
            "-out",
            &path("params"),
        ]);
        openssl(&[
            "genpkey",
            "-paramfile",
            &path("params"),
            "-out",
            &path("key"),
        ]);
        let spki = openssl(&["pkey", "-in", &path("key"), "-pubout", "-outform", "DER"]);
        let dsa = DsaPublicKey::from_der(&spki).unwrap();
        let [p, q, g] = dsa.parameters().components();
        let mut blob = Vec::new();
        blob.put_string("ssh-dss");
        for part in [p, q, g, dsa.y()] {
            blob.put_mpint(part);
        }
        let key = PublicKey::from_bytes(&blob).unwrap();
        assert_eq!(key.algorithm(), Algorithm::Dsa);
        assert_eq!(key.blob(), blob);

        let msg: [u8; 64] = rand::random();
        std::fs::write(path("msg"), msg).unwrap();
        let der = openssl(&["dgst", "-sha1", "-sign", &path("key"), &path("msg")]);
        let rs: Vec<u8> = der_integers(&der)
            .iter()
            .flat_map(|v| left_pad(v, 20))
            .collect();
        let mut signature = Vec::new();
        signature.put_string("ssh-dss");
        signature.put_string(&rs);
        assert!(key.verify_as(Algorithm::Dsa, &msg, &signature).is_ok());
        assert!(key.verify_as(Algorithm::Dsa, b"other", &signature).is_err());
        // Only where it's listed, so not in host key proofs.
        assert!(key.verify(&msg, &signature).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
