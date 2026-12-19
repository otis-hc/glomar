//! Passphrase-protected secret key material (RFC 9580 §5.5.3).

use std::io::Write;

use bytes::Bytes;
use glomar::zeroize::{Zeroize, Zeroizing};

use crate::crypto::aead::{AeadAlgorithm, hkdf_sha256};
use crate::crypto::checksum;
use crate::crypto::hash::HashAlgorithm;
use crate::crypto::sym::SymmetricKeyAlgorithm;
use crate::errors::{Error, Result};
use crate::parsing::Reader;
use crate::ser::Serialize;
use crate::types::{
    KeyDetails, KeyVersion, Password, PlainSecretParams, S2kParams, StringToKey, Tag,
};

/// Encrypted secret key material and how it was encrypted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedSecretParams {
    data: Bytes,
    s2k_params: S2kParams,
}

impl EncryptedSecretParams {
    /// The ciphertext `data`, encrypted under `s2k_params`.
    #[must_use]
    pub const fn new(data: Bytes, s2k_params: S2kParams) -> Self {
        Self { data, s2k_params }
    }

    /// The ciphertext.
    #[must_use]
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// The encrypted checksum at the end of the ciphertext, or the AEAD
    /// tag.
    #[must_use]
    pub fn checksum(&self) -> Vec<u8> {
        let len = match &self.s2k_params {
            S2kParams::Cfb { .. } => 20,
            S2kParams::Aead { aead_mode, .. } => aead_mode.tag_size().unwrap_or(0),
            _ => 2,
        };
        self.data
            .get(self.data.len().saturating_sub(len)..)
            .unwrap_or_default()
            .to_vec()
    }

    /// The S2K usage octet.
    #[must_use]
    pub fn string_to_key_id(&self) -> u8 {
        (&self.s2k_params).into()
    }

    /// The protection parameters.
    #[must_use]
    pub const fn string_to_key_params(&self) -> &S2kParams {
        &self.s2k_params
    }

    /// Decrypts the material with `pw`, for the key `public` in a packet
    /// tagged `secret_tag`.
    ///
    /// # Errors
    ///
    /// If the passphrase is wrong, or the protection is not supported.
    pub fn unlock(
        &self,
        pw: &Password,
        public: &(impl Serialize + KeyDetails),
        secret_tag: Option<Tag>,
    ) -> Result<PlainSecretParams> {
        glomar::with_scrubbed_stack(|| {
            let passphrase = pw.read();
            let (alg, version, params) =
                (public.algorithm(), public.version(), public.public_params());
            self.s2k_params.check_secret_key(version)?;
            let plain = match &self.s2k_params {
                S2kParams::Unprotected => bail!("the key is not encrypted"),
                S2kParams::LegacyCfb { sym_alg, iv } => {
                    // RFC 9580 §3.7.2.1: the key is MD5 of the passphrase.
                    let s2k = StringToKey::Simple {
                        hash_alg: HashAlgorithm::Md5,
                    };
                    let key = s2k.derive_key(&passphrase, sym_alg.key_size())?;
                    if matches!(version, KeyVersion::V2 | KeyVersion::V3) {
                        unlock_v3(*sym_alg, key.as_ref(), iv, &self.data)?
                    } else {
                        unlock_cfb(*sym_alg, key.as_ref(), iv, &self.data, false)?
                    }
                }
                S2kParams::Cfb { sym_alg, s2k, iv }
                | S2kParams::MalleableCfb { sym_alg, s2k, iv } => {
                    ensure_usable(s2k)?;
                    let key = s2k.derive_key(&passphrase, sym_alg.key_size())?;
                    let sha1 = matches!(self.s2k_params, S2kParams::Cfb { .. });
                    unlock_cfb(*sym_alg, key.as_ref(), iv, &self.data, sha1)?
                }
                S2kParams::Aead {
                    sym_alg,
                    aead_mode,
                    s2k,
                    nonce,
                } => {
                    ensure_usable(s2k)?;
                    let tag = secret_tag.unwrap_or(Tag::SecretKey);
                    let (kek, aad, nonce) =
                        aead_inputs(s2k, &passphrase, *sym_alg, *aead_mode, tag, public, nonce)?;
                    let mut buf = bytes::BytesMut::from(self.data.as_ref());
                    let opened = aead_mode.decrypt_in_place(sym_alg, &kek, nonce, &aad, &mut buf);
                    let plain = Zeroizing::new(buf.to_vec());
                    buf.as_mut().zeroize();
                    opened.map_err(|_| format_err!("wrong passphrase or corrupt key"))?;
                    plain
                }
            };
            let mut r = Reader::new(Bytes::from_owner(plain));
            let key = PlainSecretParams::parse(&mut r, version, alg, params, false)?;
            ensure!(r.is_empty(), "trailing decrypted secret key material");
            Ok(key)
        })
    }

    /// Encrypts `material`.
    pub(crate) fn seal(
        material: &[u8],
        passphrase: &[u8],
        s2k_params: S2kParams,
        public: &(impl Serialize + KeyDetails),
        secret_tag: Option<Tag>,
    ) -> Result<Self> {
        let version = public.version();
        s2k_params.check_secret_key(version)?;
        let data = match &s2k_params {
            S2kParams::Unprotected => bail!("no protection to encrypt with"),
            S2kParams::LegacyCfb { .. } => bail!("refusing to create MD5-derived key protection"),
            S2kParams::MalleableCfb { .. } => {
                bail!("refusing to create malleable CFB key protection")
            }
            S2kParams::Cfb { sym_alg, s2k, iv } => {
                s2k.check_for_creation()?;
                ensure!(
                    version != KeyVersion::V6,
                    "glomar-pgp only creates AEAD protection for v6 keys"
                );
                let key = s2k.derive_key(passphrase, sym_alg.key_size())?;
                let mut data =
                    Zeroizing::new(Vec::with_capacity(material.len().saturating_add(20)));
                data.extend_from_slice(material);
                data.extend_from_slice(&checksum::calculate_sha1([material])?);
                sym_alg.encrypt_with_iv_regular(key.as_ref(), iv, &mut data)?;
                std::mem::take(&mut *data)
            }
            S2kParams::Aead {
                sym_alg,
                aead_mode,
                s2k,
                nonce,
            } => {
                s2k.check_for_creation()?;
                ensure!(
                    version != KeyVersion::V5,
                    "refusing to create LibrePGP v5 key protection"
                );
                let tag = secret_tag.unwrap_or(Tag::SecretKey);
                let (kek, aad, nonce) =
                    aead_inputs(s2k, passphrase, *sym_alg, *aead_mode, tag, public, nonce)?;
                let mut buf = bytes::BytesMut::from(material);
                if let Err(err) = aead_mode.encrypt_in_place(sym_alg, &kek, nonce, &aad, &mut buf) {
                    buf.as_mut().zeroize();
                    return Err(err.into());
                }
                buf.to_vec()
            }
        };
        Ok(Self {
            data: data.into(),
            s2k_params,
        })
    }

    /// Writes the S2K usage, parameters and ciphertext.
    ///
    /// # Errors
    ///
    /// If writing fails.
    pub(crate) fn to_writer<W: Write>(&self, w: &mut W, version: KeyVersion) -> Result<()> {
        self.s2k_params.write(w, version)?;
        if version == KeyVersion::V5 {
            crate::util::write_be_u32(w, u32::try_from(self.data.len())?)?;
        }
        Ok(w.write_all(&self.data)?)
    }

    pub(crate) fn write_len(&self, version: KeyVersion) -> usize {
        self.s2k_params
            .write_len(version)
            .saturating_add(self.data.len())
    }
}

/// CFB-decrypts `data` and checks its trailing SHA-1 or two-octet sum.
fn unlock_cfb(
    sym_alg: SymmetricKeyAlgorithm,
    key: &[u8],
    iv: &[u8],
    data: &[u8],
    sha1: bool,
) -> Result<Zeroizing<Vec<u8>>> {
    let mut plain = Zeroizing::new(data.to_vec());
    sym_alg.decrypt_with_iv_regular(key, iv, &mut plain)?;
    let check_len = if sha1 { 20 } else { 2 };
    let split = plain
        .len()
        .checked_sub(check_len)
        .ok_or_else(|| format_err!("secret key too short"))?;
    let (material, check) = plain.split_at(split);
    let ok = if sha1 {
        let expected = checksum::calculate_sha1([material])?;
        glomar::constant_time::verify_slices_are_equal(&expected, check).is_ok()
    } else {
        let sum: [u8; 2] = check.try_into().map_err(|_| Error::InvalidChecksum)?;
        checksum::simple(sum, material).is_ok()
    };
    ensure!(ok, "wrong passphrase or corrupt key");
    Ok(Zeroizing::new(material.to_vec()))
}

/// PGP 2's protection of v3 keys (RFC 4880 §5.5.3): only each MPI's body
/// is encrypted, with CFB resynchronized at its start, and the sum of the
/// plaintext MPIs follows in the clear.
fn unlock_v3(
    sym_alg: SymmetricKeyAlgorithm,
    key: &[u8],
    iv: &[u8],
    data: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let split = data
        .len()
        .checked_sub(2)
        .ok_or_else(|| format_err!("secret key too short"))?;
    let (mpis, sum) = data.split_at(split);
    let mut plain = Zeroizing::new(mpis.to_vec());
    // Resynchronizing makes the last block of ciphertext so far the IV.
    let mut register = iv.to_vec();
    let mut rest = plain.as_mut_slice();
    while !rest.is_empty() {
        let (prefix, tail) = rest
            .split_at_mut_checked(2)
            .ok_or_else(|| format_err!("truncated MPI"))?;
        let bits = u16::from_be_bytes(prefix.try_into().map_err(|_| Error::InvalidChecksum)?);
        let (body, tail) = tail
            .split_at_mut_checked(usize::from(bits).div_ceil(8))
            .ok_or_else(|| format_err!("truncated MPI"))?;
        let mut next = [register.as_slice(), body].concat();
        next.drain(..next.len().saturating_sub(sym_alg.block_size()));
        sym_alg.decrypt_with_iv_regular(key, &register, body)?;
        register = next;
        rest = tail;
    }
    let sum: [u8; 2] = sum.try_into().map_err(|_| Error::InvalidChecksum)?;
    ensure!(
        checksum::simple(sum, &plain).is_ok(),
        "wrong passphrase or corrupt key"
    );
    Ok(plain)
}

/// GnuPG stubs hold no secret material.
fn ensure_usable(s2k: &StringToKey) -> Result<()> {
    match s2k {
        StringToKey::Private { typ: 101, .. } => {
            Err(unsupported_err!("the secret key is not here (GnuPG stub)"))
        }
        _ => Ok(()),
    }
}

/// The AEAD key, associated data and nonce: RFC 9580 §5.5.3, or for v5
/// keys draft-koch-librepgp-05 §5.5.3 (the S2K output as the key, the
/// cipher and mode in the associated data, and the IV's leading octets as
/// the nonce).
/// The KEK, associated data and nonce.
type AeadInputs<'n> = (Zeroizing<Vec<u8>>, Vec<u8>, &'n [u8]);

fn aead_inputs<'n>(
    s2k: &StringToKey,
    passphrase: &[u8],
    sym_alg: SymmetricKeyAlgorithm,
    aead: AeadAlgorithm,
    tag: Tag,
    public: &(impl Serialize + KeyDetails),
    nonce: &'n [u8],
) -> Result<AeadInputs<'n>> {
    let version = public.version();
    if version != KeyVersion::V5 {
        let kek = aead_kek(s2k, passphrase, sym_alg, aead, tag, version)?;
        return Ok((kek, aead_aad(tag, &[], public)?, nonce));
    }
    ensure!(
        aead == AeadAlgorithm::Ocb,
        "LibrePGP protects secret keys with OCB only"
    );
    let kek = s2k.derive_key(passphrase, sym_alg.key_size())?;
    let nonce = nonce
        .get(..aead.nonce_size())
        .ok_or_else(|| format_err!("IV too short"))?;
    let associated_data = aead_aad(tag, &[sym_alg.into(), aead.into()], public)?;
    Ok((
        Zeroizing::new(kek.as_ref().to_vec()),
        associated_data,
        nonce,
    ))
}

/// The AEAD key-encryption key (RFC 9580 §5.5.3): HKDF-SHA256 of the S2K
/// output, keyed to the packet type, version, cipher and mode.
fn aead_kek(
    s2k: &StringToKey,
    passphrase: &[u8],
    sym_alg: SymmetricKeyAlgorithm,
    aead: AeadAlgorithm,
    tag: Tag,
    version: KeyVersion,
) -> Result<Zeroizing<Vec<u8>>> {
    let ikm = s2k.derive_key(passphrase, sym_alg.key_size())?;
    let info = [tag.encode(), version.into(), sym_alg.into(), aead.into()];
    let mut kek = Zeroizing::new(vec![0; sym_alg.key_size()]);
    hkdf_sha256(ikm.as_ref(), &[], &info, &mut kek).map_err(|_| format_err!("HKDF failed"))?;
    Ok(kek)
}

/// The associated data: the packet type octet, `extra`, and the public key
/// packet's body.
fn aead_aad(tag: Tag, extra: &[u8], public: &impl Serialize) -> Result<Vec<u8>> {
    let mut aad = vec![tag.encode()];
    aad.extend_from_slice(extra);
    public.to_writer(&mut aad)?;
    Ok(aad)
}
