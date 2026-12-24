//! The Symmetric-Key Encrypted Session Key packet (RFC 9580 §5.3,
//! draft-koch-librepgp-05 §5.3 for v5).

use std::io::{BufRead, Write};

use bytes::{Bytes, BytesMut};
use glomar::zeroize::Zeroizing;

use super::{PacketHeader, PacketTrait, parse_body};
use crate::composed::{PlainSessionKey, RawSessionKey};
use crate::crypto::aead::{AeadAlgorithm, hkdf_sha256};
use crate::crypto::sym::SymmetricKeyAlgorithm;
use crate::errors::Result;
use crate::parsing::Reader;
use crate::ser::Serialize;
use crate::types::{Password, SkeskVersion, StringToKey, Tag};
use crate::util::{u8_len, write_u8};

/// A session key encrypted with a passphrase.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SymKeyEncryptedSessionKey {
    /// Version 4: CFB.
    V4 {
        /// The header.
        packet_header: PacketHeader,
        /// The cipher.
        sym_algorithm: SymmetricKeyAlgorithm,
        /// The passphrase derivation.
        s2k: StringToKey,
        /// The encrypted cipher octet and key; empty when the derived key
        /// is the session key.
        encrypted_key: Bytes,
    },
    /// LibrePGP's version 5: AEAD with the derived key.
    V5 {
        /// The header.
        packet_header: PacketHeader,
        /// The cipher.
        sym_algorithm: SymmetricKeyAlgorithm,
        /// The passphrase derivation.
        s2k: StringToKey,
        /// The AEAD mode and IV.
        aead: AeadProps,
        /// The encrypted key and tag.
        encrypted_key: Bytes,
    },
    /// Version 6: AEAD with an HKDF-derived key.
    V6 {
        /// The header.
        packet_header: PacketHeader,
        /// The cipher.
        sym_algorithm: SymmetricKeyAlgorithm,
        /// The passphrase derivation.
        s2k: StringToKey,
        /// The AEAD mode and IV.
        aead: AeadProps,
        /// The encrypted key and tag.
        encrypted_key: Bytes,
    },
    /// Any other version, kept raw.
    Other {
        /// The header.
        packet_header: PacketHeader,
        /// The version.
        version: u8,
        /// The rest of the body.
        data: Bytes,
    },
}

/// An AEAD mode with its IV.
#[derive(Clone, PartialEq, Eq)]
pub enum AeadProps {
    /// EAX.
    Eax {
        /// The IV.
        iv: [u8; 16],
    },
    /// OCB.
    Ocb {
        /// The IV.
        iv: [u8; 15],
    },
    /// GCM.
    Gcm {
        /// The IV.
        iv: [u8; 12],
    },
}

impl std::fmt::Debug for AeadProps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{:?} {{ iv: {} }}",
            AeadAlgorithm::from(self),
            crate::util::hex(self.iv())
        )
    }
}

impl From<&AeadProps> for AeadAlgorithm {
    fn from(value: &AeadProps) -> Self {
        match value {
            AeadProps::Eax { .. } => Self::Eax,
            AeadProps::Ocb { .. } => Self::Ocb,
            AeadProps::Gcm { .. } => Self::Gcm,
        }
    }
}

impl AeadProps {
    const fn iv(&self) -> &[u8] {
        match self {
            Self::Eax { iv } => iv,
            Self::Ocb { iv } => iv,
            Self::Gcm { iv } => iv,
        }
    }

    fn new(aead: AeadAlgorithm, iv: &[u8]) -> Result<Self> {
        let wrong = |_| format_err!("IV of the wrong length for {aead:?}");
        Ok(match aead {
            AeadAlgorithm::Eax => Self::Eax {
                iv: iv.try_into().map_err(wrong)?,
            },
            AeadAlgorithm::Ocb => Self::Ocb {
                iv: iv.try_into().map_err(wrong)?,
            },
            AeadAlgorithm::Gcm => Self::Gcm {
                iv: iv.try_into().map_err(wrong)?,
            },
            other => return Err(unsupported_err!("AEAD {other:?}")),
        })
    }
}

/// The associated data, and the HKDF info for v6.
fn info(version: u8, sym: SymmetricKeyAlgorithm, aead: AeadAlgorithm) -> [u8; 4] {
    [
        Tag::SymKeyEncryptedSessionKey.encode(),
        version,
        sym.into(),
        aead.into(),
    ]
}

impl SymKeyEncryptedSessionKey {
    /// Reads the body.
    ///
    /// # Errors
    ///
    /// If it is malformed.
    pub fn try_from_reader<B: BufRead>(packet_header: PacketHeader, input: B) -> Result<Self> {
        ensure!(
            packet_header.tag() == Tag::SymKeyEncryptedSessionKey,
            "invalid tag"
        );
        parse_body(input, |r| {
            let version = r.u8("SKESK version")?;
            Ok(match version {
                4 => {
                    let sym_algorithm = SymmetricKeyAlgorithm::from(r.u8("cipher")?);
                    let s2k = StringToKey::parse(r)?;
                    Self::V4 {
                        packet_header,
                        sym_algorithm,
                        s2k,
                        encrypted_key: r.rest(),
                    }
                }
                5 => {
                    let sym_algorithm = SymmetricKeyAlgorithm::from(r.u8("cipher")?);
                    let aead = AeadAlgorithm::from(r.u8("AEAD mode")?);
                    if aead != AeadAlgorithm::Ocb {
                        return Err(unsupported_err!("v5 SKESK mode {aead:?}"));
                    }
                    let s2k = StringToKey::parse(r)?;
                    let aead_props = AeadProps::new(aead, &r.take(aead.iv_size(), "IV")?)?;
                    let len = sym_algorithm
                        .key_size()
                        .saturating_add(aead.tag_size().unwrap_or(0));
                    let encrypted_key = r.take(len, "encrypted session key")?;
                    Self::V5 {
                        packet_header,
                        sym_algorithm,
                        s2k,
                        aead: aead_props,
                        encrypted_key,
                    }
                }
                6 => {
                    let mut fields = Reader::new(r.u8_prefixed("SKESK fields")?);
                    let sym_algorithm = SymmetricKeyAlgorithm::from(fields.u8("cipher")?);
                    let aead = AeadAlgorithm::from(fields.u8("AEAD mode")?);
                    let s2k = StringToKey::parse_v6(&mut fields)?;
                    let aead_props = AeadProps::new(aead, &fields.rest())?;
                    let encrypted_key = r.rest();
                    ensure!(
                        encrypted_key.len() >= aead.tag_size().unwrap_or(0),
                        "encrypted session key too short"
                    );
                    Self::V6 {
                        packet_header,
                        sym_algorithm,
                        s2k,
                        aead: aead_props,
                        encrypted_key,
                    }
                }
                _ => Self::Other {
                    packet_header,
                    version,
                    data: r.rest(),
                },
            })
        })
    }

    /// The cipher.
    #[must_use]
    pub const fn sym_algorithm(&self) -> Option<SymmetricKeyAlgorithm> {
        match self {
            Self::V4 { sym_algorithm, .. }
            | Self::V5 { sym_algorithm, .. }
            | Self::V6 { sym_algorithm, .. } => Some(*sym_algorithm),
            Self::Other { .. } => None,
        }
    }

    /// The passphrase derivation.
    #[must_use]
    pub const fn s2k(&self) -> Option<&StringToKey> {
        match self {
            Self::V4 { s2k, .. } | Self::V5 { s2k, .. } | Self::V6 { s2k, .. } => Some(s2k),
            Self::Other { .. } => None,
        }
    }

    /// Whether the version is known.
    #[must_use]
    pub const fn is_supported(&self) -> bool {
        !matches!(self, Self::Other { .. })
    }

    /// The version.
    #[must_use]
    pub const fn version(&self) -> SkeskVersion {
        match self {
            Self::V4 { .. } => SkeskVersion::V4,
            Self::V5 { .. } => SkeskVersion::V5,
            Self::V6 { .. } => SkeskVersion::V6,
            Self::Other { version, .. } => SkeskVersion::Other(*version),
        }
    }

    /// The encrypted key.
    #[must_use]
    pub const fn encrypted_key(&self) -> Option<&Bytes> {
        match self {
            Self::V4 { encrypted_key, .. }
            | Self::V5 { encrypted_key, .. }
            | Self::V6 { encrypted_key, .. } => Some(encrypted_key),
            Self::Other { .. } => None,
        }
    }

    /// The session key, with `key` derived from the passphrase by
    /// [`Self::s2k`].
    ///
    /// # Errors
    ///
    /// If decryption fails.
    pub fn decrypt(&self, key: impl AsRef<[u8]>) -> Result<PlainSessionKey> {
        glomar::with_scrubbed_stack(|| {
            let key = key.as_ref();
            match self {
                Self::V4 {
                    sym_algorithm,
                    encrypted_key,
                    ..
                } => {
                    if encrypted_key.is_empty() {
                        // RFC 9580 §5.3: the derived key is the session key.
                        return Ok(PlainSessionKey::V3_4 {
                            sym_alg: *sym_algorithm,
                            key: RawSessionKey::from(key),
                        });
                    }
                    let mut plain = Zeroizing::new(encrypted_key.to_vec());
                    sym_algorithm.decrypt_with_iv_regular(
                        key,
                        &vec![0; sym_algorithm.block_size()],
                        &mut plain,
                    )?;
                    let (&sym_alg, session_key) = plain
                        .split_first()
                        .ok_or_else(|| format_err!("decrypted session key is empty"))?;
                    let sym_alg = SymmetricKeyAlgorithm::from(sym_alg);
                    match sym_alg.key_size() {
                        0 => bail!("Unsupported symmetric algorithm {sym_alg:?}"),
                        size if size != session_key.len() => {
                            bail!(
                                "Inconsistent key length {} for symmetric algorithm {sym_alg:?}",
                                session_key.len()
                            )
                        }
                        _ => Ok(PlainSessionKey::V3_4 {
                            sym_alg,
                            key: RawSessionKey::from(session_key),
                        }),
                    }
                }
                Self::V5 {
                    sym_algorithm,
                    aead,
                    encrypted_key,
                    ..
                } => {
                    let alg = AeadAlgorithm::from(aead);
                    let mut buf = BytesMut::from(encrypted_key.as_ref());
                    alg.decrypt_in_place(
                        sym_algorithm,
                        key,
                        aead.iv(),
                        &info(5, *sym_algorithm, alg),
                        &mut buf,
                    )?;
                    Ok(PlainSessionKey::V5 {
                        key: RawSessionKey::from(buf.as_ref()),
                    })
                }
                Self::V6 {
                    sym_algorithm,
                    aead,
                    encrypted_key,
                    ..
                } => {
                    let alg = AeadAlgorithm::from(aead);
                    let info = info(6, *sym_algorithm, alg);
                    let kek = v6_kek(key, *sym_algorithm, &info)?;
                    let mut buf = BytesMut::from(encrypted_key.as_ref());
                    alg.decrypt_in_place(sym_algorithm, &kek, aead.iv(), &info, &mut buf)?;
                    Ok(PlainSessionKey::V6 {
                        key: RawSessionKey::from(buf.as_ref()),
                    })
                }
                Self::Other { version, .. } => Err(unsupported_err!("SKESK version {version}")),
            }
        })
    }

    /// Encrypts `session_key` for `alg` with `msg_pw` in a v4 packet.
    ///
    /// # Errors
    ///
    /// For an unsalted S2K or a weak S2K hash.
    pub fn encrypt_v4(
        msg_pw: &Password,
        session_key: &RawSessionKey,
        s2k: StringToKey,
        alg: SymmetricKeyAlgorithm,
    ) -> Result<Self> {
        alg.check_encryption()?;
        s2k.check_for_creation()?;
        let key = s2k.derive_key(&msg_pw.read(), alg.key_size())?;
        let mut encrypted_key = vec![alg.into()];
        encrypted_key.extend_from_slice(session_key.as_ref());
        alg.encrypt_with_iv_regular(key.as_ref(), &vec![0; alg.block_size()], &mut encrypted_key)?;
        Self::V4 {
            packet_header: PacketHeader::new_fixed(Tag::SymKeyEncryptedSessionKey, 0),
            sym_algorithm: alg,
            s2k,
            encrypted_key: encrypted_key.into(),
        }
        .with_length()
    }

    /// Encrypts `session_key` with `msg_pw` in a v6 packet, the IV from
    /// `rng`.
    ///
    /// # Errors
    ///
    /// For an unsalted S2K, a weak S2K hash, or an unsupported mode.
    pub fn encrypt_v6<R: rand_core::CryptoRng + rand_core::RngCore>(
        mut rng: R,
        msg_pw: &Password,
        session_key: &RawSessionKey,
        s2k: StringToKey,
        sym_algorithm: SymmetricKeyAlgorithm,
        aead: AeadAlgorithm,
    ) -> Result<Self> {
        s2k.check_for_creation()?;
        let ikm = s2k.derive_key(&msg_pw.read(), sym_algorithm.key_size())?;
        let info = info(6, sym_algorithm, aead);
        let kek = v6_kek(ikm.as_ref(), sym_algorithm, &info)?;
        let mut iv = vec![0; aead.iv_size()];
        rng.fill_bytes(&mut iv);
        let aead_props = AeadProps::new(aead, &iv)?;
        let mut buf = BytesMut::from(session_key.as_ref());
        aead.encrypt_in_place(&sym_algorithm, &kek, &iv, &info, &mut buf)?;
        Self::V6 {
            packet_header: PacketHeader::new_fixed(Tag::SymKeyEncryptedSessionKey, 0),
            sym_algorithm,
            s2k,
            aead: aead_props,
            encrypted_key: buf.freeze(),
        }
        .with_length()
    }

    /// Encrypts `session_key` with `msg_pw` in LibrePGP's v5 packet, with
    /// OCB and the IV from `rng`.
    ///
    /// # Errors
    ///
    /// For an unsalted S2K, a weak S2K hash, or a 64-bit block cipher.
    pub fn encrypt_v5<R: rand_core::CryptoRng + rand_core::RngCore>(
        mut rng: R,
        msg_pw: &Password,
        session_key: &RawSessionKey,
        s2k: StringToKey,
        sym_algorithm: SymmetricKeyAlgorithm,
    ) -> Result<Self> {
        s2k.check_for_creation()?;
        let alg = AeadAlgorithm::Ocb;
        let key = s2k.derive_key(&msg_pw.read(), sym_algorithm.key_size())?;
        let mut iv = [0; 15];
        rng.fill_bytes(&mut iv);
        let mut buf = BytesMut::from(session_key.as_ref());
        alg.encrypt_in_place(
            &sym_algorithm,
            key.as_ref(),
            &iv,
            &info(5, sym_algorithm, alg),
            &mut buf,
        )?;
        Self::V5 {
            packet_header: PacketHeader::new_fixed(Tag::SymKeyEncryptedSessionKey, 0),
            sym_algorithm,
            s2k,
            aead: AeadProps::Ocb { iv },
            encrypted_key: buf.freeze(),
        }
        .with_length()
    }

    /// The packet, its header giving its length.
    fn with_length(mut self) -> Result<Self> {
        let len = u32::try_from(self.write_len())?;
        match &mut self {
            Self::V4 { packet_header, .. }
            | Self::V5 { packet_header, .. }
            | Self::V6 { packet_header, .. }
            | Self::Other { packet_header, .. } => {
                *packet_header = PacketHeader::new_fixed(Tag::SymKeyEncryptedSessionKey, len);
            }
        }
        Ok(self)
    }
}

/// RFC 9580 §5.3.1: HKDF-SHA256 of the derived key, no salt.
fn v6_kek(ikm: &[u8], sym: SymmetricKeyAlgorithm, info: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let mut kek = Zeroizing::new(vec![0; sym.key_size()]);
    hkdf_sha256(ikm, &[], info, &mut kek).map_err(|_| format_err!("HKDF failed"))?;
    Ok(kek)
}

impl Serialize for SymKeyEncryptedSessionKey {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        match self {
            Self::V4 {
                sym_algorithm,
                s2k,
                encrypted_key,
                ..
            } => {
                w.write_all(&[4, (*sym_algorithm).into()])?;
                s2k.to_writer(w)?;
                w.write_all(encrypted_key)?;
            }
            Self::V5 {
                sym_algorithm,
                s2k,
                aead,
                encrypted_key,
                ..
            } => {
                w.write_all(&[5, (*sym_algorithm).into(), AeadAlgorithm::from(aead).into()])?;
                s2k.to_writer(w)?;
                w.write_all(aead.iv())?;
                w.write_all(encrypted_key)?;
            }
            Self::V6 {
                sym_algorithm,
                s2k,
                aead,
                encrypted_key,
                ..
            } => {
                let s2k_len = s2k.write_len();
                let fields = s2k_len.saturating_add(aead.iv().len()).saturating_add(3);
                w.write_all(&[
                    6,
                    u8_len(fields)?,
                    (*sym_algorithm).into(),
                    AeadAlgorithm::from(aead).into(),
                    u8_len(s2k_len)?,
                ])?;
                s2k.to_writer(w)?;
                w.write_all(aead.iv())?;
                w.write_all(encrypted_key)?;
            }
            Self::Other { version, data, .. } => {
                write_u8(w, *version)?;
                w.write_all(data)?;
            }
        }
        Ok(())
    }

    fn write_len(&self) -> usize {
        match self {
            Self::V4 {
                s2k, encrypted_key, ..
            } => s2k
                .write_len()
                .saturating_add(encrypted_key.len())
                .saturating_add(2),
            Self::V5 {
                s2k,
                aead,
                encrypted_key,
                ..
            } => s2k
                .write_len()
                .saturating_add(aead.iv().len())
                .saturating_add(encrypted_key.len())
                .saturating_add(3),
            Self::V6 {
                s2k,
                aead,
                encrypted_key,
                ..
            } => s2k
                .write_len()
                .saturating_add(aead.iv().len())
                .saturating_add(encrypted_key.len())
                .saturating_add(5),
            Self::Other { data, .. } => data.len().saturating_add(1),
        }
    }
}

impl PacketTrait for SymKeyEncryptedSessionKey {
    fn packet_header(&self) -> &PacketHeader {
        match self {
            Self::V4 { packet_header, .. }
            | Self::V5 { packet_header, .. }
            | Self::V6 { packet_header, .. }
            | Self::Other { packet_header, .. } => packet_header,
        }
    }
}
