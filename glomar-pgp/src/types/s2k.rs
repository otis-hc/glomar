//! String-to-key specifiers (RFC 9580 §3.7) and secret key protection
//! (§3.7.2.1).

use std::io::{BufRead, Write};
use std::sync::atomic::{AtomicU16, Ordering};

use bytes::Bytes;
use glomar::zeroize::Zeroizing;

use crate::composed::RawSessionKey;
use crate::crypto::aead::AeadAlgorithm;
use crate::crypto::hash::HashAlgorithm;
use crate::crypto::sym::SymmetricKeyAlgorithm;
use crate::errors::{Error, Result, backtrace};
use crate::parsing::{Reader, reader_from};
use crate::ser::Serialize;
use crate::types::KeyVersion;
use crate::util::{random_array, write_u8};

/// rPGP's default iteration count octet: 16,777,216 bytes hashed.
const DEFAULT_ITER_SALTED_COUNT: u8 = 224;

/// Process-wide [`Argon2Limits`], `max_m_enc` in the low octet.
static ARGON2_LIMITS: AtomicU16 = AtomicU16::new(Argon2Limits::DEFAULT.packed());

/// Bounds on the Argon2 parameters a message or secret key may ask for.
///
/// An Argon2 S2K costs `t` passes over `2^m_enc` KiB, both chosen by
/// whoever made the message, so a short message can make
/// [`Message::decrypt_with_password`](crate::composed::Message::decrypt_with_password)
/// or a key unlock allocate gigabytes. Parameters above the limits fail with
/// [`Error::Unsupported`] before anything is allocated. Not in rPGP.
///
/// # Example
///
/// ```
/// use glomar_pgp::types::Argon2Limits;
///
/// // RFC 9106 §4's second option, 64 MiB, and rPGP's 3 passes at most.
/// Argon2Limits { max_m_enc: 16, max_t: 3 }.set();
/// assert_eq!(Argon2Limits::get().max_m_enc, 16);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Argon2Limits {
    /// The largest memory exponent: `2^max_m_enc` KiB. Values over 31,
    /// RFC 9580 §3.7.1.4's maximum, act as 31.
    pub max_m_enc: u8,
    /// The most passes.
    pub max_t: u8,
}

impl Argon2Limits {
    /// 2 GiB, RFC 9106 §4's first option, and 4 passes: enough for RFC
    /// 9580's test vectors (1 pass over 2 GiB) and rPGP's keys (3 passes
    /// over 64 MiB).
    pub const DEFAULT: Self = Self {
        max_m_enc: 21,
        max_t: 4,
    };

    /// Makes these the limits for every later S2K in this process.
    pub fn set(self) {
        ARGON2_LIMITS.store(self.packed(), Ordering::Relaxed);
    }

    /// The limits in force: [`Self::DEFAULT`] until [`Self::set`].
    #[must_use]
    pub fn get() -> Self {
        let [max_m_enc, max_t] = ARGON2_LIMITS.load(Ordering::Relaxed).to_le_bytes();
        Self { max_m_enc, max_t }
    }

    pub(crate) fn check(self, s2k: &StringToKey) -> Result<()> {
        if let StringToKey::Argon2 { t, m_enc, .. } = *s2k
            && (m_enc > self.max_m_enc.min(31) || t > self.max_t)
        {
            return Err(unsupported_err!(
                "Argon2 with {t} passes over 2^{m_enc} KiB, over the limits {self:?}"
            ));
        }
        Ok(())
    }

    const fn packed(self) -> u16 {
        u16::from_le_bytes([self.max_m_enc, self.max_t])
    }
}

impl Default for Argon2Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// A string-to-key specifier: how a passphrase becomes a key.
#[derive(Clone, PartialEq, Eq, Debug)]
#[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
pub enum StringToKey {
    /// Type 0: the hash of the passphrase.
    Simple { hash_alg: HashAlgorithm },
    /// Type 1: the hash of salt and passphrase.
    Salted {
        hash_alg: HashAlgorithm,
        salt: [u8; 8],
    },
    /// Type 2, reserved.
    Reserved { unknown: Bytes },
    /// Type 3: salt and passphrase, hashed repeatedly.
    IteratedAndSalted {
        hash_alg: HashAlgorithm,
        salt: [u8; 8],
        count: u8,
    },
    /// Type 4: Argon2id with `t` passes, `p` lanes and `2^m_enc` KiB.
    Argon2 {
        salt: [u8; 16],
        t: u8,
        p: u8,
        m_enc: u8,
    },
    /// Types 100 to 110; GnuPG's 101 marks secret keys stored elsewhere.
    Private { typ: u8, unknown: Bytes },
    /// Any other type.
    Other { typ: u8, unknown: Bytes },
}

impl StringToKey {
    /// rPGP's default: iterated and salted SHA-256 with count octet 224.
    pub fn new_default<R: rand_core::CryptoRng + rand_core::RngCore>(rng: R) -> Self {
        Self::new_iterated(rng, HashAlgorithm::default(), DEFAULT_ITER_SALTED_COUNT)
    }

    /// Iterated and salted with `hash_alg` and the count octet `count`.
    pub fn new_iterated<R: rand_core::CryptoRng + rand_core::RngCore>(
        mut rng: R,
        hash_alg: HashAlgorithm,
        count: u8,
    ) -> Self {
        Self::IteratedAndSalted {
            hash_alg,
            salt: random_array(&mut rng),
            count,
        }
    }

    /// Argon2id with `t` passes, `p` lanes and `2^m_enc` KiB of memory.
    pub fn new_argon2<R: rand_core::CryptoRng + rand_core::RngCore>(
        mut rng: R,
        t: u8,
        p: u8,
        m_enc: u8,
    ) -> Self {
        Self::Argon2 {
            salt: random_array(&mut rng),
            t,
            p,
            m_enc,
        }
    }

    /// The type octet.
    #[must_use]
    pub const fn id(&self) -> u8 {
        match self {
            Self::Simple { .. } => 0,
            Self::Salted { .. } => 1,
            Self::Reserved { .. } => 2,
            Self::IteratedAndSalted { .. } => 3,
            Self::Argon2 { .. } => 4,
            Self::Private { typ, .. } | Self::Other { typ, .. } => *typ,
        }
    }

    /// Whether the specifier is salted.
    #[must_use]
    pub const fn uses_salt(&self) -> bool {
        matches!(
            self,
            Self::Salted { .. } | Self::IteratedAndSalted { .. } | Self::Argon2 { .. }
        )
    }

    /// Whether the hash is MD5, SHA-1 or RIPEMD-160.
    pub(crate) const fn known_weak_hash_algo(&self) -> bool {
        match self {
            Self::Simple { hash_alg }
            | Self::Salted { hash_alg, .. }
            | Self::IteratedAndSalted { hash_alg, .. } => hash_alg.is_legacy(),
            _ => false,
        }
    }

    pub(crate) fn check_for_creation(&self) -> Result<()> {
        ensure!(self.uses_salt(), "S2K requires a salt");
        ensure!(!self.known_weak_hash_algo(), "weak S2K hash");
        Ok(())
    }

    pub(crate) fn parse_v6(r: &mut Reader) -> Result<Self> {
        let mut fields = Reader::new(r.u8_prefixed("S2K specifier")?);
        let s2k = Self::parse(&mut fields)?;
        ensure!(fields.is_empty(), "trailing S2K specifier data");
        Ok(s2k)
    }

    /// Reads a specifier.
    ///
    /// # Errors
    ///
    /// If the input ends early.
    pub fn try_from_reader<B: BufRead>(r: B) -> Result<Self> {
        Self::parse(&mut reader_from(r)?)
    }

    pub(crate) fn parse(r: &mut Reader) -> Result<Self> {
        let typ = r.u8("S2K type")?;
        Ok(match typ {
            0 => Self::Simple {
                hash_alg: r.u8("S2K hash")?.into(),
            },
            1 => Self::Salted {
                hash_alg: r.u8("S2K hash")?.into(),
                salt: r.array("S2K salt")?,
            },
            2 => Self::Reserved { unknown: r.rest() },
            3 => Self::IteratedAndSalted {
                hash_alg: r.u8("S2K hash")?.into(),
                salt: r.array("S2K salt")?,
                count: r.u8("S2K count")?,
            },
            4 => Self::Argon2 {
                salt: r.array("Argon2 salt")?,
                t: r.u8("Argon2 t")?,
                p: r.u8("Argon2 p")?,
                m_enc: r.u8("Argon2 m")?,
            },
            101 if r.peek().get(1..4) == Some(b"GNU") => {
                // GnuPG's stub: hash, "GNU", mode, and for smartcards
                // (mode 2) a length-prefixed serial number.
                let mut fields = r.take(5, "GnuPG S2K")?.to_vec();
                if fields.last() == Some(&2) {
                    let serial = r.u8_prefixed("GnuPG card serial")?;
                    fields.push(crate::util::u8_len(serial.len())?);
                    fields.extend_from_slice(&serial);
                }
                Self::Private {
                    typ,
                    unknown: fields.into(),
                }
            }
            100..=110 => Self::Private {
                typ,
                unknown: r.rest(),
            },
            _ => Self::Other {
                typ,
                unknown: r.rest(),
            },
        })
    }

    /// The key of `key_size` octets derived from `passphrase`.
    ///
    /// # Errors
    ///
    /// For an unsupported hash or specifier, or Argon2 parameters out of
    /// range.
    pub fn derive_key(&self, passphrase: &[u8], key_size: usize) -> Result<RawSessionKey> {
        Argon2Limits::get().check(self)?;
        glomar::with_scrubbed_stack(|| {
            let mut key = Zeroizing::new(vec![0; key_size]);
            match self {
                Self::Simple { hash_alg } => hashed(*hash_alg, &mut key, |h| h.update(passphrase))?,
                Self::Salted { hash_alg, salt } => hashed(*hash_alg, &mut key, |h| {
                    h.update(salt);
                    h.update(passphrase);
                })?,
                Self::IteratedAndSalted {
                    hash_alg,
                    salt,
                    count,
                } => {
                    let data_len = salt.len().saturating_add(passphrase.len());
                    let total = decode_count(*count).max(data_len);
                    let repeated = repeated(salt, passphrase, total);
                    hashed(*hash_alg, &mut key, |h| {
                        let mut left = total;
                        while left > 0 {
                            let part = repeated.get(..left).unwrap_or(&repeated);
                            h.update(part);
                            left = left.saturating_sub(part.len());
                        }
                    })?;
                }
                Self::Argon2 { salt, t, p, m_enc } => {
                    argon2(salt, *t, *p, *m_enc, passphrase, &mut key)?;
                }
                other => return Err(unsupported_err!("string-to-key type {}", other.id())),
            }
            Ok(RawSessionKey::from(core::mem::take(&mut *key)))
        })
    }
}

/// `salt || passphrase` repeated to about 8 KiB, but no more than `total`
/// octets take: hashing it whole costs far less than its short halves.
fn repeated(salt: &[u8], passphrase: &[u8], total: usize) -> Zeroizing<Vec<u8>> {
    let len = salt.len().saturating_add(passphrase.len()).max(1);
    let times = total.min(8 << 10).div_ceil(len);
    let mut out = Zeroizing::new(Vec::with_capacity(len.saturating_mul(times)));
    for _ in 0..times {
        out.extend_from_slice(salt);
        out.extend_from_slice(passphrase);
    }
    out
}

/// The octets an iterated count octet stands for (RFC 9580 §3.7.1.3).
fn decode_count(count: u8) -> usize {
    let mantissa = 16usize.saturating_add(usize::from(count & 15));
    mantissa << ((count >> 4).saturating_add(6))
}

/// Fills `key` from hash contexts preloaded with 0, 1, 2, ... zero octets.
fn hashed(
    hash: HashAlgorithm,
    key: &mut [u8],
    feed: impl Fn(&mut crate::crypto::hash::Hasher),
) -> Result<()> {
    let digest_len = hash
        .digest_size()
        .ok_or_else(|| unsupported_err!("hash {hash}"))?;
    for (zeros, chunk) in key.chunks_mut(digest_len).enumerate() {
        let mut hasher = hash.new_hasher()?;
        hasher.update(&vec![0; zeros]);
        feed(&mut hasher);
        let digest = Zeroizing::new(hasher.finish()?);
        chunk
            .iter_mut()
            .zip(digest.iter())
            .for_each(|(k, d)| *k = *d);
    }
    Ok(())
}

fn argon2(salt: &[u8], t: u8, p: u8, m_enc: u8, passphrase: &[u8], out: &mut [u8]) -> Result<()> {
    use glomar::argon2::{ARGON2ID, Argon2, Block, Params};
    let err = |source| Error::Argon2 {
        source,
        backtrace: backtrace(),
    };
    let params = Params::new(1 << m_enc, t.into(), p.into()).map_err(err)?;
    let mut memory = Vec::new();
    memory
        .try_reserve_exact(params.block_count())
        .map_err(|_| format_err!("Argon2 needs more memory than is available"))?;
    memory.resize(params.block_count(), Block::ZERO);
    Argon2::new(&ARGON2ID, params)
        .derive(salt, passphrase, out, &mut memory)
        .map_err(err)
}

impl Serialize for StringToKey {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        write_u8(w, self.id())?;
        match self {
            Self::Simple { hash_alg } => write_u8(w, (*hash_alg).into()),
            Self::Salted { hash_alg, salt } => {
                write_u8(w, (*hash_alg).into())?;
                Ok(w.write_all(salt)?)
            }
            Self::IteratedAndSalted {
                hash_alg,
                salt,
                count,
            } => {
                write_u8(w, (*hash_alg).into())?;
                w.write_all(salt)?;
                write_u8(w, *count)
            }
            Self::Argon2 { salt, t, p, m_enc } => {
                w.write_all(salt)?;
                Ok(w.write_all(&[*t, *p, *m_enc])?)
            }
            Self::Reserved { unknown }
            | Self::Private { unknown, .. }
            | Self::Other { unknown, .. } => Ok(w.write_all(unknown)?),
        }
    }

    fn write_len(&self) -> usize {
        1usize.saturating_add(match self {
            Self::Simple { .. } => 1,
            Self::Salted { .. } => 9,
            Self::IteratedAndSalted { .. } => 10,
            Self::Argon2 { .. } => 19,
            Self::Reserved { unknown }
            | Self::Private { unknown, .. }
            | Self::Other { unknown, .. } => unknown.len(),
        })
    }
}

/// How a secret key is protected: the S2K usage octet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum S2kUsage {
    /// 0.
    Unprotected,
    /// 1 to 252: the octet is the cipher, the key the passphrase's MD5.
    LegacyCfb(SymmetricKeyAlgorithm),
    /// 253: AEAD.
    Aead,
    /// 254: CFB with a SHA-1 checksum.
    Cfb,
    /// 255: CFB with a two-octet checksum.
    MalleableCfb,
}

impl From<u8> for S2kUsage {
    fn from(value: u8) -> Self {
        match value {
            0 => Self::Unprotected,
            253 => Self::Aead,
            254 => Self::Cfb,
            255 => Self::MalleableCfb,
            v => Self::LegacyCfb(SymmetricKeyAlgorithm::from(v)),
        }
    }
}

/// The protection of a secret key: usage, cipher, S2K and IV or nonce.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
pub enum S2kParams {
    Unprotected,
    LegacyCfb {
        sym_alg: SymmetricKeyAlgorithm,
        iv: Bytes,
    },
    Aead {
        sym_alg: SymmetricKeyAlgorithm,
        aead_mode: AeadAlgorithm,
        s2k: StringToKey,
        nonce: Bytes,
    },
    Cfb {
        sym_alg: SymmetricKeyAlgorithm,
        s2k: StringToKey,
        iv: Bytes,
    },
    MalleableCfb {
        sym_alg: SymmetricKeyAlgorithm,
        s2k: StringToKey,
        iv: Bytes,
    },
}

impl From<&S2kParams> for u8 {
    fn from(params: &S2kParams) -> Self {
        match params {
            S2kParams::Unprotected => 0,
            S2kParams::LegacyCfb { sym_alg, .. } => (*sym_alg).into(),
            S2kParams::Aead { .. } => 253,
            S2kParams::Cfb { .. } => 254,
            S2kParams::MalleableCfb { .. } => 255,
        }
    }
}

impl S2kParams {
    /// rPGP's default: for v6 keys AES-256 in OCB with Argon2id (RFC 9106's
    /// second option, 64 MiB); otherwise AES-256 in CFB, iterated SHA-256.
    pub fn new_default<R: rand_core::CryptoRng + rand_core::RngCore>(
        mut rng: R,
        version: KeyVersion,
    ) -> Self {
        let sym_alg = SymmetricKeyAlgorithm::AES256;
        if version == KeyVersion::V6 {
            let aead_mode = AeadAlgorithm::Ocb;
            let mut nonce = vec![0; aead_mode.nonce_size()];
            rng.fill_bytes(&mut nonce);
            let s2k = StringToKey::new_argon2(&mut rng, 3, 4, 16);
            Self::Aead {
                sym_alg,
                aead_mode,
                s2k,
                nonce: nonce.into(),
            }
        } else {
            let mut iv = vec![0; sym_alg.block_size()];
            rng.fill_bytes(&mut iv);
            Self::Cfb {
                sym_alg,
                s2k: StringToKey::new_default(rng),
                iv: iv.into(),
            }
        }
    }

    pub(crate) fn check_secret_key(&self, version: KeyVersion) -> Result<()> {
        match self {
            Self::LegacyCfb { .. } | Self::MalleableCfb { .. } if version == KeyVersion::V6 => {
                bail!("legacy CFB protection on a v6 key")
            }
            Self::Cfb {
                s2k: StringToKey::Argon2 { .. },
                ..
            }
            | Self::MalleableCfb {
                s2k: StringToKey::Argon2 { .. },
                ..
            } => {
                bail!("Argon2 secret key protection requires AEAD")
            }
            Self::Cfb { s2k, .. } | Self::Aead { s2k, .. } if version == KeyVersion::V6 => {
                ensure!(!s2k.known_weak_hash_algo(), "weak S2K hash on a v6 key");
            }
            _ => {}
        }
        Ok(())
    }

    /// Reads the fields after the usage octet `usage` (RFC 9580 §5.5.3).
    pub(crate) fn parse(usage: u8, version: KeyVersion, r: &mut Reader) -> Result<Self> {
        let usage = S2kUsage::from(usage);
        if usage == S2kUsage::Unprotected {
            // draft-koch-librepgp-03 §5.5.3: v5 counts the (absent) fields.
            if version == KeyVersion::V5 {
                ensure!(
                    r.u8("S2K parameters count")? == 0,
                    "trailing S2K parameters"
                );
            }
            return Ok(Self::Unprotected);
        }
        if !matches!(version, KeyVersion::V5 | KeyVersion::V6) {
            return Self::parse_fields(usage, version, r);
        }
        ensure!(
            !(version == KeyVersion::V5 && usage == S2kUsage::MalleableCfb),
            "v5 keys must not use S2K usage 255"
        );
        let mut fields = Reader::new(r.u8_prefixed("S2K parameters")?);
        let params = Self::parse_fields(usage, version, &mut fields)?;
        ensure!(fields.is_empty(), "trailing S2K parameters");
        Ok(params)
    }

    fn parse_fields(usage: S2kUsage, version: KeyVersion, r: &mut Reader) -> Result<Self> {
        Ok(match usage {
            S2kUsage::LegacyCfb(sym_alg) => Self::LegacyCfb {
                sym_alg,
                iv: r.take(sym_alg.block_size(), "IV")?,
            },
            S2kUsage::Aead => {
                let sym_alg = SymmetricKeyAlgorithm::from(r.u8("cipher")?);
                let aead_mode = AeadAlgorithm::from(r.u8("AEAD mode")?);
                let s2k = parse_s2k(r, version)?;
                // LibrePGP stores a block-sized IV whose leading octets are the nonce.
                let len = if version == KeyVersion::V5 {
                    sym_alg.block_size()
                } else {
                    aead_mode.nonce_size()
                };
                Self::Aead {
                    sym_alg,
                    aead_mode,
                    s2k,
                    nonce: r.take(len, "nonce")?,
                }
            }
            S2kUsage::Cfb | S2kUsage::MalleableCfb => {
                let sym_alg = SymmetricKeyAlgorithm::from(r.u8("cipher")?);
                let s2k = parse_s2k(r, version)?;
                let iv = if matches!(s2k, StringToKey::Private { typ: 101, .. }) {
                    Bytes::new()
                } else {
                    r.take(sym_alg.block_size(), "IV")?
                };
                if usage == S2kUsage::Cfb {
                    Self::Cfb { sym_alg, s2k, iv }
                } else {
                    Self::MalleableCfb { sym_alg, s2k, iv }
                }
            }
            S2kUsage::Unprotected => Self::Unprotected,
        })
    }

    /// Writes the usage octet and fields.
    pub(crate) fn write(&self, w: &mut impl Write, version: KeyVersion) -> Result<()> {
        write_u8(w, self.into())?;
        let mut fields = Vec::new();
        match self {
            Self::Unprotected if version == KeyVersion::V5 => return write_u8(w, 0),
            Self::Unprotected => return Ok(()),
            Self::LegacyCfb { iv, .. } => fields.extend_from_slice(iv),
            Self::Aead {
                sym_alg,
                aead_mode,
                s2k,
                nonce,
            } => {
                fields.extend_from_slice(&[(*sym_alg).into(), (*aead_mode).into()]);
                write_s2k(&mut fields, s2k, version)?;
                fields.extend_from_slice(nonce);
            }
            Self::Cfb { sym_alg, s2k, iv } | Self::MalleableCfb { sym_alg, s2k, iv } => {
                fields.push((*sym_alg).into());
                write_s2k(&mut fields, s2k, version)?;
                fields.extend_from_slice(iv);
            }
        }
        if matches!(version, KeyVersion::V5 | KeyVersion::V6) {
            crate::util::write_u8_prefixed(w, &fields)
        } else {
            Ok(w.write_all(&fields)?)
        }
    }

    pub(crate) fn write_len(&self, version: KeyVersion) -> usize {
        let mut buf = Vec::new();
        self.write(&mut buf, version).map_or(0, |()| buf.len())
    }
}

/// An S2K specifier, length-prefixed in v6.
fn parse_s2k(r: &mut Reader, version: KeyVersion) -> Result<StringToKey> {
    if version == KeyVersion::V6 {
        StringToKey::parse_v6(r)
    } else {
        StringToKey::parse(r)
    }
}

fn write_s2k(out: &mut Vec<u8>, s2k: &StringToKey, version: KeyVersion) -> Result<()> {
    if version == KeyVersion::V6 {
        out.push(crate::util::u8_len(s2k.write_len())?);
    }
    s2k.to_writer(out)
}
