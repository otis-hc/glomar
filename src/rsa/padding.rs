//! EMSA-PKCS1-v1_5 (RFC 8017 §9.2) and EMSA-PSS (§9.1) with MGF1 (§B.2.1)
//! over the message digest and, by default, a salt as long as the digest, as
//! `ring` and `aws-lc-rs` use them.

use super::MAX_LEN;
use crate::digest::{self, Algorithm, Context};
use crate::error::Unspecified;
use crate::rand::SecureRandom;
use core::fmt;

/// An RSA signature encoding: a padding scheme and its digest. Sealed.
pub trait RsaEncoding: 'static + Sync + fmt::Debug + sealed::Sealed {
    /// The encoding itself, as in `aws-lc-rs`.
    fn encoding(&'static self) -> &'static RsaSignatureEncoding;
}

/// An RSA-PSS salt length. As in `aws-lc-rs`.
///
/// Verification accepts only the length signing used. FIPS 186-5 §5.4 allows
/// at most the digest length.
#[non_exhaustive]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum RsaPssSaltLength {
    /// The digest length. The default, and what `ring` uses.
    #[default]
    Digest,
    /// The longest the key allows: `emLen - hLen - 2` bytes, with
    /// `emLen = ceil((modBits - 1) / 8)` (RFC 8017 §9.1.1).
    Max,
    /// This many bytes. Signing and verification fail if the key is too
    /// short for it.
    Custom(u16),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scheme {
    /// With the `DigestInfo` up to the digest (RFC 8017 §9.2, note 1).
    Pkcs1(&'static [u8]),
    Pss,
}

/// A padding scheme and digest for RSA signatures.
#[derive(PartialEq, Eq)]
pub struct RsaSignatureEncoding {
    digest: &'static Algorithm,
    scheme: Scheme,
    salt: RsaPssSaltLength,
    name: &'static str,
}

impl fmt::Debug for RsaSignatureEncoding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name)?;
        if self.salt != RsaPssSaltLength::Digest {
            write!(f, " with RSA-PSS salt length {:?}", self.salt)?;
        }
        Ok(())
    }
}

impl RsaEncoding for RsaSignatureEncoding {
    fn encoding(&'static self) -> &'static RsaSignatureEncoding {
        self
    }
}

impl sealed::Sealed for RsaSignatureEncoding {}

macro_rules! encodings {
    ($($(#[$doc:meta])* $vis:vis $name:ident: $digest:ident, $scheme:expr;)+) => {$(
        $(#[$doc])*
        $vis const $name: RsaSignatureEncoding = RsaSignatureEncoding {
            digest: &digest::$digest,
            scheme: $scheme,
            salt: RsaPssSaltLength::Digest,
            name: stringify!($name),
        };
    )+};
}

encodings! {
    pub(super) RSA_PKCS1_SHA1: SHA1_FOR_LEGACY_USE_ONLY, Scheme::Pkcs1(&[
        0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14,
    ]);
    // RFC 8017 §9.2 note 1 and RFC 4880 §5.2.2; for old OpenPGP signatures.
    pub(super) RSA_PKCS1_MD5: MD5_FOR_LEGACY_USE_ONLY, Scheme::Pkcs1(&[
        0x30, 0x20, 0x30, 0x0c, 0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x05, 0x05,
        0x00, 0x04, 0x10,
    ]);
    pub(super) RSA_PKCS1_RIPEMD160: RIPEMD160, Scheme::Pkcs1(&[
        0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x24, 0x03, 0x02, 0x01, 0x05, 0x00, 0x04, 0x14,
    ]);
    /// PKCS#1 v1.5 padding with SHA-256.
    pub RSA_PKCS1_SHA256: SHA256, Scheme::Pkcs1(&[
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x05, 0x00, 0x04, 0x20,
    ]);
    /// PKCS#1 v1.5 padding with SHA-384.
    pub RSA_PKCS1_SHA384: SHA384, Scheme::Pkcs1(&[
        0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02,
        0x05, 0x00, 0x04, 0x30,
    ]);
    /// PKCS#1 v1.5 padding with SHA-512.
    pub RSA_PKCS1_SHA512: SHA512, Scheme::Pkcs1(&[
        0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03,
        0x05, 0x00, 0x04, 0x40,
    ]);
    /// PKCS#1 v1.5 padding with SHA-224. Not in `ring` or `aws-lc-rs`.
    pub RSA_PKCS1_SHA224: SHA224, Scheme::Pkcs1(&[
        0x30, 0x2d, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x04,
        0x05, 0x00, 0x04, 0x1c,
    ]);
    /// PKCS#1 v1.5 padding with SHA3-256. Not in `ring` or `aws-lc-rs`.
    pub RSA_PKCS1_SHA3_256: SHA3_256, Scheme::Pkcs1(&[
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x08,
        0x05, 0x00, 0x04, 0x20,
    ]);
    /// PKCS#1 v1.5 padding with SHA3-512. Not in `ring` or `aws-lc-rs`.
    pub RSA_PKCS1_SHA3_512: SHA3_512, Scheme::Pkcs1(&[
        0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0a,
        0x05, 0x00, 0x04, 0x40,
    ]);
    /// PKCS#1 v1.5 padding around the bare digest, with no `DigestInfo`
    /// (Java's `NONEwithRSA` over the digest), as I2P signs su3 files.
    /// Verification only.
    pub(super) RSA_PKCS1_SHA1_RAW_DIGEST: SHA1_FOR_LEGACY_USE_ONLY, Scheme::Pkcs1(&[]);
    pub(super) RSA_PKCS1_SHA256_RAW_DIGEST: SHA256, Scheme::Pkcs1(&[]);
    pub(super) RSA_PKCS1_SHA384_RAW_DIGEST: SHA384, Scheme::Pkcs1(&[]);
    pub(super) RSA_PKCS1_SHA512_RAW_DIGEST: SHA512, Scheme::Pkcs1(&[]);
    /// PSS padding with SHA-256, MGF1 with SHA-256 and a 32-byte salt.
    pub RSA_PSS_SHA256: SHA256, Scheme::Pss;
    /// PSS padding with SHA-384, MGF1 with SHA-384 and a 48-byte salt.
    pub RSA_PSS_SHA384: SHA384, Scheme::Pss;
    /// PSS padding with SHA-512, MGF1 with SHA-512 and a 64-byte salt.
    pub RSA_PSS_SHA512: SHA512, Scheme::Pss;
}

impl RsaSignatureEncoding {
    /// This encoding with a PSS salt of `salt_len`; PKCS#1 v1.5 ignores it.
    /// As in `aws-lc-rs`.
    ///
    /// Signing takes a `&'static` encoding, so build it in a constant:
    ///
    /// ```
    /// use glomar::signature::{self, RsaPssSaltLength};
    ///
    /// const SIGNING_ALG: signature::RsaSignatureEncoding =
    ///     signature::RSA_PSS_SHA256.with_pss_salt_length(RsaPssSaltLength::Custom(20));
    /// let _: &'static dyn signature::RsaEncoding = &SIGNING_ALG;
    /// ```
    #[must_use]
    pub const fn with_pss_salt_length(mut self, salt_len: RsaPssSaltLength) -> Self {
        self.salt = salt_len;
        self
    }

    pub(super) const fn salt(&self) -> RsaPssSaltLength {
        self.salt
    }

    pub(super) const fn digest(&self) -> &'static Algorithm {
        self.digest
    }

    /// The encoded message for `hash`, as `em.len()` bytes, the length of
    /// the `bits`-bit modulus. The PSS salt comes from `rng`.
    pub(super) fn encode(
        &self,
        hash: &[u8],
        em: &mut [u8],
        bits: usize,
        rng: &dyn SecureRandom,
    ) -> Result<(), Unspecified> {
        match self.scheme {
            Scheme::Pkcs1(prefix) => pkcs1(prefix, hash, em),
            Scheme::Pss => self.pss_encode(hash, em, bits, rng),
        }
        .ok_or(Unspecified)
    }

    /// Whether `em`, as long as the `bits`-bit modulus, encodes `hash`.
    /// Variable time: every input is public.
    pub(super) fn verify(&self, hash: &[u8], em: &[u8], bits: usize) -> bool {
        match self.scheme {
            Scheme::Pkcs1(prefix) => {
                let mut expected = [0; MAX_LEN];
                expected.get_mut(..em.len()).is_some_and(|expected| {
                    pkcs1(prefix, hash, expected).is_some() && expected == em
                })
            }
            Scheme::Pss => self.pss_verify(hash, em, bits).is_some(),
        }
    }

    /// EMSA-PSS-ENCODE (§9.1.1) with `emBits = bits - 1`.
    fn pss_encode(
        &self,
        hash: &[u8],
        em: &mut [u8],
        bits: usize,
        rng: &dyn SecureRandom,
    ) -> Option<()> {
        let layout = Pss::new(self.digest, bits, self.salt)?;
        let em = layout.strip_mut(em)?;
        let (db, tail) = em.split_at_mut_checked(layout.db_len)?;
        let (ps, salt) = db.split_at_mut_checked(layout.ps_len)?;
        let (one, salt) = salt.split_first_mut()?;
        rng.fill(salt).ok()?;
        let h = pss_hash(self.digest, hash, salt);
        ps.fill(0);
        *one = 1;
        mgf1(self.digest, h.as_ref(), db);
        *db.first_mut()? &= layout.top_mask;
        let (h_out, trailer) = tail.split_at_mut_checked(h.as_ref().len())?;
        h_out.iter_mut().zip(h.as_ref()).for_each(|(o, &b)| *o = b);
        *trailer.first_mut()? = 0xbc;
        Some(())
    }

    /// EMSA-PSS-VERIFY (§9.1.2) with `emBits = bits - 1`.
    fn pss_verify(&self, hash: &[u8], em: &[u8], bits: usize) -> Option<()> {
        let layout = Pss::new(self.digest, bits, self.salt)?;
        let em = layout.strip(em)?;
        let (masked_db, tail) = em.split_at_checked(layout.db_len)?;
        let (h, trailer) = tail.split_at_checked(self.digest.output_len())?;
        if trailer != [0xbc] || masked_db.first()? & !layout.top_mask != 0 {
            return None;
        }
        let mut db = [0; MAX_LEN];
        let db = db.get_mut(..masked_db.len())?;
        db.iter_mut().zip(masked_db).for_each(|(o, &b)| *o = b);
        mgf1(self.digest, h, db);
        *db.first_mut()? &= layout.top_mask;
        let (ps, salt) = db.split_at_checked(layout.ps_len)?;
        let (&one, salt) = salt.split_first()?;
        let valid = ps.iter().all(|&b| b == 0) && one == 1;
        (valid && pss_hash(self.digest, hash, salt).as_ref() == h).then_some(())
    }
}

/// EMSA-PKCS1-v1_5-ENCODE (§9.2): `00 01 ff..ff 00 || DigestInfo` into
/// `em`, with at least 8 bytes of `ff`.
fn pkcs1(prefix: &[u8], hash: &[u8], em: &mut [u8]) -> Option<()> {
    let t_len = prefix.len().checked_add(hash.len())?;
    let ps_len = em.len().checked_sub(t_len)?.checked_sub(3)?;
    if ps_len < 8 {
        return None;
    }
    let (head, rest) = em.split_at_mut_checked(2)?;
    head.iter_mut().zip([0, 1]).for_each(|(o, b)| *o = b);
    let (ps, rest) = rest.split_at_mut_checked(ps_len)?;
    ps.fill(0xff);
    let (zero, t) = rest.split_first_mut()?;
    *zero = 0;
    let digest_info = prefix.iter().chain(hash);
    t.iter_mut().zip(digest_info).for_each(|(o, &b)| *o = b);
    Some(())
}

/// The lengths of a PSS encoding for a modulus of `bits` bits.
struct Pss {
    em_len: usize,
    db_len: usize,
    ps_len: usize,
    /// Clears the bits of `em` above `emBits`.
    top_mask: u8,
}

impl Pss {
    fn new(digest: &Algorithm, bits: usize, salt: RsaPssSaltLength) -> Option<Self> {
        let em_bits = bits.checked_sub(1)?;
        let em_len = em_bits.checked_add(7)? >> 3;
        let h_len = digest.output_len();
        let db_len = em_len.checked_sub(h_len)?.checked_sub(1)?;
        let s_len = match salt {
            RsaPssSaltLength::Digest => h_len,
            RsaPssSaltLength::Max => db_len.checked_sub(1)?,
            RsaPssSaltLength::Custom(len) => usize::from(len),
        };
        // §9.1.1 step 3: `emLen >= hLen + sLen + 2`.
        let ps_len = db_len.checked_sub(s_len)?.checked_sub(1)?;
        let unused = (em_len << 3).checked_sub(em_bits)?;
        Some(Self {
            em_len,
            db_len,
            ps_len,
            top_mask: 0xff >> (unused & 7),
        })
    }

    /// `em` without the leading zero byte it has when `emBits` is a multiple
    /// of 8 (then `emLen` is one byte shorter than the modulus).
    fn strip<'a>(&self, em: &'a [u8]) -> Option<&'a [u8]> {
        let em = match em.len().checked_sub(self.em_len)? {
            0 => em,
            1 => em.strip_prefix(&[0])?,
            _ => return None,
        };
        Some(em)
    }

    fn strip_mut<'a>(&self, em: &'a mut [u8]) -> Option<&'a mut [u8]> {
        match em.len().checked_sub(self.em_len)? {
            0 => Some(em),
            1 => em.split_first_mut().map(|(zero, rest)| {
                *zero = 0;
                rest
            }),
            _ => None,
        }
    }
}

/// `H(00 00 00 00 00 00 00 00 || mHash || salt)`, §9.1.1 steps 5 and 6.
fn pss_hash(algorithm: &'static Algorithm, hash: &[u8], salt: &[u8]) -> digest::Digest {
    let mut ctx = Context::new(algorithm);
    ctx.update(&[0; 8]);
    ctx.update(hash);
    ctx.update(salt);
    ctx.finish()
}

/// XORs MGF1(`seed`) into `out`.
pub(super) fn mgf1(algorithm: &'static Algorithm, seed: &[u8], out: &mut [u8]) {
    let mut rest = out;
    let mut counter = 0u32;
    while !rest.is_empty() {
        let mut ctx = Context::new(algorithm);
        ctx.update(seed);
        ctx.update(&counter.to_be_bytes());
        let mask = ctx.finish();
        let current = core::mem::take(&mut rest);
        let (chunk, tail) = current.split_at_mut(mask.as_ref().len().min(current.len()));
        chunk
            .iter_mut()
            .zip(mask.as_ref())
            .for_each(|(o, &m)| *o ^= m);
        rest = tail;
        counter = counter.wrapping_add(1);
    }
}

pub(super) mod sealed {
    pub trait Sealed {}
}
