//! HPKE's labeled KDF calls, key schedule and exporter
//! (draft-ietf-hpke-hpke-05 §4.4, §5.1, §5.3): two-stage for HKDF, as in
//! RFC 9180, and single-stage for the SHA-3 KDFs of draft-ietf-hpke-pq-05 §5.

use super::{Bytes, Context, Kdf, MAX_NH, Psk, Suite};
use crate::aead;
use crate::digest::{SHAKE128, SHAKE256, XofAlgorithm, XofContext};
use crate::error::Unspecified;
use crate::hkdf::{self, KeyType as _};
use crate::hmac;
use crate::platform::zeroize::Zeroize;

const MODE_BASE: u8 = 0x00;
const MODE_PSK: u8 = 0x01;

/// `TurboSHAKE`'s domain byte in HPKE: `D = 0x1f`.
const TURBOSHAKE_DOMAIN: u8 = 0x1f;

/// `Nk + Nn + Nh`, at most.
const MAX_SECRET_LEN: usize = 32 + aead::NONCE_LEN + MAX_NH;

enum Stages {
    Two(hkdf::Algorithm),
    One(Xof),
}

/// A one-stage KDF: `Derive(ikm, L)` is the XOF's first `L` bytes.
struct Xof {
    algorithm: &'static XofAlgorithm,
    turbo: bool,
    /// `Nh`.
    nh: usize,
}

impl Kdf {
    /// The IANA HPKE KDF identifier.
    #[must_use]
    pub const fn id(self) -> u16 {
        match self {
            Self::HkdfSha256 => 0x0001,
            Self::HkdfSha384 => 0x0002,
            Self::HkdfSha512 => 0x0003,
            Self::Shake128 => 0x0010,
            Self::Shake256 => 0x0011,
            Self::TurboShake128 => 0x0012,
            Self::TurboShake256 => 0x0013,
        }
    }

    const fn stages(self) -> Stages {
        let (algorithm, turbo, nh) = match self {
            Self::HkdfSha256 => return Stages::Two(hkdf::HKDF_SHA256),
            Self::HkdfSha384 => return Stages::Two(hkdf::HKDF_SHA384),
            Self::HkdfSha512 => return Stages::Two(hkdf::HKDF_SHA512),
            Self::Shake128 => (&SHAKE128, false, 32),
            Self::Shake256 => (&SHAKE256, false, 64),
            Self::TurboShake128 => (&SHAKE128, true, 32),
            Self::TurboShake256 => (&SHAKE256, true, 64),
        };
        Stages::One(Xof {
            algorithm,
            turbo,
            nh,
        })
    }
}

/// `KeySchedule<ROLE>`: the context for the KEM's shared secret and `info`.
pub(super) fn key_schedule(
    suite: Suite,
    shared_secret: &[u8],
    info: &[u8],
    psk: Option<Psk<'_>>,
) -> Result<Context, Unspecified> {
    let suite_id = suite.suite_id();
    let (mode, psk, psk_id) = psk.map_or((MODE_BASE, &[][..], &[][..]), |psk| {
        (MODE_PSK, psk.key, psk.id)
    });
    let algorithm = suite.aead.algorithm();
    let nk = algorithm.map_or(0, aead::Algorithm::key_len);
    let nn = algorithm.map_or(0, |_| aead::NONCE_LEN);
    let nh = match suite.kdf.stages() {
        Stages::Two(hkdf) => hkdf.len(),
        Stages::One(ref xof) => xof.nh,
    };
    let mut secret = Bytes::<MAX_SECRET_LEN>::zeroed(nk.saturating_add(nn).saturating_add(nh))?;
    match suite.kdf.stages() {
        Stages::Two(hkdf) => {
            // `CombineSecrets_TwoStage`.
            let psk_id_hash = labeled_extract(hkdf, &[], &suite_id, b"psk_id_hash", psk_id);
            let info_hash = labeled_extract(hkdf, &[], &suite_id, b"info_hash", info);
            let context = [&[mode][..], psk_id_hash.as_ref(), info_hash.as_ref()];
            let prk = into_prk(
                hkdf,
                labeled_extract(hkdf, shared_secret, &suite_id, b"secret", psk),
            );
            let (key, rest) = secret
                .as_mut()
                .split_at_mut_checked(nk)
                .ok_or(Unspecified)?;
            let (base_nonce, exporter_secret) = rest.split_at_mut_checked(nn).ok_or(Unspecified)?;
            labeled_expand(&prk, &suite_id, b"key", context, key)?;
            labeled_expand(&prk, &suite_id, b"base_nonce", context, base_nonce)?;
            labeled_expand(&prk, &suite_id, b"exp", context, exporter_secret)?;
        }
        Stages::One(xof) => {
            // `CombineSecrets_OneStage`: `secret` is `key || base_nonce ||
            // exporter_secret`.
            let (psk_len, secret_len) = (length_prefix(psk)?, length_prefix(shared_secret)?);
            let (psk_id_len, info_len) = (length_prefix(psk_id)?, length_prefix(info)?);
            labeled_derive(
                &xof,
                &suite_id,
                &[&psk_len, psk, &secret_len, shared_secret],
                b"secret",
                &[&[mode], &psk_id_len, psk_id, &info_len, info],
                secret.as_mut(),
            )?;
        }
    }

    let (key, rest) = secret.as_ref().split_at_checked(nk).ok_or(Unspecified)?;
    let (base_nonce, exporter_secret) = rest.split_at_checked(nn).ok_or(Unspecified)?;
    let key = match algorithm {
        Some(algorithm) => Some(aead::LessSafeKey::new(aead::UnboundKey::new(
            algorithm, key,
        )?)),
        None => None,
    };
    let mut nonce = [0; aead::NONCE_LEN];
    nonce
        .get_mut(..nn)
        .ok_or(Unspecified)?
        .copy_from_slice(base_nonce);
    Ok(Context {
        suite,
        key,
        base_nonce: nonce,
        seq: 0,
        exporter_secret: Bytes::from_slice(exporter_secret)?,
    })
}

/// `Context.Export(exporter_context, L)`, `L` being `out.len()`.
pub(super) fn export(
    suite: Suite,
    exporter_secret: &[u8],
    exporter_context: &[u8],
    out: &mut [u8],
) -> Result<(), Unspecified> {
    let suite_id = suite.suite_id();
    match suite.kdf.stages() {
        Stages::Two(hkdf) => labeled_expand(
            &hkdf::Prk::new_less_safe(hkdf, exporter_secret),
            &suite_id,
            b"sec",
            [exporter_context, &[], &[]],
            out,
        ),
        Stages::One(xof) => labeled_derive(
            &xof,
            &suite_id,
            &[exporter_secret],
            b"sec",
            &[exporter_context],
            out,
        ),
    }
}

/// `LabeledDerive(ikm, label, context, L)` into `out`, `L` bytes; `ikm` and
/// `context` are concatenations of their parts.
fn labeled_derive(
    xof: &Xof,
    suite_id: &[u8],
    ikm: &[&[u8]],
    label: &[u8],
    context: &[&[u8]],
    out: &mut [u8],
) -> Result<(), Unspecified> {
    let mut derive = if xof.turbo {
        XofContext::new_turboshake(xof.algorithm, TURBOSHAKE_DOMAIN)?
    } else {
        XofContext::new(xof.algorithm)
    };
    let len = u16::try_from(out.len())?.to_be_bytes();
    let label_len = length_prefix(label)?;
    let middle: [&[u8]; 5] = [b"HPKE-v1", suite_id, &label_len, label, &len];
    for part in ikm.iter().chain(&middle).chain(context) {
        derive.update(part);
    }
    derive.finish().squeeze(out);
    Ok(())
}

/// `I2OSP(len(x), 2)`: one-stage inputs are at most 65535 bytes.
fn length_prefix(x: &[u8]) -> Result<[u8; 2], Unspecified> {
    Ok(u16::try_from(x.len())?.to_be_bytes())
}

/// `LabeledExtract(salt, label, ikm)` (RFC 9180 §4).
pub(super) fn labeled_extract(
    hkdf: hkdf::Algorithm,
    salt: &[u8],
    suite_id: &[u8],
    label: &[u8],
    ikm: &[u8],
) -> hmac::Tag {
    let mut extract = hmac::Context::with_key(&hmac::Key::new(hkdf.hmac_algorithm(), salt));
    for part in [b"HPKE-v1", suite_id, label, ikm] {
        extract.update(part);
    }
    extract.sign()
}

/// An extracted secret as a PRK; the tag is wiped.
pub(super) fn into_prk(hkdf: hkdf::Algorithm, mut tag: hmac::Tag) -> hkdf::Prk {
    let prk = hkdf::Prk::new_less_safe(hkdf, tag.as_ref());
    tag.zeroize();
    prk
}

/// `LabeledExpand(prk, label, info, L)` into `out` (RFC 9180 §4); `info` is
/// the concatenation of its parts.
pub(super) fn labeled_expand(
    prk: &hkdf::Prk,
    suite_id: &[u8],
    label: &[u8],
    info: [&[u8]; 3],
    out: &mut [u8],
) -> Result<(), Unspecified> {
    struct Len(usize);
    impl hkdf::KeyType for Len {
        fn len(&self) -> usize {
            self.0
        }
    }

    let len = u16::try_from(out.len())?.to_be_bytes();
    let [info0, info1, info2] = info;
    let info = [&len[..], b"HPKE-v1", suite_id, label, info0, info1, info2];
    prk.expand(&info, Len(out.len()))?.fill(out)
}
