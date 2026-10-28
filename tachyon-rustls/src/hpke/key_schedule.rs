//! HPKE's labeled KDF calls and base-mode key schedule
//! (draft-ietf-hpke-hpke-05 §4.4, §5.1): two-stage for HKDF, as in RFC 9180,
//! and single-stage for the SHA-3 KDFs of draft-ietf-hpke-pq-05 §5.

use rustls::Error;
use tachyon_crypto::digest::{SHAKE128, SHAKE256, XofAlgorithm, XofContext};
use tachyon_crypto::hkdf;
use tachyon_crypto::hmac;
use zeroize::Zeroizing;

use super::Kdf;

const MODE_BASE: u8 = 0;

/// `TurboSHAKE`'s domain byte in HPKE: `D = 0x1f`.
const TURBOSHAKE_DOMAIN: u8 = 0x1f;

enum Stages {
    Two(&'static hkdf::Algorithm),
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
    pub(super) const fn id(self) -> u16 {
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
            Self::HkdfSha256 => return Stages::Two(&hkdf::HKDF_SHA256),
            Self::HkdfSha384 => return Stages::Two(&hkdf::HKDF_SHA384),
            Self::HkdfSha512 => return Stages::Two(&hkdf::HKDF_SHA512),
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

/// The base-mode key schedule: fills `key` and `base_nonce` from the KEM's
/// shared secret and `info`. `suite_id` is `"HPKE" || kem || kdf || aead`.
/// No exporter: rustls's HPKE API has none.
pub(super) fn key_schedule(
    kdf: Kdf,
    suite_id: &[u8],
    shared_secret: &[u8],
    info: &[u8],
    key: &mut [u8],
    base_nonce: &mut [u8],
) -> Result<(), Error> {
    match kdf.stages() {
        Stages::Two(hkdf) => {
            let no_salt = hmac::Key::new(hkdf.hmac_algorithm(), &[]);
            let psk_id_hash = hmac::sign(&no_salt, &labeled_ikm(suite_id, b"psk_id_hash", &[]));
            let info_hash = hmac::sign(&no_salt, &labeled_ikm(suite_id, b"info_hash", info));
            let context = [&[MODE_BASE][..], psk_id_hash.as_ref(), info_hash.as_ref()].concat();
            // `psk` is empty, as is the salt.
            let secret = hkdf::Salt::new(*hkdf, shared_secret).extract(&labeled_ikm(
                suite_id,
                b"secret",
                &[],
            ));
            labeled_expand(&secret, suite_id, b"key", &context, key)?;
            labeled_expand(&secret, suite_id, b"base_nonce", &context, base_nonce)
        }
        Stages::One(xof) => {
            // `CombineSecrets_OneStage`, with `psk` and `psk_id` empty:
            // `secret` is `key || base_nonce || exporter_secret`, `Nh` long.
            let secrets =
                Zeroizing::new([&[0, 0], &length_prefix(shared_secret)?, shared_secret].concat());
            let context = [&[MODE_BASE, 0, 0][..], &length_prefix(info)?, info].concat();
            let len = key
                .len()
                .saturating_add(base_nonce.len())
                .saturating_add(xof.nh);
            let mut secret = Zeroizing::new(vec![0; len]);
            labeled_derive(&xof, suite_id, &secrets, b"secret", &context, &mut secret)?;
            let (key_bytes, rest) = secret.split_at_checked(key.len()).ok_or_else(invalid_key)?;
            key.copy_from_slice(key_bytes);
            base_nonce.copy_from_slice(rest.get(..base_nonce.len()).ok_or_else(invalid_key)?);
            Ok(())
        }
    }
}

/// `LabeledDerive(ikm, label, context, L)` into `out`, `L` bytes.
fn labeled_derive(
    xof: &Xof,
    suite_id: &[u8],
    ikm: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    let mut derive = if xof.turbo {
        XofContext::new_turboshake(xof.algorithm, TURBOSHAKE_DOMAIN).map_err(|_| invalid_key())?
    } else {
        XofContext::new(xof.algorithm)
    };
    let len = u16::try_from(out.len()).map_err(|_| invalid_key())?;
    for part in [
        ikm,
        b"HPKE-v1",
        suite_id,
        &length_prefix(label)?,
        label,
        &len.to_be_bytes(),
        context,
    ] {
        derive.update(part);
    }
    derive.finish().squeeze(out);
    Ok(())
}

/// `I2OSP(len(x), 2)`: one-stage inputs are at most 65535 bytes.
fn length_prefix(x: &[u8]) -> Result<[u8; 2], Error> {
    u16::try_from(x.len())
        .map(u16::to_be_bytes)
        .map_err(|_| Error::General("HPKE input longer than 65535 bytes".into()))
}

/// `LabeledExtract`'s input keying material (RFC 9180 section 4).
pub(super) fn labeled_ikm(suite_id: &[u8], label: &[u8], ikm: &[u8]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new([&b"HPKE-v1"[..], suite_id, label, ikm].concat())
}

/// `LabeledExpand` into `out` (RFC 9180 section 4).
pub(super) fn labeled_expand(
    prk: &hkdf::Prk,
    suite_id: &[u8],
    label: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    struct Len(usize);
    impl hkdf::KeyType for Len {
        fn len(&self) -> usize {
            self.0
        }
    }

    let len = u16::try_from(out.len()).map_err(|_| invalid_key())?;
    let info = [&len.to_be_bytes()[..], b"HPKE-v1", suite_id, label, info];
    prk.expand(&info, Len(out.len()))
        .and_then(|okm| okm.fill(out))
        .map_err(|_| invalid_key())
}

pub(super) fn invalid_key() -> Error {
    Error::General("invalid HPKE key".into())
}
