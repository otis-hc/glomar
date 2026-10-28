//! X-Wing (draft-connolly-cfrg-xwing-kem-11): ML-KEM-768 and X25519,
//! combined with SHA3-256. Function names follow the draft's §5.

use super::ml_kem::{self, MlKem};
use super::scheme::{Decapsulate, Encapsulate, Kem};
use crate::curve25519::{x25519, x25519_base};
use crate::der::Writer;
use crate::error::{KeyRejected, Unspecified};
use crate::keccak::sponge::{sha3_256, shake256_into};
use crate::mlkem::ParameterSet;
use crate::platform::zeroize::Zeroize;

const ML_KEM: MlKem = MlKem(ParameterSet::MlKem768);

/// `sk`, which is also the serialized decapsulation key.
const SEED_LEN: usize = 32;
/// `pk_M || pk_X`.
const EK_LEN: usize = 1216;
/// `ct_M || ct_X`.
const CT_LEN: usize = 1120;
/// `eseed`: ML-KEM's `m`, then `ek_X`.
const ESEED_LEN: usize = 64;

/// `XWingLabel`: `"\./" || "/^\"`.
const LABEL: [u8; 6] = *b"\\.//^\\";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct XWing;

impl Kem for XWing {
    type DecapsulationKey = DecapsulationKey;
    type EncapsulationKey = EncapsulationKey;

    fn seed_len(self) -> usize {
        SEED_LEN
    }

    fn ek_len(self) -> usize {
        EK_LEN
    }

    fn ct_len(self) -> usize {
        CT_LEN
    }

    fn encapsulation_seed_len(self) -> usize {
        ESEED_LEN
    }

    /// `expandDecapsulationKey(sk)`, keeping the expansion: the draft
    /// allows caching it instead of redoing it on every decapsulation.
    fn keygen(self, sk: &[u8]) -> Result<DecapsulationKey, KeyRejected> {
        let mut expanded = [0; 96];
        shake256_into(&[sk], &mut expanded);
        let (d_z, sk_x) = expanded
            .split_at_checked(ml_kem::SEED_LEN)
            .unwrap_or_default();
        let sk_x: [u8; 32] = sk_x.first_chunk().copied().unwrap_or_default();
        let ml_kem = ML_KEM.keygen(d_z);
        expanded.zeroize();
        Ok(DecapsulationKey {
            sk: sk.first_chunk().copied().unwrap_or_default(),
            ml_kem: ml_kem?,
            sk_x,
            pk_x: x25519_base(&sk_x),
        })
    }

    /// `sk`: every 32-byte string is a key.
    fn decapsulation_key(self, sk: &[u8]) -> Result<DecapsulationKey, KeyRejected> {
        KeyRejected::check_len(sk.len(), SEED_LEN)?;
        self.keygen(sk)
    }

    /// `pk_M || pk_X`, with ML-KEM's checks on `pk_M`.
    fn encapsulation_key(self, pk: &[u8]) -> Result<EncapsulationKey, KeyRejected> {
        KeyRejected::check_len(pk.len(), EK_LEN)?;
        let (pk_m, pk_x) = pk.split_at_checked(ML_KEM.ek_len()).unwrap_or_default();
        Ok(EncapsulationKey {
            ml_kem: ML_KEM.encapsulation_key(pk_m)?,
            pk_x: pk_x.first_chunk().copied().unwrap_or_default(),
        })
    }
}

pub(super) struct DecapsulationKey {
    sk: [u8; SEED_LEN],
    ml_kem: ml_kem::DecapsulationKey,
    sk_x: [u8; 32],
    pk_x: [u8; 32],
}

impl Decapsulate for DecapsulationKey {
    type EncapsulationKey = EncapsulationKey;

    fn encode(&self, w: &mut Writer<'_>) {
        w.bytes(&self.sk);
    }

    fn seed(&self) -> Option<&[u8]> {
        Some(&self.sk)
    }

    fn encapsulation_key(&self) -> EncapsulationKey {
        EncapsulationKey {
            ml_kem: self.ml_kem.encapsulation_key(),
            pk_x: self.pk_x,
        }
    }

    /// `Decapsulate(ct, sk)`.
    fn decapsulate(&self, ct: &[u8]) -> Result<[u8; 32], Unspecified> {
        let (ct_m, ct_x) = ct.split_at_checked(ML_KEM.ct_len()).unwrap_or_default();
        let ct_x = ct_x.first_chunk().unwrap_or(&[0; 32]);
        let mut ss_m = self.ml_kem.decapsulate(ct_m)?;
        let mut ss_x = x25519(&self.sk_x, ct_x);
        Ok(combiner(&mut ss_m, &mut ss_x, ct_x, &self.pk_x))
    }
}

impl Drop for DecapsulationKey {
    fn drop(&mut self) {
        self.sk.zeroize();
        self.sk_x.zeroize();
    }
}

#[derive(Clone)]
pub(super) struct EncapsulationKey {
    ml_kem: ml_kem::EncapsulationKey,
    pk_x: [u8; 32],
}

impl Encapsulate for EncapsulationKey {
    /// `pk_M || pk_X`.
    fn encode(&self, w: &mut Writer<'_>) {
        self.ml_kem.encode(w);
        w.bytes(&self.pk_x);
    }

    /// `EncapsulateDerand(pk, eseed)`.
    fn encapsulate(&self, eseed: &[u8], ct: &mut [u8]) -> Result<[u8; 32], Unspecified> {
        let (m, ek_x) = eseed.split_at_checked(32).unwrap_or_default();
        let ek_x = ek_x.first_chunk().unwrap_or(&[0; 32]);
        let (ct_m, ct_x_out) = ct.split_at_mut_checked(ML_KEM.ct_len()).unwrap_or_default();
        let mut ss_m = self.ml_kem.encapsulate(m, ct_m)?;
        let ct_x = x25519_base(ek_x);
        ct_x_out.iter_mut().zip(&ct_x).for_each(|(o, &b)| *o = b);
        let mut ss_x = x25519(ek_x, &self.pk_x);
        Ok(combiner(&mut ss_m, &mut ss_x, &ct_x, &self.pk_x))
    }
}

/// `Combiner(ss_M, ss_X, ct_X, pk_X)`. Wipes `ss_m` and `ss_x`.
///
/// No all-zero check on `ss_X`: the draft has none, as ML-KEM's secret is
/// hashed in too.
fn combiner(
    ss_m: &mut [u8; 32],
    ss_x: &mut [u8; 32],
    ct_x: &[u8; 32],
    pk_x: &[u8; 32],
) -> [u8; 32] {
    let ss = sha3_256(&[&ss_m[..], &ss_x[..], ct_x, pk_x, &LABEL]);
    ss_m.zeroize();
    ss_x.zeroize();
    ss
}
