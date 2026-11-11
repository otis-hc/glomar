//! X-Wing (draft-connolly-cfrg-xwing-kem-11): ML-KEM-768 and X25519,
//! combined with SHA3-256. Function names follow the draft's §5.

use super::ml_kem::{self, MlKem};
use super::scheme::{Decapsulate, Encapsulate, Kem, Lengths};
use crate::curve25519::{x25519, x25519_base};
use crate::der::Writer;
use crate::error::{KeyRejected, Unspecified};
use crate::keccak::sponge::{sha3_256, shake256_into};
use crate::mlkem::ParameterSet;
use crate::platform::dit::Guard;
use crate::platform::zeroize::{Zeroize, Zeroizing};

const ML_KEM: MlKem = MlKem(ParameterSet::MlKem768);

/// The seed is `sk`, also the serialized decapsulation key; `ek` is `pk_M
/// || pk_X`, `ct` is `ct_M || ct_X`, and the encapsulation randomness is
/// `eseed`: ML-KEM's `m`, then `ek_X`.
pub(super) const LENGTHS: Lengths = Lengths {
    seed: 32,
    ek: 1216,
    ct: 1120,
    encapsulation_seed: 64,
};

/// `XWingLabel`: `"\./" || "/^\"`.
const LABEL: [u8; 6] = *b"\\.//^\\";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct XWing;

impl Kem for XWing {
    type DecapsulationKey = DecapsulationKey;
    type EncapsulationKey = EncapsulationKey;

    fn empty_key(self) -> DecapsulationKey {
        DecapsulationKey {
            sk: Zeroizing([0; LENGTHS.seed]),
            ml_kem: ML_KEM.empty_key(),
            sk_x: Zeroizing([0; 32]),
            pk_x: [0; 32],
        }
    }

    /// `expandDecapsulationKey(sk)`, keeping the expansion: the draft
    /// allows caching it instead of redoing it on every decapsulation.
    fn keygen(self, sk: &[u8], key: &mut DecapsulationKey, dit: &Guard) -> Result<(), KeyRejected> {
        key.sk = Zeroizing(*sk.first_chunk().ok_or_else(KeyRejected::too_small)?);
        let mut expanded = [0; 96];
        shake256_into(&[&*key.sk], &mut expanded);
        let (d_z, sk_x) = expanded
            .split_at_checked(ml_kem::SEED_LEN)
            .unwrap_or_default();
        key.sk_x = Zeroizing(sk_x.first_chunk().copied().unwrap_or_default());
        let ml_kem = ML_KEM.keygen(d_z, &mut key.ml_kem, dit);
        expanded.zeroize();
        ml_kem?;
        key.pk_x = x25519_base(&key.sk_x, dit);
        Ok(())
    }

    /// `sk`: every 32-byte string is a key.
    fn decapsulation_key(
        self,
        sk: &[u8],
        key: &mut DecapsulationKey,
        dit: &Guard,
    ) -> Result<(), KeyRejected> {
        KeyRejected::check_len(sk.len(), LENGTHS.seed)?;
        self.keygen(sk, key, dit)
    }

    /// `pk_M || pk_X`, with ML-KEM's checks on `pk_M`.
    fn encapsulation_key(self, pk: &[u8]) -> Result<EncapsulationKey, KeyRejected> {
        KeyRejected::check_len(pk.len(), LENGTHS.ek)?;
        let (pk_m, pk_x) = pk.split_at_checked(ML_KEM.lengths().ek).unwrap_or_default();
        Ok(EncapsulationKey {
            ml_kem: ML_KEM.encapsulation_key(pk_m)?,
            pk_x: pk_x.first_chunk().copied().unwrap_or_default(),
        })
    }
}

pub(super) struct DecapsulationKey {
    sk: Zeroizing<[u8; LENGTHS.seed]>,
    ml_kem: ml_kem::DecapsulationKey,
    sk_x: Zeroizing<[u8; 32]>,
    pk_x: [u8; 32],
}

impl Decapsulate for DecapsulationKey {
    type EncapsulationKey = EncapsulationKey;

    fn encode(&self, w: &mut Writer<'_>) {
        w.bytes(&*self.sk);
    }

    fn seed(&self) -> Option<&[u8]> {
        Some(&*self.sk)
    }

    fn encapsulation_key(&self) -> EncapsulationKey {
        EncapsulationKey {
            ml_kem: self.ml_kem.encapsulation_key(),
            pk_x: self.pk_x,
        }
    }

    /// `Decapsulate(ct, sk)`.
    fn decapsulate(&self, ct: &[u8], dit: &Guard) -> Result<[u8; 32], Unspecified> {
        let (ct_m, ct_x) = ct
            .split_at_checked(ML_KEM.lengths().ct)
            .ok_or(Unspecified)?;
        let ct_x = ct_x.first_chunk().ok_or(Unspecified)?;
        let mut ss_m = self.ml_kem.decapsulate(ct_m, dit)?;
        let mut ss_x = x25519(&self.sk_x, ct_x, dit);
        Ok(combiner(&mut ss_m, &mut ss_x, ct_x, &self.pk_x))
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
    fn encapsulate(
        &self,
        eseed: &[u8],
        ct: &mut [u8],
        dit: &Guard,
    ) -> Result<[u8; 32], Unspecified> {
        let (m, ek_x) = eseed.split_at_checked(32).ok_or(Unspecified)?;
        let ek_x = ek_x.first_chunk().ok_or(Unspecified)?;
        let (ct_m, ct_x_out) = ct
            .split_at_mut_checked(ML_KEM.lengths().ct)
            .ok_or(Unspecified)?;
        let mut ss_m = self.ml_kem.encapsulate(m, ct_m, dit)?;
        let ct_x = x25519_base(ek_x, dit);
        ct_x_out.iter_mut().zip(&ct_x).for_each(|(o, &b)| *o = b);
        let mut ss_x = x25519(ek_x, &self.pk_x, dit);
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
