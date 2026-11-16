//! HQC-1, HQC-3 and HQC-5, over `crate::hqc`.
//!
//! The decapsulation key is the specification's: the 32-byte `seed_kem`,
//! from which key generation is rerun when it is loaded. Encapsulation's
//! randomness is `m || salt`, in the order the reference draws them.

use super::scheme::{Decapsulate, Encapsulate, Kem, Lengths};
use crate::der::Writer;
use crate::error::{KeyRejected, Unspecified};
use crate::hqc::{self, MAX_EK_LEN, ParameterSet, SALT_LEN, SEED_LEN, Secret};
use crate::platform::array::copy;
use crate::platform::dit::Guard;
use crate::platform::zeroize::Zeroizing;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Hqc(pub(super) ParameterSet);

impl Hqc {
    pub(super) const fn lengths(self) -> Lengths {
        let params = self.0.params();
        Lengths {
            seed: SEED_LEN,
            ek: params.ek_len(),
            ct: params.ct_len(),
            encapsulation_seed: params.k().wrapping_add(SALT_LEN),
        }
    }
}

impl Kem for Hqc {
    type DecapsulationKey = DecapsulationKey;
    type EncapsulationKey = EncapsulationKey;

    fn empty_key(self) -> DecapsulationKey {
        DecapsulationKey {
            seed: Zeroizing([0; SEED_LEN]),
            secret: Zeroizing(Secret::EMPTY),
            ek: EncapsulationKey {
                set: self.0,
                ek: [0; MAX_EK_LEN],
                ek_hash: [0; 32],
            },
        }
    }

    fn keygen(self, seed: &[u8], key: &mut DecapsulationKey, _: &Guard) -> Result<(), KeyRejected> {
        let seed: &[u8; SEED_LEN] = seed.try_into().map_err(|_| KeyRejected::too_small())?;
        let params = self.0.params();
        let ek = key
            .ek
            .ek
            .get_mut(..params.ek_len())
            .ok_or_else(KeyRejected::too_small)?;
        params.keygen(seed, ek, &mut key.secret);
        key.ek.ek_hash = hqc::hash_ek(ek);
        *key.seed = *seed;
        Ok(())
    }

    /// `seed_kem`, the specification's decapsulation key.
    fn decapsulation_key(
        self,
        bytes: &[u8],
        key: &mut DecapsulationKey,
        guard: &Guard,
    ) -> Result<(), KeyRejected> {
        KeyRejected::check_len(bytes.len(), SEED_LEN)?;
        self.keygen(bytes, key, guard)
    }

    /// `seed_ek || s`, with `s`'s bits past `n` clear.
    fn encapsulation_key(self, bytes: &[u8]) -> Result<EncapsulationKey, KeyRejected> {
        let params = self.0.params();
        KeyRejected::check_len(bytes.len(), params.ek_len())?;
        if !params.check_ek(bytes) {
            return Err(KeyRejected::invalid_encoding());
        }
        let mut ek = [0; MAX_EK_LEN];
        copy(&mut ek, bytes);
        Ok(EncapsulationKey {
            set: self.0,
            ek,
            ek_hash: hqc::hash_ek(bytes),
        })
    }
}

pub(super) struct DecapsulationKey {
    seed: Zeroizing<[u8; SEED_LEN]>,
    secret: Zeroizing<Secret>,
    ek: EncapsulationKey,
}

impl Decapsulate for DecapsulationKey {
    type EncapsulationKey = EncapsulationKey;

    fn encode(&self, w: &mut Writer<'_>) {
        w.bytes(&*self.seed);
    }

    fn seed(&self) -> Option<&[u8]> {
        Some(&*self.seed)
    }

    fn encapsulation_key(&self) -> EncapsulationKey {
        self.ek.clone()
    }

    fn decapsulate(&self, ct: &[u8], _: &Guard) -> Result<[u8; 32], Unspecified> {
        let params = self.ek.set.params();
        Ok(params.decaps(self.ek.ek(), &self.ek.ek_hash, &self.secret, ct))
    }
}

#[derive(Clone)]
pub(super) struct EncapsulationKey {
    set: ParameterSet,
    ek: [u8; MAX_EK_LEN],
    /// `H(ek)`.
    ek_hash: [u8; 32],
}

impl EncapsulationKey {
    fn ek(&self) -> &[u8] {
        self.ek
            .get(..self.set.params().ek_len())
            .unwrap_or_default()
    }
}

impl Encapsulate for EncapsulationKey {
    fn encode(&self, w: &mut Writer<'_>) {
        w.bytes(self.ek());
    }

    fn encapsulate(&self, seed: &[u8], ct: &mut [u8], _: &Guard) -> Result<[u8; 32], Unspecified> {
        let params = self.set.params();
        let (m, salt) = seed.split_at_checked(params.k()).ok_or(Unspecified)?;
        Ok(params.encaps(self.ek(), &self.ek_hash, m, salt, ct))
    }
}
