//! ML-KEM (FIPS 203), over `crate::mlkem`.

use super::scheme::{Decapsulate, Encapsulate, Kem, Lengths};
use crate::der::Writer;
use crate::error::{KeyRejected, Unspecified};
use crate::mlkem::{MAX_DK_LEN, MAX_EK_LEN, ParameterSet, PublicKey};
use crate::platform::array::copy;
use crate::platform::dit::Guard;
use crate::platform::zeroize::Zeroizing;

/// `d || z`.
pub(super) const SEED_LEN: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct MlKem(pub(super) ParameterSet);

impl MlKem {
    /// The encapsulation randomness is `m`.
    pub(super) const fn lengths(self) -> Lengths {
        Lengths {
            seed: SEED_LEN,
            ek: self.0.ek_len(),
            ct: self.0.ct_len(),
            encapsulation_seed: 32,
        }
    }
}

impl Kem for MlKem {
    type DecapsulationKey = DecapsulationKey;
    type EncapsulationKey = EncapsulationKey;

    fn empty_key(self) -> DecapsulationKey {
        DecapsulationKey {
            set: self.0,
            dk: Zeroizing([0; MAX_DK_LEN]),
            public: PublicKey::new(),
            seed: Zeroizing(None),
        }
    }

    /// `ML-KEM.KeyGen_internal(d, z)` (Algorithm 16).
    fn keygen(
        self,
        seed: &[u8],
        key: &mut DecapsulationKey,
        dit: &Guard,
    ) -> Result<(), KeyRejected> {
        KeyRejected::check_len(seed.len(), SEED_LEN)?;
        let (Some(d), Some(z)) = (seed.first_chunk(), seed.last_chunk()) else {
            return Err(KeyRejected::too_small());
        };
        let dk = key
            .dk
            .get_mut(..self.0.dk_len())
            .ok_or_else(KeyRejected::too_small)?;
        self.0.keygen(d, z, dk, &mut key.public, dit);
        key.seed = Zeroizing(seed.first_chunk().copied());
        Ok(())
    }

    /// `dk`, with §7.3's hash check (`aws-lc-rs` checks the length only).
    fn decapsulation_key(
        self,
        bytes: &[u8],
        key: &mut DecapsulationKey,
        dit: &Guard,
    ) -> Result<(), KeyRejected> {
        KeyRejected::check_len(bytes.len(), self.0.dk_len())?;
        if !self.0.check_dk(bytes, dit) {
            return Err(KeyRejected::inconsistent_components());
        }
        let ek = self.0.ek_and_hash(bytes).map_or(&[][..], |(ek, _)| ek);
        copy(&mut *key.dk, bytes);
        self.0.public_key(ek, &mut key.public);
        Ok(())
    }

    /// `ek`, with §7.2's modulus check.
    fn encapsulation_key(self, bytes: &[u8]) -> Result<EncapsulationKey, KeyRejected> {
        KeyRejected::check_len(bytes.len(), self.0.ek_len())?;
        if !self.0.check_ek(bytes) {
            return Err(KeyRejected::invalid_encoding());
        }
        let mut key = EncapsulationKey::new(self.0, bytes);
        self.0.public_key(bytes, &mut key.public);
        Ok(key)
    }
}

pub(super) struct DecapsulationKey {
    set: ParameterSet,
    dk: Zeroizing<[u8; MAX_DK_LEN]>,
    /// The `ek` inside `dk`, expanded.
    public: PublicKey,
    /// `None` when restored from `dk`, which lacks it.
    seed: Zeroizing<Option<[u8; SEED_LEN]>>,
}

impl DecapsulationKey {
    fn dk(&self) -> &[u8] {
        self.dk.get(..self.set.dk_len()).unwrap_or_default()
    }
}

impl Decapsulate for DecapsulationKey {
    type EncapsulationKey = EncapsulationKey;

    fn encode(&self, w: &mut Writer<'_>) {
        w.bytes(self.dk());
    }

    fn seed(&self) -> Option<&[u8]> {
        self.seed.as_ref().map(<[u8; SEED_LEN]>::as_slice)
    }

    fn encapsulation_key(&self) -> EncapsulationKey {
        let ek = self
            .set
            .ek_and_hash(self.dk())
            .map_or(&[][..], |(ek, _)| ek);
        let mut key = EncapsulationKey::new(self.set, ek);
        key.public.clone_from(&self.public);
        key
    }

    /// `ML-KEM.Decaps_internal(dk, c)` (Algorithm 18).
    fn decapsulate(&self, ct: &[u8], dit: &Guard) -> Result<[u8; 32], Unspecified> {
        self.set.decaps(self.dk(), &self.public, ct, dit)
    }
}

#[derive(Clone)]
pub(super) struct EncapsulationKey {
    set: ParameterSet,
    ek: [u8; MAX_EK_LEN],
    /// `ek` expanded.
    public: PublicKey,
}

impl EncapsulationKey {
    /// `ek`, with `public` still [`PublicKey::new`] to fill in place.
    fn new(set: ParameterSet, ek: &[u8]) -> Self {
        let mut key = Self {
            set,
            ek: [0; MAX_EK_LEN],
            public: PublicKey::new(),
        };
        copy(&mut key.ek, ek);
        key
    }
}

impl Encapsulate for EncapsulationKey {
    fn encode(&self, w: &mut Writer<'_>) {
        w.bytes(self.ek.get(..self.set.ek_len()).unwrap_or_default());
    }

    /// `ML-KEM.Encaps_internal(ek, m)` (Algorithm 17).
    fn encapsulate(&self, m: &[u8], ct: &mut [u8], dit: &Guard) -> Result<[u8; 32], Unspecified> {
        let m = m.first_chunk().ok_or(Unspecified)?;
        Ok(self.set.encaps(&self.public, m, ct, dit))
    }
}
