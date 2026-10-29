//! ML-KEM (FIPS 203), over `crate::mlkem`.

use super::scheme::{Decapsulate, Encapsulate, Kem, Lengths};
use crate::der::Writer;
use crate::error::{KeyRejected, Unspecified};
use crate::mlkem::{MAX_DK_LEN, MAX_EK_LEN, ParameterSet, PublicKey};
use crate::platform::zeroize::Zeroize;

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

    /// `ML-KEM.KeyGen_internal(d, z)` (Algorithm 16).
    fn keygen(self, seed: &[u8]) -> Result<DecapsulationKey, KeyRejected> {
        let zero = [0; 32];
        let d = seed.first_chunk().unwrap_or(&zero);
        let z = seed
            .get(32..)
            .and_then(<[u8]>::first_chunk)
            .unwrap_or(&zero);
        let mut dk = [0; MAX_DK_LEN];
        let public = self
            .0
            .keygen(d, z, dk.get_mut(..self.0.dk_len()).unwrap_or_default());
        Ok(DecapsulationKey {
            set: self.0,
            dk,
            public,
            seed: seed.first_chunk().copied(),
        })
    }

    /// `dk`, with §7.3's hash check (`aws-lc-rs` checks the length only).
    fn decapsulation_key(self, bytes: &[u8]) -> Result<DecapsulationKey, KeyRejected> {
        KeyRejected::check_len(bytes.len(), self.0.dk_len())?;
        if !self.0.check_dk(bytes) {
            return Err(KeyRejected::inconsistent_components());
        }
        let ek = self.0.ek_and_hash(bytes).map_or(&[][..], |(ek, _)| ek);
        let mut dk = [0; MAX_DK_LEN];
        copy(&mut dk, bytes);
        Ok(DecapsulationKey {
            set: self.0,
            dk,
            public: self.0.public_key(ek),
            seed: None,
        })
    }

    /// `ek`, with §7.2's modulus check.
    fn encapsulation_key(self, bytes: &[u8]) -> Result<EncapsulationKey, KeyRejected> {
        KeyRejected::check_len(bytes.len(), self.0.ek_len())?;
        if !self.0.check_ek(bytes) {
            return Err(KeyRejected::invalid_encoding());
        }
        Ok(EncapsulationKey::new(
            self.0,
            bytes,
            self.0.public_key(bytes),
        ))
    }
}

pub(super) struct DecapsulationKey {
    set: ParameterSet,
    dk: [u8; MAX_DK_LEN],
    /// The `ek` inside `dk`, expanded.
    public: PublicKey,
    /// `None` when restored from `dk`, which lacks it.
    seed: Option<[u8; SEED_LEN]>,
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
        EncapsulationKey::new(self.set, ek, self.public.clone())
    }

    /// `ML-KEM.Decaps_internal(dk, c)` (Algorithm 18).
    fn decapsulate(&self, ct: &[u8]) -> Result<[u8; 32], Unspecified> {
        Ok(self.set.decaps(self.dk(), &self.public, ct))
    }
}

impl Drop for DecapsulationKey {
    fn drop(&mut self) {
        self.dk.zeroize();
        if let Some(seed) = &mut self.seed {
            seed.zeroize();
        }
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
    fn new(set: ParameterSet, ek: &[u8], public: PublicKey) -> Self {
        let mut bytes = [0; MAX_EK_LEN];
        copy(&mut bytes, ek);
        Self {
            set,
            ek: bytes,
            public,
        }
    }
}

impl Encapsulate for EncapsulationKey {
    fn encode(&self, w: &mut Writer<'_>) {
        w.bytes(self.ek.get(..self.set.ek_len()).unwrap_or_default());
    }

    /// `ML-KEM.Encaps_internal(ek, m)` (Algorithm 17).
    fn encapsulate(&self, m: &[u8], ct: &mut [u8]) -> Result<[u8; 32], Unspecified> {
        let m = m.first_chunk().unwrap_or(&[0; 32]);
        Ok(self.set.encaps(&self.public, m, ct))
    }
}

fn copy(out: &mut [u8], bytes: &[u8]) {
    out.iter_mut().zip(bytes).for_each(|(o, &b)| *o = b);
}
