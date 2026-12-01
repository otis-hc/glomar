//! `FrodoKEM` and `eFrodoKEM`, over `crate::frodo`.
//!
//! The decapsulation key is glomar's own 32-byte seed, which SHAKE256
//! expands into `KeyGen`'s randomness `s || seed_SE || z`; key generation
//! is rerun when it is loaded. Only the seed and `pkh` are kept: the
//! reference's secret key, `s || pk || S^T || pkh`, is 43 KB for
//! FrodoKEM-1344, and every scheme's key would be as large and copied as
//! often. Decapsulation samples `S^T` and `E` again and needs no `pk`;
//! [`Decapsulate::encapsulation_key`] reruns key generation. Encapsulation's
//! randomness is `mu || salt`, in the order the reference draws them.

use super::scheme::{Decapsulate, Encapsulate, Kem, Lengths};
use crate::der::Writer;
use crate::error::{KeyRejected, Unspecified};
use crate::frodo::{MAX_KEYGEN_LEN, MAX_PK_LEN, ParameterSet, Params};
use crate::keccak::sponge::shake256_into;
use crate::platform::array::copy;
use crate::platform::dit::Guard;
use crate::platform::zeroize::{Zeroize, Zeroizing};

pub(super) const SEED_LEN: usize = 32;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Frodo(pub(super) ParameterSet);

impl Frodo {
    pub(super) const fn lengths(self) -> Lengths {
        let params = self.0.params();
        Lengths {
            seed: SEED_LEN,
            ek: params.pk_len(),
            ct: params.ct_len(),
            encapsulation_seed: params.sec().wrapping_add(params.salt_len()),
        }
    }

    /// The shared secret's length: 16, 24 or 32 bytes.
    pub(super) const fn secret_len(self) -> usize {
        self.0.params().sec()
    }
}

/// `f` on `KeyGen`'s randomness, expanded from `seed` and wiped after.
fn with_randomness<R>(
    set: ParameterSet,
    seed: &[u8; SEED_LEN],
    f: impl FnOnce(&Params, &[u8]) -> R,
) -> R {
    let params = set.params();
    let mut randomness = [0; MAX_KEYGEN_LEN];
    let used = randomness
        .get_mut(..params.keygen_len())
        .unwrap_or_default();
    shake256_into(&[seed], used);
    let result = f(&params, used);
    randomness.zeroize();
    result
}

impl Kem for Frodo {
    type DecapsulationKey = DecapsulationKey;
    type EncapsulationKey = EncapsulationKey;

    fn empty_key(self) -> DecapsulationKey {
        DecapsulationKey {
            set: self.0,
            seed: Zeroizing([0; SEED_LEN]),
            pkh: [0; 32],
        }
    }

    fn keygen(self, seed: &[u8], key: &mut DecapsulationKey, _: &Guard) -> Result<(), KeyRejected> {
        let seed: &[u8; SEED_LEN] = seed.try_into().map_err(|_| KeyRejected::too_small())?;
        key.pkh = with_randomness(self.0, seed, |params, r| params.keygen(r, |_| {}));
        *key.seed = *seed;
        Ok(())
    }

    /// The 32-byte seed.
    fn decapsulation_key(
        self,
        bytes: &[u8],
        key: &mut DecapsulationKey,
        guard: &Guard,
    ) -> Result<(), KeyRejected> {
        KeyRejected::check_len(bytes.len(), SEED_LEN)?;
        self.keygen(bytes, key, guard)
    }

    /// `seed_A || b`: every encoding of the right length is a key.
    #[expect(
        clippy::large_stack_arrays,
        reason = "no_std without alloc: FrodoKEM-1344's key is held inline"
    )]
    fn encapsulation_key(self, bytes: &[u8]) -> Result<EncapsulationKey, KeyRejected> {
        let params = self.0.params();
        KeyRejected::check_len(bytes.len(), params.pk_len())?;
        let mut pk = [0; MAX_PK_LEN];
        copy(&mut pk, bytes);
        Ok(EncapsulationKey {
            set: self.0,
            pk,
            pkh: params.hash_pk(bytes),
        })
    }
}

pub(super) struct DecapsulationKey {
    set: ParameterSet,
    seed: Zeroizing<[u8; SEED_LEN]>,
    /// `pkh`, zero-padded.
    pkh: [u8; 32],
}

impl Decapsulate for DecapsulationKey {
    type EncapsulationKey = EncapsulationKey;

    fn encode(&self, w: &mut Writer<'_>) {
        w.bytes(&*self.seed);
    }

    fn seed(&self) -> Option<&[u8]> {
        Some(&*self.seed)
    }

    #[expect(
        clippy::large_stack_arrays,
        reason = "no_std without alloc: FrodoKEM-1344's key is held inline"
    )]
    fn encapsulation_key(&self) -> EncapsulationKey {
        let mut pk = [0; MAX_PK_LEN];
        let pkh = with_randomness(self.set, &self.seed, |params, r| {
            params.keygen_into(r, pk.get_mut(..params.pk_len()).unwrap_or_default())
        });
        EncapsulationKey {
            set: self.set,
            pk,
            pkh,
        }
    }

    fn decapsulate(&self, ct: &[u8], _: &Guard) -> Result<[u8; 32], Unspecified> {
        Ok(with_randomness(self.set, &self.seed, |params, r| {
            params.decaps(r, &self.pkh, ct)
        }))
    }
}

#[derive(Clone)]
pub(super) struct EncapsulationKey {
    set: ParameterSet,
    pk: [u8; MAX_PK_LEN],
    /// `pkh`, zero-padded.
    pkh: [u8; 32],
}

impl EncapsulationKey {
    fn pk(&self) -> &[u8] {
        self.pk
            .get(..self.set.params().pk_len())
            .unwrap_or_default()
    }
}

impl Encapsulate for EncapsulationKey {
    fn encode(&self, w: &mut Writer<'_>) {
        w.bytes(self.pk());
    }

    fn encapsulate(&self, seed: &[u8], ct: &mut [u8], _: &Guard) -> Result<[u8; 32], Unspecified> {
        Ok(self.set.params().encaps(self.pk(), &self.pkh, seed, ct))
    }
}
