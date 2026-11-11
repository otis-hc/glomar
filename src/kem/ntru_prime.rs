//! Streamlined NTRU Prime and NTRU `LPRime`, over `crate::ntruprime`.
//!
//! The reference takes all its randomness from `randombytes`; here that is
//! SHAKE256 of a 32-byte seed, for key generation and for encapsulation.
//! That seed form is glomar's own: the interoperable private key is the
//! submission's secret key, [`Decapsulate::encode`]'s.

use super::scheme::{Decapsulate, Encapsulate, Kem, Lengths};
use crate::der::Writer;
use crate::error::{KeyRejected, Unspecified};
use crate::keccak::sponge::{RATE_256, Squeeze, shake256};
use crate::ntruprime::{self, MAX_PK_LEN, MAX_SK_LEN, ParameterSet, Randomness};
use crate::platform::array::copy;
use crate::platform::dit::Guard;
use crate::platform::zeroize::Zeroizing;

pub(super) const SEED_LEN: usize = 32;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct NtruPrime(pub(super) ParameterSet);

impl NtruPrime {
    pub(super) const fn lengths(self) -> Lengths {
        let params = self.0.params();
        Lengths {
            seed: SEED_LEN,
            ek: params.pk_len(),
            ct: params.ct_len(),
            encapsulation_seed: SEED_LEN,
        }
    }
}

/// `randombytes` as SHAKE256 of a seed.
struct Shake(Squeeze<RATE_256>);

impl Shake {
    fn new(seed: &[u8]) -> Self {
        Self(shake256(&[seed]))
    }
}

impl Randomness for Shake {
    fn fill(&mut self, out: &mut [u8]) {
        self.0.squeeze(out);
    }
}

impl Kem for NtruPrime {
    type DecapsulationKey = DecapsulationKey;
    type EncapsulationKey = EncapsulationKey;

    fn empty_key(self) -> DecapsulationKey {
        DecapsulationKey {
            set: self.0,
            sk: Zeroizing([0; MAX_SK_LEN]),
            seed: Zeroizing(None),
        }
    }

    fn keygen(self, seed: &[u8], key: &mut DecapsulationKey, _: &Guard) -> Result<(), KeyRejected> {
        let seed: &[u8; SEED_LEN] = seed.try_into().map_err(|_| KeyRejected::too_small())?;
        let params = self.0.params();
        let used = key
            .sk
            .get_mut(..params.sk_len())
            .ok_or_else(KeyRejected::too_small)?;
        params.keygen(&mut Shake::new(seed), used);
        key.seed = Zeroizing(Some(*seed));
        Ok(())
    }

    /// The submission's secret key, whose public key must be canonical and
    /// match its cached hash.
    fn decapsulation_key(
        self,
        bytes: &[u8],
        key: &mut DecapsulationKey,
        _: &Guard,
    ) -> Result<(), KeyRejected> {
        let params = self.0.params();
        KeyRejected::check_len(bytes.len(), params.sk_len())?;
        let (pk, cache) = params
            .public_parts(bytes)
            .ok_or_else(KeyRejected::too_small)?;
        if !params.check_pk(pk) || ntruprime::hash(4, &[pk]) != *cache {
            return Err(KeyRejected::inconsistent_components());
        }
        copy(&mut *key.sk, bytes);
        Ok(())
    }

    /// A canonically encoded public key.
    fn encapsulation_key(self, bytes: &[u8]) -> Result<EncapsulationKey, KeyRejected> {
        let params = self.0.params();
        KeyRejected::check_len(bytes.len(), params.pk_len())?;
        if !params.check_pk(bytes) {
            return Err(KeyRejected::invalid_encoding());
        }
        Ok(EncapsulationKey::new(
            self.0,
            bytes,
            ntruprime::hash(4, &[bytes]),
        ))
    }
}

pub(super) struct DecapsulationKey {
    set: ParameterSet,
    sk: Zeroizing<[u8; MAX_SK_LEN]>,
    /// `None` when restored from the secret key, which lacks it.
    seed: Zeroizing<Option<[u8; SEED_LEN]>>,
}

impl DecapsulationKey {
    fn sk(&self) -> &[u8] {
        self.sk
            .get(..self.set.params().sk_len())
            .unwrap_or_default()
    }
}

impl Decapsulate for DecapsulationKey {
    type EncapsulationKey = EncapsulationKey;

    fn encode(&self, w: &mut Writer<'_>) {
        w.bytes(self.sk());
    }

    fn seed(&self) -> Option<&[u8]> {
        self.seed.as_ref().map(<[u8; SEED_LEN]>::as_slice)
    }

    fn encapsulation_key(&self) -> EncapsulationKey {
        let (pk, cache) = self
            .set
            .params()
            .public_parts(self.sk())
            .unwrap_or((&[], &[0; 32]));
        EncapsulationKey::new(self.set, pk, *cache)
    }

    fn decapsulate(&self, ct: &[u8], _: &Guard) -> Result<[u8; 32], Unspecified> {
        Ok(self.set.params().decap(self.sk(), ct))
    }
}

#[derive(Clone)]
pub(super) struct EncapsulationKey {
    set: ParameterSet,
    pk: [u8; MAX_PK_LEN],
    /// `Hash4(pk)`.
    cache: [u8; 32],
}

impl EncapsulationKey {
    fn new(set: ParameterSet, pk: &[u8], cache: [u8; 32]) -> Self {
        let mut bytes = [0; MAX_PK_LEN];
        copy(&mut bytes, pk);
        Self {
            set,
            pk: bytes,
            cache,
        }
    }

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
        let params = self.set.params();
        Ok(params.encap(&mut Shake::new(seed), self.pk(), &self.cache, ct))
    }
}
