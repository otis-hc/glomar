//! MLKEM768-P256 and MLKEM1024-P384 (draft-irtf-cfrg-concrete-hybrid-kems-03
//! §4): ML-KEM and a NIST curve in draft-irtf-cfrg-hybrid-kems-12's CG
//! framework, the one X-Wing uses with X25519. SHAKE256 expands the seed and
//! SHA3-256 combines the secrets. Function names follow the drafts.

use super::ml_kem::{self, MlKem};
use super::scheme::{Decapsulate, Encapsulate, Kem, Lengths};
use crate::der::Writer;
use crate::error::{KeyRejected, Unspecified};
use crate::field::{Field, MAX_LEN};
use crate::keccak::sponge::{sha3_256, shake256_into};
use crate::mlkem::ParameterSet;
use crate::platform::array::copy;
use crate::platform::dit::Guard;
use crate::platform::zeroize::{Zeroize, Zeroizing};
use crate::weierstrass::p256::P256;
use crate::weierstrass::p384::P384;
use crate::weierstrass::{self, Affine, Curve, MAX_POINT_LEN};

/// The hybrid's decapsulation key, from which everything else expands.
const SEED_LEN: usize = 32;
/// `seed_PQ || seed_T` at its longest, with P-256's `Nseed`.
const MAX_EXPANDED_LEN: usize = ml_kem::SEED_LEN + 128;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum MlKemEcdh {
    MlKem768P256,
    MlKem1024P384,
}

/// `$body` with `$c` the hybrid's curve type.
macro_rules! with_curve {
    ($kem:expr, $c:ident => $body:expr) => {
        match $kem {
            MlKemEcdh::MlKem768P256 => {
                type $c = P256;
                $body
            }
            MlKemEcdh::MlKem1024P384 => {
                type $c = P384;
                $body
            }
        }
    };
}

impl MlKemEcdh {
    const fn ml_kem(self) -> MlKem {
        match self {
            Self::MlKem768P256 => MlKem(ParameterSet::MlKem768),
            Self::MlKem1024P384 => MlKem(ParameterSet::MlKem1024),
        }
    }

    const fn label(self) -> &'static [u8] {
        match self {
            Self::MlKem768P256 => b"MLKEM768-P256",
            Self::MlKem1024P384 => b"MLKEM1024-P384",
        }
    }

    /// `Group_T.Nseed`: four scalar candidates for P-256, whose order is
    /// further below `2^256` than P-384's is below `2^384`.
    const fn group_seed_len(self) -> usize {
        match self {
            Self::MlKem768P256 => 128,
            Self::MlKem1024P384 => 48,
        }
    }

    const fn scalar_len(self) -> usize {
        with_curve!(self, C => <C as Curve>::Scalar::LEN)
    }

    /// `Group_T.Nelem`: an uncompressed point.
    const fn point_len(self) -> usize {
        with_curve!(self, C => weierstrass::point_len::<C>())
    }

    /// `Group_T.Nss`: an x-coordinate.
    const fn secret_len(self) -> usize {
        with_curve!(self, C => <C as Curve>::Fe::LEN)
    }

    /// The key of `seed`, whose PRG output is `seed_full`. Any early return
    /// drops, and so wipes, the partial key.
    fn expand(
        self,
        seed: &[u8],
        seed_full: &[u8],
        key: &mut DecapsulationKey,
        dit: &Guard,
    ) -> Result<(), KeyRejected> {
        let (seed_pq, seed_t) = seed_full
            .split_at_checked(ml_kem::SEED_LEN)
            .ok_or_else(KeyRejected::too_small)?;
        key.seed = Zeroizing(*seed.first_chunk().ok_or_else(KeyRejected::too_small)?);
        self.ml_kem().keygen(seed_pq, &mut key.ml_kem, dit)?;
        let scalar = self
            .random_scalar(seed_t, dit)
            .ok_or_else(KeyRejected::invalid_component)?;
        copy(&mut *key.dk_t, scalar);
        self.public_key(scalar, &mut key.ek_t, dit)
            .map_err(|_| KeyRejected::invalid_component())
    }

    /// `RandomScalar(seed)`: the first `Nscalar`-byte chunk of `seed` that
    /// is a private key. Reveals only which chunk that is.
    fn random_scalar<'a>(self, seed: &'a [u8], dit: &Guard) -> Option<&'a [u8]> {
        seed.chunks_exact(self.scalar_len())
            .find(|chunk| with_curve!(self, C => weierstrass::in_range::<C>(chunk, dit)))
    }

    /// `Exp(g, d)`, uncompressed, into `out`.
    fn public_key(self, d: &[u8], out: &mut [u8], dit: &Guard) -> Result<(), Unspecified> {
        with_curve!(self, C => weierstrass::public_key::<C>(d, out, dit))
    }

    /// `ElementToSharedSecret(Exp(peer, d))` into `out`. Fails if `peer` is
    /// not a valid uncompressed point.
    fn ecdh(self, d: &[u8], peer: &[u8], out: &mut [u8], dit: &Guard) -> Result<(), Unspecified> {
        with_curve!(self, C => weierstrass::ecdh::<C>(d, peer, dit, |s| s.x.write_be(out)))
    }

    /// `C2PRICombiner(ss_PQ, ss_T, ct_T, ek_T, Label)`. Wipes `ss_pq` and
    /// `ss_t`.
    fn combiner(
        self,
        ss_pq: &mut [u8; 32],
        ss_t: &mut [u8; MAX_LEN],
        ct_t: &[u8],
        ek_t: &[u8],
    ) -> [u8; 32] {
        let ss_t_bytes = ss_t.get(..self.secret_len()).unwrap_or_default();
        let ss = sha3_256(&[&ss_pq[..], ss_t_bytes, ct_t, ek_t, self.label()]);
        ss_pq.zeroize();
        ss_t.zeroize();
        ss
    }
}

impl MlKemEcdh {
    /// The encapsulation randomness is ML-KEM's `m`, then `RandomScalar`'s
    /// seed.
    pub(super) const fn lengths(self) -> Lengths {
        let ml_kem = self.ml_kem().lengths();
        Lengths {
            seed: SEED_LEN,
            ek: ml_kem.ek.saturating_add(self.point_len()),
            ct: ml_kem.ct.saturating_add(self.point_len()),
            encapsulation_seed: ml_kem
                .encapsulation_seed
                .saturating_add(self.group_seed_len()),
        }
    }
}

impl Kem for MlKemEcdh {
    type DecapsulationKey = DecapsulationKey;
    type EncapsulationKey = EncapsulationKey;

    fn empty_key(self) -> DecapsulationKey {
        DecapsulationKey {
            kem: self,
            seed: Zeroizing([0; SEED_LEN]),
            ml_kem: self.ml_kem().empty_key(),
            dk_t: Zeroizing([0; MAX_LEN]),
            ek_t: [0; MAX_POINT_LEN],
        }
    }

    /// `expandDecapsKeyG(seed)`, keeping the expansion as X-Wing does.
    fn keygen(
        self,
        seed: &[u8],
        key: &mut DecapsulationKey,
        dit: &Guard,
    ) -> Result<(), KeyRejected> {
        let mut expanded = [0; MAX_EXPANDED_LEN];
        let len = ml_kem::SEED_LEN.saturating_add(self.group_seed_len());
        let seed_full = expanded.get_mut(..len).ok_or_else(KeyRejected::too_large)?;
        shake256_into(&[seed], seed_full);
        let filled = self.expand(seed, seed_full, key, dit);
        expanded.zeroize();
        filled
    }

    /// The seed: every 32-byte string is a key (but for the `2^-128`
    /// chance that rejection sampling fails).
    fn decapsulation_key(
        self,
        seed: &[u8],
        key: &mut DecapsulationKey,
        dit: &Guard,
    ) -> Result<(), KeyRejected> {
        KeyRejected::check_len(seed.len(), SEED_LEN)?;
        self.keygen(seed, key, dit)
    }

    /// `ek_PQ || ek_T`, with ML-KEM's checks on `ek_PQ` and full point
    /// validation of `ek_T`.
    fn encapsulation_key(self, bytes: &[u8]) -> Result<EncapsulationKey, KeyRejected> {
        KeyRejected::check_len(bytes.len(), self.lengths().ek)?;
        let (ek_pq, ek_t) = bytes
            .split_at_checked(self.ml_kem().lengths().ek)
            .ok_or_else(KeyRejected::too_small)?;
        if !with_curve!(self, C => Affine::<C>::decode(ek_t).is_some()) {
            return Err(KeyRejected::invalid_encoding());
        }
        let mut key = EncapsulationKey {
            kem: self,
            ml_kem: self.ml_kem().encapsulation_key(ek_pq)?,
            ek_t: [0; MAX_POINT_LEN],
        };
        copy(&mut key.ek_t, ek_t);
        Ok(key)
    }
}

pub(super) struct DecapsulationKey {
    kem: MlKemEcdh,
    seed: Zeroizing<[u8; SEED_LEN]>,
    ml_kem: ml_kem::DecapsulationKey,
    dk_t: Zeroizing<[u8; MAX_LEN]>,
    ek_t: [u8; MAX_POINT_LEN],
}

impl DecapsulationKey {
    fn dk_t(&self) -> &[u8] {
        self.dk_t.get(..self.kem.scalar_len()).unwrap_or_default()
    }

    fn ek_t(&self) -> &[u8] {
        self.ek_t.get(..self.kem.point_len()).unwrap_or_default()
    }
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
        EncapsulationKey {
            kem: self.kem,
            ml_kem: self.ml_kem.encapsulation_key(),
            ek_t: self.ek_t,
        }
    }

    /// `Decaps(dk, ct)`: an invalid `ct_T` is an error, as it is public.
    fn decapsulate(&self, ct: &[u8], dit: &Guard) -> Result<[u8; 32], Unspecified> {
        let (ct_pq, ct_t) = ct
            .split_at_checked(self.kem.ml_kem().lengths().ct)
            .ok_or(Unspecified)?;
        let mut ss_pq = self.ml_kem.decapsulate(ct_pq, dit)?;
        let mut ss_t = [0; MAX_LEN];
        if let Err(err) = self.kem.ecdh(self.dk_t(), ct_t, &mut ss_t, dit) {
            ss_pq.zeroize();
            return Err(err);
        }
        Ok(self.kem.combiner(&mut ss_pq, &mut ss_t, ct_t, self.ek_t()))
    }
}

#[derive(Clone)]
pub(super) struct EncapsulationKey {
    kem: MlKemEcdh,
    ml_kem: ml_kem::EncapsulationKey,
    ek_t: [u8; MAX_POINT_LEN],
}

impl EncapsulationKey {
    fn ek_t(&self) -> &[u8] {
        self.ek_t.get(..self.kem.point_len()).unwrap_or_default()
    }
}

impl Encapsulate for EncapsulationKey {
    /// `ek_PQ || ek_T`.
    fn encode(&self, w: &mut Writer<'_>) {
        self.ml_kem.encode(w);
        w.bytes(self.ek_t());
    }

    /// `EncapsDerand(ek, randomness)` (draft-irtf-cfrg-hybrid-kems-12
    /// Appendix A): ML-KEM's `m`, then the seed of the ephemeral scalar.
    fn encapsulate(
        &self,
        randomness: &[u8],
        ct: &mut [u8],
        dit: &Guard,
    ) -> Result<[u8; 32], Unspecified> {
        let kem = self.kem;
        let (m, seed_t) = randomness
            .split_at_checked(kem.ml_kem().lengths().encapsulation_seed)
            .ok_or(Unspecified)?;
        let (ct_pq, ct_t) = ct
            .split_at_mut_checked(kem.ml_kem().lengths().ct)
            .ok_or(Unspecified)?;
        let sk_e = kem.random_scalar(seed_t, dit).ok_or(Unspecified)?;
        kem.public_key(sk_e, ct_t, dit)?;
        let mut ss_pq = self.ml_kem.encapsulate(m, ct_pq, dit)?;
        let mut ss_t = [0; MAX_LEN];
        if let Err(err) = kem.ecdh(sk_e, self.ek_t(), &mut ss_t, dit) {
            ss_pq.zeroize();
            return Err(err);
        }
        Ok(kem.combiner(&mut ss_pq, &mut ss_t, ct_t, self.ek_t()))
    }
}
