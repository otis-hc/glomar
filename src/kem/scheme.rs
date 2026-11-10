//! The interface every KEM implements, and [`Scheme`], which dispatches over
//! them for the public API.
//!
//! To add a KEM: implement [`Kem`], [`Decapsulate`] and [`Encapsulate`] in
//! its own module, and its [`Lengths`], then give it a variant in each enum
//! here, its `From` impls, and an arm in `dispatch!` and
//! [`Scheme::lengths`]. The compiler flags any one missed.

use super::ml_kem::{self, MlKem};
use super::ml_kem_ecdh::{self, MlKemEcdh};
use super::ntru_prime::{self, NtruPrime};
use super::x_wing::{self, XWing};
use crate::der::Writer;
use crate::error::{KeyRejected, Unspecified};
use crate::platform::dit::Guard;

/// A KEM's sizes in bytes, known at compile time so that the API's buffers
/// are sized from them.
#[derive(Clone, Copy)]
pub(super) struct Lengths {
    /// [`Kem::keygen`]'s seed.
    pub(super) seed: usize,
    pub(super) ek: usize,
    pub(super) ct: usize,
    /// [`Encapsulate::encapsulate`]'s randomness.
    pub(super) encapsulation_seed: usize,
}

/// A KEM: how it makes and parses its keys. Implemented by the scheme's
/// parameters.
pub(super) trait Kem: Copy {
    type DecapsulationKey: Decapsulate<EncapsulationKey = Self::EncapsulationKey>;
    type EncapsulationKey: Encapsulate;

    /// Deterministic key generation from a `seed_len`-byte seed. Fails only
    /// where a NIST curve rejects every scalar candidate (below `2^-128`).
    fn keygen(self, seed: &[u8], dit: &Guard) -> Result<Self::DecapsulationKey, KeyRejected>;
    /// Parses [`Decapsulate::encode`]'s output, with the scheme's checks.
    fn decapsulation_key(
        self,
        bytes: &[u8],
        dit: &Guard,
    ) -> Result<Self::DecapsulationKey, KeyRejected>;
    /// Parses [`Encapsulate::encode`]'s output, with the scheme's checks.
    fn encapsulation_key(self, bytes: &[u8]) -> Result<Self::EncapsulationKey, KeyRejected>;
}

/// A decapsulation key. Wipes its secrets on drop.
pub(super) trait Decapsulate {
    type EncapsulationKey;

    /// Writes the key as [`Kem::decapsulation_key`] parses it.
    fn encode(&self, w: &mut Writer<'_>);
    /// The seed the key was made from, if known.
    fn seed(&self) -> Option<&[u8]>;
    fn encapsulation_key(&self) -> Self::EncapsulationKey;
    /// Decapsulates `ct`, which is `ct_len` bytes. ML-KEM rejects
    /// implicitly; fails only on a NIST curve's invalid point, which is
    /// public (explicit rejection).
    fn decapsulate(&self, ct: &[u8], dit: &Guard) -> Result<[u8; 32], Unspecified>;
}

/// An encapsulation key.
pub(super) trait Encapsulate {
    /// Writes the key as [`Kem::encapsulation_key`] parses it.
    fn encode(&self, w: &mut Writer<'_>);
    /// Encapsulates with `seed`, `encapsulation_seed_len` random bytes,
    /// into `ct`, which is `ct_len` bytes. Fails only where a NIST curve
    /// rejects every scalar candidate.
    fn encapsulate(&self, seed: &[u8], ct: &mut [u8], dit: &Guard)
    -> Result<[u8; 32], Unspecified>;
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Scheme {
    MlKem(MlKem),
    XWing(XWing),
    MlKemEcdh(MlKemEcdh),
    NtruPrime(NtruPrime),
}

pub(super) enum AnyDecapsulationKey {
    MlKem(ml_kem::DecapsulationKey),
    XWing(x_wing::DecapsulationKey),
    MlKemEcdh(ml_kem_ecdh::DecapsulationKey),
    NtruPrime(ntru_prime::DecapsulationKey),
}

#[derive(Clone)]
pub(super) enum AnyEncapsulationKey {
    MlKem(ml_kem::EncapsulationKey),
    XWing(x_wing::EncapsulationKey),
    MlKemEcdh(ml_kem_ecdh::EncapsulationKey),
    NtruPrime(ntru_prime::EncapsulationKey),
}

impl From<ml_kem::DecapsulationKey> for AnyDecapsulationKey {
    fn from(key: ml_kem::DecapsulationKey) -> Self {
        Self::MlKem(key)
    }
}

impl From<x_wing::DecapsulationKey> for AnyDecapsulationKey {
    fn from(key: x_wing::DecapsulationKey) -> Self {
        Self::XWing(key)
    }
}

impl From<ml_kem_ecdh::DecapsulationKey> for AnyDecapsulationKey {
    fn from(key: ml_kem_ecdh::DecapsulationKey) -> Self {
        Self::MlKemEcdh(key)
    }
}

impl From<ntru_prime::DecapsulationKey> for AnyDecapsulationKey {
    fn from(key: ntru_prime::DecapsulationKey) -> Self {
        Self::NtruPrime(key)
    }
}

impl From<ml_kem::EncapsulationKey> for AnyEncapsulationKey {
    fn from(key: ml_kem::EncapsulationKey) -> Self {
        Self::MlKem(key)
    }
}

impl From<x_wing::EncapsulationKey> for AnyEncapsulationKey {
    fn from(key: x_wing::EncapsulationKey) -> Self {
        Self::XWing(key)
    }
}

impl From<ml_kem_ecdh::EncapsulationKey> for AnyEncapsulationKey {
    fn from(key: ml_kem_ecdh::EncapsulationKey) -> Self {
        Self::MlKemEcdh(key)
    }
}

impl From<ntru_prime::EncapsulationKey> for AnyEncapsulationKey {
    fn from(key: ntru_prime::EncapsulationKey) -> Self {
        Self::NtruPrime(key)
    }
}

/// `$body` with `$x` bound to the scheme's own value inside `$value`, one
/// of the enums above (all share variant names).
macro_rules! dispatch {
    ($value:expr, $x:ident => $body:expr) => {
        match $value {
            Self::MlKem($x) => $body,
            Self::XWing($x) => $body,
            Self::MlKemEcdh($x) => $body,
            Self::NtruPrime($x) => $body,
        }
    };
}

impl Scheme {
    pub(super) const fn lengths(self) -> Lengths {
        match self {
            Self::MlKem(s) => s.lengths(),
            Self::XWing(_) => x_wing::LENGTHS,
            Self::MlKemEcdh(s) => s.lengths(),
            Self::NtruPrime(s) => s.lengths(),
        }
    }
}

impl Kem for Scheme {
    type DecapsulationKey = AnyDecapsulationKey;
    type EncapsulationKey = AnyEncapsulationKey;

    fn keygen(self, seed: &[u8], dit: &Guard) -> Result<AnyDecapsulationKey, KeyRejected> {
        dispatch!(self, s => s.keygen(seed, dit).map(Into::into))
    }

    fn decapsulation_key(
        self,
        bytes: &[u8],
        dit: &Guard,
    ) -> Result<AnyDecapsulationKey, KeyRejected> {
        dispatch!(self, s => s.decapsulation_key(bytes, dit).map(Into::into))
    }

    fn encapsulation_key(self, bytes: &[u8]) -> Result<AnyEncapsulationKey, KeyRejected> {
        dispatch!(self, s => s.encapsulation_key(bytes).map(Into::into))
    }
}

impl Decapsulate for AnyDecapsulationKey {
    type EncapsulationKey = AnyEncapsulationKey;

    fn encode(&self, w: &mut Writer<'_>) {
        dispatch!(self, k => k.encode(w));
    }

    fn seed(&self) -> Option<&[u8]> {
        dispatch!(self, k => k.seed())
    }

    fn encapsulation_key(&self) -> AnyEncapsulationKey {
        dispatch!(self, k => k.encapsulation_key().into())
    }

    fn decapsulate(&self, ct: &[u8], dit: &Guard) -> Result<[u8; 32], Unspecified> {
        dispatch!(self, k => k.decapsulate(ct, dit))
    }
}

impl Encapsulate for AnyEncapsulationKey {
    fn encode(&self, w: &mut Writer<'_>) {
        dispatch!(self, k => k.encode(w));
    }

    fn encapsulate(
        &self,
        seed: &[u8],
        ct: &mut [u8],
        dit: &Guard,
    ) -> Result<[u8; 32], Unspecified> {
        dispatch!(self, k => k.encapsulate(seed, ct, dit))
    }
}
