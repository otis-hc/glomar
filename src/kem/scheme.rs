//! The interface every KEM implements, and [`Scheme`], which dispatches over
//! them for the public API.
//!
//! To add a KEM: implement [`Kem`], [`Decapsulate`] and [`Encapsulate`] in
//! its own module, and its [`Lengths`], then give it a variant in each enum
//! here, its `From` impls, and an arm in `dispatch!` and
//! [`Scheme::lengths`]. The compiler flags any one missed.

use super::frodo::{self, Frodo};
use super::hqc::{self, Hqc};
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

    /// A zeroed key for [`Self::keygen`] or [`Self::decapsulation_key`] to
    /// fill in place: keys run to kilobytes, and each move is a copy.
    fn empty_key(self) -> Self::DecapsulationKey;
    /// Deterministic key generation from a `seed_len`-byte seed into `key`,
    /// an [`Self::empty_key`]. Fails only where a NIST curve rejects every
    /// scalar candidate (below `2^-128`); `key` is then partly filled.
    fn keygen(
        self,
        seed: &[u8],
        key: &mut Self::DecapsulationKey,
        dit: &Guard,
    ) -> Result<(), KeyRejected>;
    /// Parses [`Decapsulate::encode`]'s output into `key`, an
    /// [`Self::empty_key`], with the scheme's checks.
    fn decapsulation_key(
        self,
        bytes: &[u8],
        key: &mut Self::DecapsulationKey,
        dit: &Guard,
    ) -> Result<(), KeyRejected>;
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
    /// Decapsulates `ct`, which is `ct_len` bytes, into a secret of
    /// [`Scheme::secret_len`] bytes, zero-padded. ML-KEM rejects
    /// implicitly; fails only on a NIST curve's invalid point, which is
    /// public (explicit rejection).
    fn decapsulate(&self, ct: &[u8], dit: &Guard) -> Result<[u8; 32], Unspecified>;
}

/// An encapsulation key.
pub(super) trait Encapsulate {
    /// Writes the key as [`Kem::encapsulation_key`] parses it.
    fn encode(&self, w: &mut Writer<'_>);
    /// Encapsulates with `seed`, `encapsulation_seed_len` random bytes,
    /// into `ct`, which is `ct_len` bytes, and a secret as
    /// [`Decapsulate::decapsulate`]'s. Fails only where a NIST curve rejects
    /// every scalar candidate.
    fn encapsulate(&self, seed: &[u8], ct: &mut [u8], dit: &Guard)
    -> Result<[u8; 32], Unspecified>;
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Scheme {
    MlKem(MlKem),
    XWing(XWing),
    MlKemEcdh(MlKemEcdh),
    NtruPrime(NtruPrime),
    Hqc(Hqc),
    Frodo(Frodo),
}

pub(super) enum AnyDecapsulationKey {
    MlKem(ml_kem::DecapsulationKey),
    XWing(x_wing::DecapsulationKey),
    MlKemEcdh(ml_kem_ecdh::DecapsulationKey),
    NtruPrime(ntru_prime::DecapsulationKey),
    Hqc(hqc::DecapsulationKey),
    Frodo(frodo::DecapsulationKey),
}

#[derive(Clone)]
#[expect(
    clippy::large_enum_variant,
    reason = "no_std without alloc: FrodoKEM-1344's key is held inline"
)]
pub(super) enum AnyEncapsulationKey {
    MlKem(ml_kem::EncapsulationKey),
    XWing(x_wing::EncapsulationKey),
    MlKemEcdh(ml_kem_ecdh::EncapsulationKey),
    NtruPrime(ntru_prime::EncapsulationKey),
    Hqc(hqc::EncapsulationKey),
    Frodo(frodo::EncapsulationKey),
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

impl From<hqc::DecapsulationKey> for AnyDecapsulationKey {
    fn from(key: hqc::DecapsulationKey) -> Self {
        Self::Hqc(key)
    }
}

impl From<frodo::DecapsulationKey> for AnyDecapsulationKey {
    fn from(key: frodo::DecapsulationKey) -> Self {
        Self::Frodo(key)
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

impl From<hqc::EncapsulationKey> for AnyEncapsulationKey {
    fn from(key: hqc::EncapsulationKey) -> Self {
        Self::Hqc(key)
    }
}

impl From<frodo::EncapsulationKey> for AnyEncapsulationKey {
    fn from(key: frodo::EncapsulationKey) -> Self {
        Self::Frodo(key)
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
            Self::Hqc($x) => $body,
            Self::Frodo($x) => $body,
        }
    };
}

/// `$body` with `$s` and `$k` bound to the scheme and its own key inside
/// `$key`, an [`AnyDecapsulationKey`] from the scheme's `empty_key`.
macro_rules! dispatch_key {
    ($scheme:expr, $key:expr, ($s:ident, $k:ident) => $body:expr) => {
        match ($scheme, $key) {
            (Self::MlKem($s), AnyDecapsulationKey::MlKem($k)) => $body,
            (Self::XWing($s), AnyDecapsulationKey::XWing($k)) => $body,
            (Self::MlKemEcdh($s), AnyDecapsulationKey::MlKemEcdh($k)) => $body,
            (Self::NtruPrime($s), AnyDecapsulationKey::NtruPrime($k)) => $body,
            (Self::Hqc($s), AnyDecapsulationKey::Hqc($k)) => $body,
            (Self::Frodo($s), AnyDecapsulationKey::Frodo($k)) => $body,
            _ => Err(KeyRejected::wrong_algorithm()),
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
            Self::Hqc(s) => s.lengths(),
            Self::Frodo(s) => s.lengths(),
        }
    }

    /// The shared secret's length: 32 bytes but for `FrodoKEM`'s.
    pub(super) const fn secret_len(self) -> usize {
        match self {
            Self::Frodo(s) => s.secret_len(),
            _ => 32,
        }
    }

    /// Parses `ek` and encapsulates to it, as [`Kem::encapsulation_key`]
    /// and [`Encapsulate::encapsulate`], the key held in the scheme's own
    /// frame rather than as a larger [`AnyEncapsulationKey`].
    pub(super) fn encapsulate_to(
        self,
        ek: &[u8],
        seed: &[u8],
        ct: &mut [u8],
        dit: &Guard,
    ) -> Result<[u8; 32], Unspecified> {
        dispatch!(self, s => apart(|| s.encapsulation_key(ek)?.encapsulate(seed, ct, dit)))
    }
}

impl AnyDecapsulationKey {
    /// [`Decapsulate::encapsulation_key`]'s encoding, the key held in the
    /// scheme's own frame rather than as a larger [`AnyEncapsulationKey`].
    pub(super) fn encode_public(&self, w: &mut Writer<'_>) {
        dispatch!(self, k => apart(|| k.encapsulation_key().encode(w)));
    }
}

impl Kem for Scheme {
    type DecapsulationKey = AnyDecapsulationKey;
    type EncapsulationKey = AnyEncapsulationKey;

    fn empty_key(self) -> AnyDecapsulationKey {
        dispatch!(self, s => apart(|| s.empty_key().into()))
    }

    fn keygen(
        self,
        seed: &[u8],
        key: &mut AnyDecapsulationKey,
        dit: &Guard,
    ) -> Result<(), KeyRejected> {
        dispatch_key!(self, key, (s, k) => apart(|| s.keygen(seed, k, dit)))
    }

    fn decapsulation_key(
        self,
        bytes: &[u8],
        key: &mut AnyDecapsulationKey,
        dit: &Guard,
    ) -> Result<(), KeyRejected> {
        dispatch_key!(self, key, (s, k) => apart(|| s.decapsulation_key(bytes, k, dit)))
    }

    fn encapsulation_key(self, bytes: &[u8]) -> Result<AnyEncapsulationKey, KeyRejected> {
        dispatch!(self, s => apart(|| s.encapsulation_key(bytes).map(Into::into)))
    }
}

/// `f()` in a frame of its own. Inlined side by side under `dispatch!`,
/// every scheme's frames would add up, and each scheme's wipe would have to
/// cover them all.
#[inline(never)]
fn apart<R>(f: impl FnOnce() -> R) -> R {
    f()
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
        dispatch!(self, k => apart(|| k.decapsulate(ct, dit)))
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
        dispatch!(self, k => apart(|| k.encapsulate(seed, ct, dit)))
    }
}
