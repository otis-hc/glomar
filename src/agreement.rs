//! Key agreement, API-compatible with `ring::agreement` and `aws-lc-rs`:
//! X25519 and X448 (RFC 7748), and ECDH (SEC 1 §3.3.1, SP 800-56A
//! §5.7.1.2) on P-256, P-384, P-521 and secp256k1.
//!
//! ECDH public keys are uncompressed SEC 1 points, `0x04 || X || Y`, and
//! shared secrets the big-endian x-coordinate, as in `ring`. Peer keys are
//! fully validated: both coordinates below p and the point on the curve.
//!
//! # Example
//!
//! ```
//! use tachyon_crypto::{agreement, rand};
//!
//! let rng = rand::SystemRandom::new();
//! let alice = agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rng)?;
//! let bob = agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rng)?;
//!
//! let alice_public = alice.compute_public_key()?;
//! let bob_public = agreement::UnparsedPublicKey::new(&agreement::X25519, bob.compute_public_key()?);
//!
//! let alice_secret = agreement::agree_ephemeral(alice, &bob_public, |s| s.to_vec())?;
//! let bob_secret = agreement::agree_ephemeral(
//!     bob,
//!     &agreement::UnparsedPublicKey::new(&agreement::X25519, alice_public),
//!     |s| s.to_vec(),
//! )?;
//! assert_eq!(alice_secret, bob_secret);
//! # Ok::<(), tachyon_crypto::error::Unspecified>(())
//! ```

use crate::error::Unspecified;
use crate::field::{Field, MAX_LEN};
use crate::platform::ct;
use crate::platform::hex::Hex;
use crate::platform::zeroize::Zeroize;
use crate::rand::SecureRandom;
use crate::weierstrass::{
    self, Curve, MAX_POINT_LEN, p256::P256, p384::P384, p521::P521, secp256k1::Secp256k1,
};
use crate::{curve448, curve25519};
use core::fmt;

/// A key agreement algorithm.
#[derive(PartialEq, Eq)]
pub struct Algorithm {
    id: Id,
    name: &'static str,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Id {
    X25519,
    X448,
    P256,
    P384,
    P521,
    P256K1,
}

impl fmt::Debug for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name)
    }
}

/// X25519 (ECDH on Curve25519) as described in RFC 7748.
///
/// Public keys are 32-byte little-endian u-coordinates. Agreement fails if the
/// shared secret is all zeros (a low-order peer key), as RFC 7748 §6.1 allows
/// and `ring` does.
pub static X25519: Algorithm = Algorithm {
    id: Id::X25519,
    name: "X25519",
};

/// X448 (ECDH on Curve448) as described in RFC 7748. Not in `ring` or
/// `aws-lc-rs`.
///
/// Public keys are 56-byte little-endian u-coordinates. Agreement fails if
/// the shared secret is all zeros, as for [`X25519`] (RFC 7748 §6.2).
pub static X448: Algorithm = Algorithm {
    id: Id::X448,
    name: "X448",
};

/// ECDH on NIST P-256 (secp256r1).
pub static ECDH_P256: Algorithm = Algorithm {
    id: Id::P256,
    name: "ECDH_P256",
};

/// ECDH on NIST P-384 (secp384r1).
pub static ECDH_P384: Algorithm = Algorithm {
    id: Id::P384,
    name: "ECDH_P384",
};

/// ECDH on NIST P-521 (secp521r1). Not in `ring`.
pub static ECDH_P521: Algorithm = Algorithm {
    id: Id::P521,
    name: "ECDH_P521",
};

/// ECDH on secp256k1. Not in `ring` or `aws-lc-rs`.
pub static ECDH_P256K1: Algorithm = Algorithm {
    id: Id::P256K1,
    name: "ECDH_P256K1",
};

impl Id {
    const fn private_key_len(self) -> usize {
        match self {
            Self::X25519 | Self::P256 | Self::P256K1 => 32,
            Self::X448 => 56,
            Self::P384 => 48,
            Self::P521 => 66,
        }
    }

    const fn public_key_len(self) -> usize {
        match self {
            Self::X25519 => 32,
            Self::X448 => 56,
            Self::P256 | Self::P256K1 => 65,
            Self::P384 => 97,
            Self::P521 => 133,
        }
    }
}

/// An ephemeral private key, consumed by [`agree_ephemeral`].
///
/// Wiped from memory on drop (best effort).
pub struct EphemeralPrivateKey {
    scalar: [u8; MAX_LEN],
    algorithm: &'static Algorithm,
}

impl EphemeralPrivateKey {
    /// Generates a new private key for `alg`: random bytes for X25519 and
    /// X448, which clamp them; a uniform scalar in `[1, n - 1]` for ECDH
    /// (FIPS 186-5 §A.2.2).
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `rng` fails.
    pub fn generate(alg: &'static Algorithm, rng: &dyn SecureRandom) -> Result<Self, Unspecified> {
        let mut key = Self {
            scalar: [0; MAX_LEN],
            algorithm: alg,
        };
        let scalar = &mut key.scalar;
        match alg.id {
            Id::X25519 | Id::X448 => rng.fill(
                scalar
                    .get_mut(..alg.id.private_key_len())
                    .unwrap_or_default(),
            )?,
            Id::P256 => weierstrass::generate_scalar::<P256>(rng, scalar)?,
            Id::P384 => weierstrass::generate_scalar::<P384>(rng, scalar)?,
            Id::P521 => weierstrass::generate_scalar::<P521>(rng, scalar)?,
            Id::P256K1 => weierstrass::generate_scalar::<Secp256k1>(rng, scalar)?,
        }
        Ok(key)
    }

    /// Computes the public key to send to the peer.
    ///
    /// # Errors
    ///
    /// Never fails in practice; the `Result` matches `ring`.
    pub fn compute_public_key(&self) -> Result<PublicKey, Unspecified> {
        let _dit = crate::platform::dit::enable();
        let mut public = PublicKey {
            bytes: [0; MAX_POINT_LEN],
            len: self.algorithm.id.public_key_len(),
            algorithm: self.algorithm,
        };
        let (d, out) = (&self.scalar, &mut public.bytes);
        match self.algorithm.id {
            Id::X25519 => copy(out, &curve25519::x25519_base(prefix(d))),
            Id::X448 => copy(out, &curve448::x448_base(prefix(d))),
            Id::P256 => ec_public::<P256>(d, out)?,
            Id::P384 => ec_public::<P384>(d, out)?,
            Id::P521 => ec_public::<P521>(d, out)?,
            Id::P256K1 => ec_public::<Secp256k1>(d, out)?,
        }
        Ok(public)
    }

    /// The algorithm this key is for.
    #[must_use]
    pub const fn algorithm(&self) -> &'static Algorithm {
        self.algorithm
    }
}

impl Drop for EphemeralPrivateKey {
    fn drop(&mut self) {
        self.scalar.zeroize();
    }
}

impl fmt::Debug for EphemeralPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EphemeralPrivateKey")
            .field("algorithm", self.algorithm)
            .finish_non_exhaustive()
    }
}

fn ec_public<C: Curve>(d: &[u8; MAX_LEN], out: &mut [u8]) -> Result<(), Unspecified> {
    let d = d.get(..C::Scalar::LEN).unwrap_or_default();
    weierstrass::public_key::<C>(d, out)
}

/// The first `N` bytes of `bytes`.
fn prefix<const N: usize>(bytes: &[u8; MAX_LEN]) -> &[u8; N] {
    bytes.first_chunk::<N>().unwrap_or(&[0; N])
}

fn copy(out: &mut [u8], src: &[u8]) {
    out.iter_mut().zip(src).for_each(|(o, &b)| *o = b);
}

/// A public key computed from a private key.
#[derive(Clone)]
pub struct PublicKey {
    bytes: [u8; MAX_POINT_LEN],
    len: usize,
    algorithm: &'static Algorithm,
}

impl PublicKey {
    /// The algorithm this key is for.
    #[must_use]
    pub const fn algorithm(&self) -> &'static Algorithm {
        self.algorithm
    }
}

impl AsRef<[u8]> for PublicKey {
    fn as_ref(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or_default()
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicKey")
            .field("algorithm", self.algorithm)
            .field("bytes", &Hex(self.as_ref()))
            .finish_non_exhaustive()
    }
}

/// An unparsed, possibly malformed, peer public key.
#[derive(Clone, Copy)]
pub struct UnparsedPublicKey<B> {
    algorithm: &'static Algorithm,
    bytes: B,
}

impl<B> UnparsedPublicKey<B> {
    /// Wraps `bytes` as a public key for `algorithm`; it is validated during
    /// agreement.
    pub const fn new(algorithm: &'static Algorithm, bytes: B) -> Self {
        Self { algorithm, bytes }
    }

    /// The algorithm this key is for.
    pub const fn algorithm(&self) -> &'static Algorithm {
        self.algorithm
    }

    /// The wrapped bytes.
    pub const fn bytes(&self) -> &B {
        &self.bytes
    }
}

impl<B: AsRef<[u8]>> AsRef<[u8]> for UnparsedPublicKey<B> {
    fn as_ref(&self) -> &[u8] {
        self.bytes.as_ref()
    }
}

impl<B: AsRef<[u8]>> fmt::Debug for UnparsedPublicKey<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnparsedPublicKey")
            .field("algorithm", self.algorithm)
            .field("bytes", &Hex(self.bytes.as_ref()))
            .finish()
    }
}

/// Performs a key agreement and passes the shared secret to `kdf`.
///
/// The shared secret is wiped (best effort) after `kdf` returns; `kdf`
/// should derive keys from it rather than use it directly.
///
/// # Errors
///
/// [`Unspecified`] if the algorithms differ, the peer key is malformed (for
/// ECDH: not an uncompressed point on the curve), or an X25519 or X448
/// shared secret is all zeros.
pub fn agree_ephemeral<B: AsRef<[u8]>, R>(
    my_private_key: EphemeralPrivateKey,
    peer_public_key: &UnparsedPublicKey<B>,
    kdf: impl FnOnce(&[u8]) -> R,
) -> Result<R, Unspecified> {
    let _dit = crate::platform::dit::enable();
    let id = my_private_key.algorithm.id;
    if my_private_key.algorithm != peer_public_key.algorithm {
        return Err(Unspecified);
    }
    let peer = peer_public_key.bytes.as_ref();
    let d = &my_private_key.scalar;
    let mut shared = [0; MAX_LEN];
    let len = id.private_key_len();
    let agreed = match id {
        Id::X25519 => x_agree(&mut shared, peer, |p| curve25519::x25519(prefix(d), p)),
        Id::X448 => x_agree(&mut shared, peer, |p| curve448::x448(prefix(d), p)),
        Id::P256 => ecdh::<P256>(d, peer, &mut shared),
        Id::P384 => ecdh::<P384>(d, peer, &mut shared),
        Id::P521 => ecdh::<P521>(d, peer, &mut shared),
        Id::P256K1 => ecdh::<Secp256k1>(d, peer, &mut shared),
    };
    // Ephemeral: destroyed (and wiped) as soon as it has been used once.
    drop(my_private_key);
    let result = agreed.map(|()| kdf(shared.get(..len).unwrap_or_default()));
    shared.zeroize();
    result
}

/// X25519 or X448 into `shared`, rejecting peer keys of the wrong length
/// and all-zero secrets.
fn x_agree<const N: usize>(
    shared: &mut [u8; MAX_LEN],
    peer: &[u8],
    x: impl FnOnce(&[u8; N]) -> [u8; N],
) -> Result<(), Unspecified> {
    let peer: &[u8; N] = peer.try_into().map_err(|_| Unspecified)?;
    let mut out = x(peer);
    copy(shared, &out);
    let zero = ct::is_zero(&out);
    out.zeroize();
    if zero { Err(Unspecified) } else { Ok(()) }
}

fn ecdh<C: Curve>(
    d: &[u8; MAX_LEN],
    peer: &[u8],
    shared: &mut [u8; MAX_LEN],
) -> Result<(), Unspecified> {
    let len = C::Scalar::LEN;
    weierstrass::ecdh::<C>(d.get(..len).unwrap_or_default(), peer, shared)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rand::SystemRandom;

    fn key_from(scalar: &[u8], algorithm: &'static Algorithm) -> EphemeralPrivateKey {
        let mut key = EphemeralPrivateKey {
            scalar: [0; MAX_LEN],
            algorithm,
        };
        copy(&mut key.scalar, scalar);
        key
    }

    fn hex(s: &str) -> std::vec::Vec<u8> {
        crate::test_vectors::hex(s)
    }

    /// RFC 7748 §6.1 and §6.2 end to end through the public API.
    #[test]
    fn rfc7748_diffie_hellman() {
        for (algorithm, alice, bob, alice_public, bob_public, shared) in [
            (
                &X25519,
                "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
                "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
                "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
                "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
                "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742",
            ),
            (
                &X448,
                "9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28dd9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b",
                "1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d6927c120bb5ee8972b0d3e21374c9c921b09d1b0366f10b65173992d",
                "9b08f7cc31b7e3e67d22d5aea121074a273bd2b83de09c63faa73d2c22c5d9bbc836647241d953d40c5b12da88120d53177f80e532c41fa0",
                "3eb7a829b0cd20f5bcfc0b599b6feccf6da4627107bdb0d4f345b43027d8b972fc3e34fb4232a13ca706dcb57aec3dae07bdc1c67bf33609",
                "07fff4181ac6cc95ec1c16a94a0f74d12da232ce40a77552281d282bb60c0b56fd2464c335543936521c24403085d59a449a5037514a879d",
            ),
        ] {
            let alice = key_from(&hex(alice), algorithm);
            let bob = key_from(&hex(bob), algorithm);
            assert_eq!(
                alice.compute_public_key().unwrap().as_ref(),
                hex(alice_public)
            );
            assert_eq!(bob.compute_public_key().unwrap().as_ref(), hex(bob_public));
            let peer = UnparsedPublicKey::new(algorithm, hex(bob_public));
            assert_eq!(
                agree_ephemeral(alice, &peer, <[u8]>::to_vec).unwrap(),
                hex(shared)
            );
        }
    }

    /// Fresh key pairs agree, for every algorithm; malformed and low-order
    /// peer keys, and keys for another algorithm, are rejected.
    #[test]
    fn agreement_and_rejections() {
        let rng = SystemRandom::new();
        for algorithm in [
            &X25519,
            &X448,
            &ECDH_P256,
            &ECDH_P384,
            &ECDH_P521,
            &ECDH_P256K1,
        ] {
            let fresh = || EphemeralPrivateKey::generate(algorithm, &rng).unwrap();
            let (a, b) = (fresh(), fresh());
            let (pa, pb) = (
                a.compute_public_key().unwrap(),
                b.compute_public_key().unwrap(),
            );
            assert_eq!(pa.as_ref().len(), algorithm.id.public_key_len());
            let ab = agree_ephemeral(
                a,
                &UnparsedPublicKey::new(algorithm, pb.as_ref()),
                <[u8]>::to_vec,
            );
            let ba = agree_ephemeral(
                b,
                &UnparsedPublicKey::new(algorithm, pa.as_ref()),
                <[u8]>::to_vec,
            );
            assert_eq!(ab.unwrap(), ba.unwrap());

            let reject = |peer: &[u8]| {
                agree_ephemeral(fresh(), &UnparsedPublicKey::new(algorithm, peer), |_| ()).is_err()
            };
            let mut long = pa.as_ref().to_vec();
            long.push(0);
            assert!(reject(&long) && reject(&pa.as_ref()[1..]));
            // u = 0 has small order on both Montgomery curves; zero bytes are
            // not a SEC 1 point.
            assert!(reject(&std::vec![0; pa.as_ref().len()]));
            let other = if algorithm == &X25519 { &X448 } else { &X25519 };
            assert!(
                agree_ephemeral(fresh(), &UnparsedPublicKey::new(other, pa.as_ref()), |_| ())
                    .is_err()
            );
        }
    }
}
