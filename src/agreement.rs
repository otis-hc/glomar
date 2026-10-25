//! Key agreement: X25519 (RFC 7748), API-compatible with `ring::agreement`.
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

use crate::curve25519;
use crate::error::Unspecified;
use crate::platform::ct;
use crate::platform::hex::Hex;
use crate::platform::zeroize::Zeroize;
use crate::rand::SecureRandom;
use core::fmt;

const ELEM_LEN: usize = 32;

/// A key agreement algorithm.
#[derive(PartialEq, Eq)]
pub struct Algorithm {
    name: &'static str,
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
pub static X25519: Algorithm = Algorithm { name: "X25519" };

/// An ephemeral private key, consumed by [`agree_ephemeral`].
///
/// Wiped from memory on drop (best effort).
pub struct EphemeralPrivateKey {
    scalar: [u8; ELEM_LEN],
    algorithm: &'static Algorithm,
}

impl EphemeralPrivateKey {
    /// Generates a new private key for `alg`.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `rng` fails.
    pub fn generate(alg: &'static Algorithm, rng: &dyn SecureRandom) -> Result<Self, Unspecified> {
        let mut scalar = [0; ELEM_LEN];
        rng.fill(&mut scalar)?;
        Ok(Self {
            scalar,
            algorithm: alg,
        })
    }

    /// Computes the public key to send to the peer.
    ///
    /// # Errors
    ///
    /// Never fails for X25519; the `Result` matches `ring`.
    pub fn compute_public_key(&self) -> Result<PublicKey, Unspecified> {
        let _dit = crate::platform::dit::enable();
        Ok(PublicKey {
            bytes: curve25519::x25519_base(&self.scalar),
            algorithm: self.algorithm,
        })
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

/// A public key computed from a private key.
#[derive(Clone)]
pub struct PublicKey {
    bytes: [u8; ELEM_LEN],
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
        &self.bytes
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicKey")
            .field("algorithm", self.algorithm)
            .field("bytes", &Hex(&self.bytes))
            .finish()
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
/// [`Unspecified`] if the algorithms differ, the peer key is not 32 bytes,
/// or the shared secret is all zeros.
pub fn agree_ephemeral<B: AsRef<[u8]>, R>(
    my_private_key: EphemeralPrivateKey,
    peer_public_key: &UnparsedPublicKey<B>,
    kdf: impl FnOnce(&[u8]) -> R,
) -> Result<R, Unspecified> {
    let _dit = crate::platform::dit::enable();
    if my_private_key.algorithm != peer_public_key.algorithm {
        return Err(Unspecified);
    }
    let peer: &[u8; ELEM_LEN] = peer_public_key
        .bytes
        .as_ref()
        .try_into()
        .map_err(|_| Unspecified)?;

    let mut shared = curve25519::x25519(&my_private_key.scalar, peer);
    // Ephemeral: destroyed (and wiped) as soon as it has been used once.
    drop(my_private_key);
    let result = if ct::is_zero(&shared) {
        Err(Unspecified)
    } else {
        Ok(kdf(&shared))
    };
    shared.zeroize();
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rand::SystemRandom;

    fn key_from(scalar: [u8; 32]) -> EphemeralPrivateKey {
        EphemeralPrivateKey {
            scalar,
            algorithm: &X25519,
        }
    }

    /// RFC 7748 §6.1 end to end through the public API.
    #[test]
    fn rfc7748_diffie_hellman() {
        let hex = |s: &str| -> [u8; 32] {
            let mut out = [0; 32];
            for (byte, pair) in out.iter_mut().zip(s.as_bytes().chunks(2)) {
                *byte = u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap();
            }
            out
        };
        let alice = key_from(hex(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
        ));
        let bob = key_from(hex(
            "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
        ));
        let alice_public = hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        let bob_public = hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        let shared = hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

        assert_eq!(alice.compute_public_key().unwrap().as_ref(), alice_public);
        assert_eq!(bob.compute_public_key().unwrap().as_ref(), bob_public);
        let peer = UnparsedPublicKey::new(&X25519, bob_public);
        assert_eq!(
            agree_ephemeral(alice, &peer, <[u8]>::to_vec).unwrap(),
            shared
        );
    }

    #[test]
    fn rejects_malformed_and_low_order_peers() {
        let rng = SystemRandom::new();
        let fresh = || EphemeralPrivateKey::generate(&X25519, &rng).unwrap();
        let reject = |peer: &[u8]| {
            agree_ephemeral(fresh(), &UnparsedPublicKey::new(&X25519, peer), |_| ()).is_err()
        };

        assert!(reject(&[9; 31]));
        assert!(reject(&[9; 33]));
        // u = 0 and u = 1 have small order: the shared secret is all zeros.
        assert!(reject(&[0; 32]));
        let mut one = [0; 32];
        one[0] = 1;
        assert!(reject(&one));
    }
}
