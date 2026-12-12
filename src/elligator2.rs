//! Elligator 2 for X25519 public keys: a representative is 32 bytes that look
//! uniformly random, and maps to a public key. Neither `ring` nor
//! `aws-lc-rs` has it.
//!
//! [`map`] is the u-coordinate of RFC 9380 §6.7.1's
//! `map_to_curve_elligator2` for curve25519, and [`inverse`] the inverse from
//! the Elligator paper (Bernstein, Hamburg, Krasnova and Lange, 2013, §5.3).
//! Both match Monocypher's `crypto_elligator_map` and `crypto_elligator_rev`,
//! and I2P's `ENCODE_ELG2` and `DECODE_ELG2` (ECIES-X25519). Constant time.
//!
//! [`KeyPair::generate`] gives an X25519 key pair with its representative.
//! Its public key carries a random component of order 8, so it is uniform
//! over the whole curve, and so is the representative over all strings. A
//! peer agrees on the same secret with it as with the plain key, because
//! X25519 clamps every scalar to a multiple of 8. I2P's Java router and i2pd
//! accept it: both run plain X25519 on the decoded key, without a subgroup
//! check.
//!
//! [`inverse`] alone encodes any key, but a key from
//! [`agreement`](crate::agreement) (or from most protocols, I2P's included)
//! lies in the prime-order subgroup. A random string maps into it one time in
//! eight, so an observer who checks the mapped keys can tell, over many
//! handshakes, that their representatives are not random.
//!
//! # Example
//!
//! ```
//! use glomar::{agreement, hazmat::elligator2};
//!
//! let alice = elligator2::KeyPair::generate()?;
//! // Alice sends `alice.representative`; Bob recovers her key from it.
//! let alice_public = elligator2::map(&alice.representative);
//! assert_eq!(alice_public, alice.public_key);
//!
//! let bob = agreement::PrivateKey::generate(&agreement::X25519)?;
//! let bob_public = bob.compute_public_key()?;
//! let peer = |key: &[u8]| agreement::UnparsedPublicKey::new(&agreement::X25519, key.to_vec());
//! let alice_secret = agreement::agree(&alice.private_key, peer(bob_public.as_ref()), glomar::error::Unspecified, |s| Ok(s.to_vec()))?;
//! let bob_secret = agreement::agree(&bob, peer(&alice_public), glomar::error::Unspecified, |s| Ok(s.to_vec()))?;
//! assert_eq!(alice_secret, bob_secret);
//! # Ok::<(), glomar::error::Unspecified>(())
//! ```

use crate::agreement::PrivateKey;
use crate::curve25519::elligator2;
use crate::error::Unspecified;
use crate::platform::stack::{self, scrubbed};
use crate::platform::zeroize::Zeroize;

/// The length of a representative and of the public key it maps to.
pub const LEN: usize = 32;

/// The X25519 public key (u-coordinate) `representative` maps to. Its top
/// two bits are padding and ignored, so every 32-byte string is a
/// representative.
#[must_use]
pub fn map(representative: &[u8; LEN]) -> [u8; LEN] {
    scrubbed::<{ stack::OP }, _>(|| {
        let dit = crate::platform::dit::enable();
        elligator2::map(representative, &dit)
    })
}

/// A random representative of `public_key`: one of its two, chosen at
/// random, with two random padding bits on top. [`map`] gives `public_key`
/// back.
///
/// # Errors
///
/// [`Unspecified`] if `public_key` has no representative (about half of all
/// keys), is not a canonical encoding, or the random number generator fails.
pub fn inverse(public_key: &[u8; LEN]) -> Result<[u8; LEN], Unspecified> {
    scrubbed::<{ stack::OP }, _>(|| {
        let dit = crate::platform::dit::enable();
        let mut tweak = [0];
        crate::rand::fill_public(&mut tweak)?;
        let [tweak] = tweak;
        elligator2::inverse(public_key, tweak, &dit).ok_or(Unspecified)
    })
}

/// An X25519 key pair whose public key has a representative, and looks
/// random through it.
#[derive(Debug)]
pub struct KeyPair {
    /// The private key, for [`agree`](crate::agreement::agree).
    pub private_key: PrivateKey,
    /// The public key, [`map`] of [`Self::representative`]. Use it where the
    /// protocol needs this side's public key, such as a Noise transcript:
    /// it differs from `private_key.compute_public_key()` in a component of
    /// order 8, which agreement ignores but a hash does not.
    pub public_key: [u8; LEN],
    /// What to send in place of [`Self::public_key`].
    pub representative: [u8; LEN],
}

impl KeyPair {
    /// Draws key pairs from the system random number generator until one has
    /// a representative, two tries on average.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the random number generator fails, or 128 tries in
    /// a row have none (probability 2^-128).
    pub fn generate() -> Result<Self, Unspecified> {
        scrubbed::<{ stack::SMALL_KEY }, _>(|| {
            let dit = crate::platform::dit::enable();
            let mut raw = [0; 34];
            let mut found = Err(Unspecified);
            for _ in 0..128u8 {
                if crate::rand::fill(&mut raw).is_err() {
                    break;
                }
                let [scalar @ .., k, tweak] = &raw;
                let public_key = elligator2::hidden_public_key(scalar, *k, &dit);
                if let Some(representative) = elligator2::inverse(&public_key, *tweak, &dit) {
                    found = Ok(Self {
                        private_key: PrivateKey::x25519(scalar),
                        public_key,
                        representative,
                    });
                    break;
                }
            }
            raw.zeroize();
            found
        })
    }
}
