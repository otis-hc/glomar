//! VKO (RFC 7836 §4.3), GOST's Diffie-Hellman with a hash, and KEG (RFC
//! 9189 §8.3.1).

use super::kdf_tree_256;
use crate::agreement::{PrivateKey, UnparsedPublicKey};
use crate::digest;
use crate::error::Unspecified;
use crate::platform::array::copy;
use crate::platform::zeroize::Zeroize;

/// `VKO_GOSTR3410_2012_256` (RFC 7836 §4.3.1): a 256-bit key from
/// `private_key`, `peer` and `ukm`, on any of the curves of
/// [`agreement::ECDH_GC256A`](crate::agreement::ECDH_GC256A).
///
/// `ukm`, the user keying material, is a little-endian integer of at most
/// half the curve's length: 8 or 16 bytes, as protocols have it. It is
/// public, but should differ for each key agreed on: with both private keys
/// long-lived, nothing else does.
///
/// ```
/// use glomar::agreement::{ECDH_GC256B, PrivateKey, UnparsedPublicKey};
/// use glomar::gost::vko_256;
///
/// let (a, b) = (PrivateKey::generate(&ECDH_GC256B)?, PrivateKey::generate(&ECDH_GC256B)?);
/// let peer = |key: &PrivateKey| Ok::<_, glomar::error::Unspecified>(
///     UnparsedPublicKey::new(&ECDH_GC256B, key.compute_public_key()?));
///
/// let ukm = [1, 2, 3, 4, 5, 6, 7, 8];
/// let (mut from_a, mut from_b) = ([0; 32], [0; 32]);
/// vko_256(&a, &peer(&b)?, &ukm, &mut from_a)?;
/// vko_256(&b, &peer(&a)?, &ukm, &mut from_b)?;
/// assert_eq!(from_a, from_b);
/// # Ok::<(), glomar::error::Unspecified>(())
/// ```
///
/// # Errors
///
/// [`Unspecified`] if the keys are for different curves or not for GOST's,
/// if `peer` is not on its curve or its order divides the cofactor, or if
/// `ukm` is zero or too long.
pub fn vko_256(
    private_key: &PrivateKey,
    peer: &UnparsedPublicKey<impl AsRef<[u8]>>,
    ukm: &[u8],
    out: &mut [u8; 32],
) -> Result<(), Unspecified> {
    hashed(&digest::STREEBOG_256, private_key, peer, ukm, out)
}

/// `VKO_GOSTR3410_2012_512` (RFC 7836 §4.3.2): [`vko_256`] for a 512-bit
/// key, on the 512-bit curves only.
///
/// # Errors
///
/// As [`vko_256`], and for a 256-bit curve.
pub fn vko_512(
    private_key: &PrivateKey,
    peer: &UnparsedPublicKey<impl AsRef<[u8]>>,
    ukm: &[u8],
    out: &mut [u8; 64],
) -> Result<(), Unspecified> {
    if private_key.gost_curve().ok_or(Unspecified)?.len() != out.len() {
        return Err(Unspecified);
    }
    hashed(&digest::STREEBOG_512, private_key, peer, ukm, out)
}

fn hashed(
    algorithm: &'static digest::Algorithm,
    private_key: &PrivateKey,
    peer: &UnparsedPublicKey<impl AsRef<[u8]>>,
    ukm: &[u8],
    out: &mut [u8],
) -> Result<(), Unspecified> {
    private_key.vko_with(peer, ukm, |point| {
        let mut key = digest::digest(algorithm, point);
        copy(out, key.as_ref());
        key.zeroize();
    })
}

/// `KEG` (RFC 9189 §8.3.1): the MAC key and then the encryption key that
/// [`kexp15`](super::kexp15()) takes, from `private_key`, `peer` and `hash`,
/// in TLS 1.2 that of both sides' randoms.
///
/// # Errors
///
/// [`Unspecified`] if the keys are for different curves or not for GOST's,
/// or if `peer` is not a point of prime order on its curve.
pub fn keg(
    private_key: &PrivateKey,
    peer: &UnparsedPublicKey<impl AsRef<[u8]>>,
    hash: &[u8; 32],
    out: &mut [u8; 64],
) -> Result<(), Unspecified> {
    let curve = private_key.gost_curve().ok_or(Unspecified)?;
    if !curve.is_public_key(peer.as_ref()) {
        return Err(Unspecified);
    }
    let ([ukm, rest], _) = hash.as_chunks::<16>() else {
        return Err(Unspecified);
    };
    let ukm = u128::from_be_bytes(*ukm).max(1).to_le_bytes();
    if curve.len() == out.len() {
        return vko_512(private_key, peer, &ukm, out);
    }
    let mut key = [0; 32];
    let (seed, _) = rest.split_first_chunk::<8>().ok_or(Unspecified)?;
    let result = vko_256(private_key, peer, &ukm, &mut key)
        .and_then(|()| kdf_tree_256(&key, b"kdf tree", seed, 1, out));
    key.zeroize();
    result
}
