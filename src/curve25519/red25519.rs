//! Red25519, I2P's `RedDSA_SHA512_Ed25519` (signature type 11), as its
//! encrypted `LeaseSet2` specification defines and its routers deploy it: a
//! private key is a scalar mod L rather than a seed, signing draws its nonce
//! from fresh randomness, and verification is Ed25519's. Keys re-randomise
//! by a scalar `alpha` ("blinding"): `a' = a + alpha`, `A' = A + [alpha]B`.

use super::ed25519::{ExpandedSecret, sign_with_nonce_hash};
use super::edwards::{Point, decode_affine, encode_affine};
use super::scalar::Scalar;
use crate::platform::ct;
use crate::platform::dit::Guard;
use crate::platform::zeroize::Zeroize;

/// The private scalar `a`, never 0. Wiped on drop (best effort).
#[derive(Clone)]
pub(crate) struct Secret(Scalar);

impl Secret {
    /// `None` if `bytes` is 0 mod L. Other values are reduced mod L, as the
    /// scalars I2P converts from Ed25519 seeds are clamped but not reduced.
    pub(crate) fn from_bytes(bytes: &[u8; 32], _: &Guard) -> Option<Self> {
        Self::nonzero(Scalar::from_bytes_mod_order(bytes))
    }

    /// `GENERATE_PRIVATE`: 64 uniform bytes mod L. `None` with probability
    /// about 2^-252.
    pub(crate) fn from_wide(bytes: &[u8; 64], _: &Guard) -> Option<Self> {
        Self::nonzero(Scalar::from_bytes_wide(bytes))
    }

    /// `CONVERT_ED25519_PRIVATE`: the clamped Ed25519 scalar of `seed`, so
    /// the public key stays the Ed25519 one.
    pub(crate) fn from_ed25519_seed(seed: &[u8; 32], guard: &Guard) -> Self {
        Self(ExpandedSecret::from_seed(seed, guard).scalar())
    }

    fn nonzero(scalar: Scalar) -> Option<Self> {
        let secret = Self(scalar);
        let mut bytes = secret.to_bytes();
        let zero = ct::is_zero_public(&bytes);
        bytes.zeroize();
        (!zero).then_some(secret)
    }

    /// `a`, canonical little-endian.
    pub(crate) const fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    /// `A = [a]B`, encoded.
    pub(crate) fn public_key(&self, _: &Guard) -> [u8; 32] {
        encode_affine(Point::mul_base_affine(self.0))
    }

    /// `BLIND_PRIVKEY`: `a + (alpha mod L)`, for I2P's 64-byte
    /// `GENERATE_ALPHA` seed. `None` if that is 0 mod L.
    pub(crate) fn blind(&self, alpha: &[u8; 64], _: &Guard) -> Option<Self> {
        let mut alpha = Scalar::from_bytes_wide(alpha);
        let blinded = Self::nonzero(self.0 + alpha);
        alpha.zeroize();
        blinded
    }

    /// Ed25519 signing with `r = SHA-512(z || a || A || M) mod L`. I2P
    /// specifies `r = H*(T || A || M)` for 80 random bytes `T`; with `a`
    /// hashed in too, `r` stays secret if `z` is not random (as RFC 8032's
    /// is), and no verifier can tell `r` apart from I2P's.
    pub(crate) fn sign(
        &self,
        public_key: &[u8; 32],
        msg: &[u8],
        z: &[u8; 80],
        _: &Guard,
    ) -> [u8; 64] {
        let mut a = self.to_bytes();
        let signature = sign_with_nonce_hash(&[z, &a, public_key, msg], self.0, public_key, msg);
        a.zeroize();
        signature
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// `BLIND_PUBKEY`: `A + [alpha mod L]B`. `None` if `A` does not decode, has
/// small order (Ed25519 verification would reject it), or the sum is the
/// identity.
pub(crate) fn blind_public_key(
    public_key: &[u8; 32],
    alpha: &[u8; 64],
    _: &Guard,
) -> Option<[u8; 32]> {
    let a = Point::from_affine(decode_affine(public_key)?);
    if a.has_small_order() {
        return None;
    }
    let mut alpha = Scalar::from_bytes_wide(alpha);
    let blinded = a + Point::mul_base(alpha);
    alpha.zeroize();
    let encoded = blinded.encode();
    (!blinded.has_small_order()).then_some(encoded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::dit;
    use crate::test_vectors::hex_array;
    use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};

    fn wide(bytes: [u8; 32]) -> [u8; 64] {
        let mut out = [0; 64];
        out[..32].copy_from_slice(&bytes);
        out
    }

    /// I2P's Red25519 vectors for conversion and blinding: `sk`, `vk`,
    /// `rsk` and `rvk`. Their signatures use the hash of a draft no router
    /// implements, so only ring's Ed25519 verification checks ours.
    #[test]
    fn i2p_conversion_and_blinding() {
        let vectors = [
            (
                "0101010101010101010101010101010101010101010101010101010101010101",
                "58e86efb75fa4e2c410f46e16de9f6acae1a1703528651b69bc176c088bef36e",
                "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c",
                "ae9ba9cbbc047c442448fca7c9f4e288a202ed520bfad0c784b792b7773cee08",
                "8bb85f3c7a494a08890d7d142109c1a3501d04565d80227e2079097800fbe107",
                "6fe128737b8e76fa66698a748b0dc0a89168dd8a0601c2b1c0b26835d323e9b3",
            ),
            (
                "0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a",
                "0099bf92c41b5d3d309c3b074756e9707e40a9bcea229857f7cf551e8bb0fd45",
                "43a72e714401762df66b68c26dfbdf2682aaec9f2474eca4613e424a0fbafd3c",
                "5eebb60818299d581fa68f5fcae4c2bb398a7e10876e27994d93d555075e7d05",
                "aa349f2773b8b035f6ceecda965330d9b7ca27cd7191bff044632b74920e7b0b",
                "d0c5fe8f83fd42202265efff804a1527c0eb0e1cce9781cf14571cd506eeed36",
            ),
        ];
        let dit = dit::enable();
        for (edsk, sk, vk, alpha, rsk, rvk) in vectors {
            let converted = Secret::from_ed25519_seed(&hex_array(edsk), &dit);
            let sk = Secret::from_bytes(&hex_array(sk), &dit).unwrap();
            assert_eq!(converted.to_bytes(), sk.to_bytes());
            assert_eq!(sk.public_key(&dit), hex_array(vk));
            let alpha = wide(hex_array(alpha));
            let blinded = sk.blind(&alpha, &dit).unwrap();
            assert_eq!(blinded.to_bytes(), hex_array(rsk));
            assert_eq!(
                blind_public_key(&hex_array(vk), &alpha, &dit),
                Some(hex_array(rvk))
            );
            assert_eq!(blinded.public_key(&dit), hex_array(rvk));
        }
    }

    /// Random keys: the public key is ring's Ed25519 one for the same seed,
    /// and signatures by the key and by its blinded form verify under ring.
    #[test]
    fn signatures_verify_as_ed25519() {
        let dit = dit::enable();
        for _ in 0..16 {
            let seed: [u8; 32] = rand::random();
            let msg: [u8; 40] = rand::random();
            let secret = Secret::from_ed25519_seed(&seed, &dit);
            let public_key = secret.public_key(&dit);
            let ring_key = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
            assert_eq!(ring_key.public_key().as_ref(), public_key);

            let alpha: [u8; 64] = core::array::from_fn(|_| rand::random());
            let blinded = secret.blind(&alpha, &dit).unwrap();
            let blinded_public = blind_public_key(&public_key, &alpha, &dit).unwrap();
            for (key, public) in [(&secret, public_key), (&blinded, blinded_public)] {
                let z: [u8; 80] = core::array::from_fn(|_| rand::random());
                let sig = key.sign(&public, &msg, &z, &dit);
                let peer = UnparsedPublicKey::new(&ED25519, public);
                assert!(peer.verify(&msg, &sig).is_ok());
                assert!(peer.verify(&msg[1..], &sig).is_err());
            }
        }
    }
}
