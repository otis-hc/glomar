//! Tor's Ed25519 key blinding (rend-spec-v3, "Key blinding"), as C tor's
//! `ed25519_donna_blind_secret_key` and `_public_key`. Multiplicative where
//! Red25519's is additive: `a' = h·a mod L`, `A' = [h]A`, and the nonce
//! prefix rehashed.

use super::{ExpandedSecret, halves};
use crate::curve25519::edwards::{Point, decode_affine, encode_affine};
use crate::curve25519::scalar::Scalar;
use crate::platform::dit::Guard;
use crate::platform::zeroize::Zeroize;
use crate::sha2::sha512;

const RH_BLIND_STRING: &[u8] = b"Derive temporary signing key hash input";

impl ExpandedSecret {
    /// The key blinded by `param`: scalar `h·a`, prefix
    /// `SHA-512(RH_BLIND_STRING || prefix)[..32]`. Never 0 mod L, as neither
    /// `h` nor `a` is and L is prime.
    pub(crate) fn blind(&self, param: &[u8; 32], _: &Guard) -> Self {
        let mut h = tweak(param);
        let scalar = h * self.scalar;
        h.zeroize();
        let mut digest = sha512(&[RH_BLIND_STRING, &self.prefix]);
        let [prefix, mut rest] = halves(&digest);
        digest.zeroize();
        rest.zeroize();
        Self { scalar, prefix }
    }
}

/// `[h]A`. `None` if `A` does not decode or has small order. Variable time:
/// `A` and `param` must be public, as Tor's are.
pub(crate) fn blind_public_key(
    public_key: &[u8; 32],
    param: &[u8; 32],
    _: &Guard,
) -> Option<[u8; 32]> {
    let a = decode_affine(public_key)?;
    if Point::from_affine(a).has_small_order() {
        return None;
    }
    let zero = Scalar::from_bytes_mod_order(&[0; 32]);
    Some(encode_affine(Point::vartime_mul_double_base(
        zero,
        tweak(param),
        a,
    )))
}

/// `h` from `param`, clamped as `ed25519_donna_gettweak` does. A multiple of
/// 8 in `[2^254, 2^255)`, so never 0 mod the odd L.
fn tweak(param: &[u8; 32]) -> Scalar {
    let mut h = *param;
    h[0] &= 0xf8;
    h[31] &= 0x3f;
    h[31] |= 0x40;
    let scalar = Scalar::from_bytes_mod_order(&h);
    h.zeroize();
    scalar
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::dit;
    use crate::test_vectors::hex_array;
    use ring::signature::{ED25519, UnparsedPublicKey};

    /// C tor's `src/test/ed25519_vectors.inc`, entries 0, 8 and 9: seed,
    /// expanded key, public key, blinding parameter, blinded expanded key,
    /// blinded public key, and the public key signed by its own key.
    const TOR: [[&str; 7]; 3] = [
        [
            "26c76712d89d906e6672dafa614c42e5cb1caac8c6568e4d2493087db51f0d36",
            "c0a4de23cc64392d85aa1da82b3defddbea946d13bb053bf8489fa9296281f49\
             5022f1f7ec0dcf52f07d4c7965c4eaed121d5d88d0a8ff546b06116a20e97755",
            "c2247870536a192d142d056abefca68d6193158e7c1a59c1654c954eccaff894",
            "54a513898b471d1d448a2f3c55c1de2c0ef718c447b04497eeb999ed32027823",
            "293c3acff4e902f6f63ddc5d5caa2a57e771db4f24de65d4c28df3232f47fa01\
             171d43f24e3f53e70ec7ac280044ac77d4942dee5d6807118a59bdf3ee647e89",
            "1fc1fa4465bd9d4956fdbdc9d3acb3c7019bb8d5606b951c2e1dfe0b42eaeb41",
            "d23188eac3773a316d46006fa59c095060be8b1a23582a0dd99002a82a0662bd\
             246d8449e172e04c5f46ac0d1404cebe4aabd8a75a1457aa06cae41f3334f104",
        ],
        [
            "c6bbcce615839756aed2cc78b1de13884dd3618f48367a17597a16c1cd7a290b",
            "b003077c1e52a62308eef7950b2d532e1d4a7eea50ad22d8ac11b892851f1c40\
             ffb9c9ff8dcd0c6c233f665a2e176324d92416bfcfcd1f787424c0c667452d86",
            "95126f14d86494020665face03f2d42ee2b312a85bc729903eb17522954a1c4a",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "e5cd03eb4cc456e11bc36724b558873df0045729b22d8b748360067a7770ac02\
             053d9c00c81e1331c06ab50087be8cfc7dc11691b132614474f1aa9c2503cccd",
            "312404d06a0a9de489904b18d5233e83a50b225977fa8734f2c897a73c067952",
            "815213640a643d198bd056e02bba74e1c8d2d931643e84497adf3347eb485079\
             c9afe0afce9284cdc084946b561abbb214f1304ca11228ff82702185cf28f60d",
        ],
        [
            "c6bbcce615839756aed2cc78b1de13884dd3618f48367a17597a16c1cd7a290b",
            "b003077c1e52a62308eef7950b2d532e1d4a7eea50ad22d8ac11b892851f1c40\
             ffb9c9ff8dcd0c6c233f665a2e176324d92416bfcfcd1f787424c0c667452d86",
            "95126f14d86494020665face03f2d42ee2b312a85bc729903eb17522954a1c4a",
            "1111111111111111111111111111111111111111111111111111111111111111",
            "2cf7ed8b163f5af960d2fc62e1883aa422a6090736b4f18a5456ddcaf78ede0c\
             053d9c00c81e1331c06ab50087be8cfc7dc11691b132614474f1aa9c2503cccd",
            "952a908a4a9e0e5176a2549f8f328955aca6817a9fdc59e3acec5dec50838108",
            "815213640a643d198bd056e02bba74e1c8d2d931643e84497adf3347eb485079\
             c9afe0afce9284cdc084946b561abbb214f1304ca11228ff82702185cf28f60d",
        ],
    ];

    #[test]
    fn tor_vectors() {
        let dit = dit::enable();
        for [
            seed,
            expanded,
            public,
            param,
            blinded,
            blinded_public,
            signature,
        ] in TOR
        {
            let secret = ExpandedSecret::from_seed(&hex_array(seed), &dit);
            let loaded = ExpandedSecret::from_bytes(&hex_array(expanded), &dit).unwrap();
            assert_eq!(loaded.to_bytes(), secret.to_bytes());
            let public: [u8; 32] = hex_array(public);
            assert_eq!(secret.public_key(&dit), public);
            assert_eq!(secret.sign(&public, &public, &dit), hex_array(signature));

            let param = hex_array(param);
            let blinded_secret = secret.blind(&param, &dit);
            assert_eq!(blinded_secret.to_bytes(), hex_array(blinded));
            let blinded_public = hex_array(blinded_public);
            assert_eq!(blinded_secret.public_key(&dit), blinded_public);
            assert_eq!(
                blind_public_key(&public, &param, &dit),
                Some(blinded_public)
            );
        }
    }

    /// Random keys and parameters: both sides reach the same blinded key, its
    /// signatures verify under ring, and a zero scalar or small-order key is
    /// refused.
    #[test]
    fn blinded_signatures_verify() {
        let dit = dit::enable();
        for _ in 0..16 {
            let secret = ExpandedSecret::from_seed(&rand::random(), &dit);
            let param: [u8; 32] = rand::random();
            let msg: [u8; 40] = rand::random();
            let blinded = secret.blind(&param, &dit);
            let public = blind_public_key(&secret.public_key(&dit), &param, &dit).unwrap();
            assert_eq!(blinded.public_key(&dit), public);
            let peer = UnparsedPublicKey::new(&ED25519, public);
            let hedged = blinded.sign_hedged(&public, &msg, &rand::random(), &dit);
            for sig in [blinded.sign(&public, &msg, &dit), hedged] {
                assert!(peer.verify(&msg, &sig).is_ok());
                assert!(peer.verify(&msg[1..], &sig).is_err());
            }
        }
        let mut zero = [0; 64];
        zero[32..].copy_from_slice(&rand::random::<[u8; 32]>());
        assert!(ExpandedSecret::from_bytes(&zero, &dit).is_none());
        assert_eq!(blind_public_key(&[0; 32], &rand::random(), &dit), None);
    }
}
