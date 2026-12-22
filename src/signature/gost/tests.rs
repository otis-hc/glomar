use super::*;
use crate::encoding::{AsDer as _, PublicKeyX509Der};
use crate::signature::{ParsedPublicKey, UnparsedPublicKey};
use crate::test_vectors::{damaged, hex};
use std::vec::Vec;

const ALL: [&GostParameters; 7] = [
    &GOST_GC256A,
    &GOST_GC256B,
    &GOST_GC256C,
    &GOST_GC256D,
    &GOST_GC512A,
    &GOST_GC512B,
    &GOST_GC512C,
];

/// RFC 9215 Appendix D.2.1: a certificate request, signed with its own key,
/// also given on its own.
#[test]
fn rfc9215_certificate_request() {
    let request = hex(
        "3081ca307902010030123110300e060355040313074578616d706c65305e301706082a85030701010101300b06092a85030701020101010343000440742795d4bee884ddf2850fec03ea3faf1844e01d9da60b645093a55e26dfc39978f596cf4d4d0c6cf1d18943d94493d16b9ec0a16d512d2e127cc4691a6318e2a000300a06082a850307010103020341001bdc2a1317679b66232f63ea16ff7c64ccaab9ad855fc6e18091661db79d48121d0e1da5be347c6f1b5256c7aeac200ad64ac77a6f5b3a0e097318e7ae6ee769",
    );
    // An outer header of 3 bytes, what is signed, and 3 + 64 of signature
    // after the 12 of its algorithm.
    let (request, signature) = request.split_at(request.len() - 64);
    let info = &request[3..request.len() - 15];
    let key = hex("c12eb625431f045cb818be803fc8870bc1729ad39d35ed10beb99b78de9a923a");
    let key = GostKeyPair::from_private_key(&GOST_GC256A, &key).unwrap();
    let public = key.public_key().as_ref();
    assert!(info.windows(64).any(|w| w == public));
    let spki: PublicKeyX509Der<'_> = key.public_key().as_der().unwrap();
    assert!(
        info.windows(spki.as_ref().len())
            .any(|w| w == spki.as_ref())
    );
    for key in [public, spki.as_ref()] {
        let key = ParsedPublicKey::new(&GOST_GC256A, key).unwrap();
        key.verify_sig(info, signature).unwrap();
        assert!(key.verify_sig(&info[1..], signature).is_err());
    }
}

/// RFC 9367 Appendix A.1's `CertificateVerify`: TLS 1.3 signs with the
/// bytes of X.509's signature in reverse.
#[test]
fn rfc9367_certificate_verify() {
    let public = hex(
        "f383cee83048b4eb14c71a7f6de44a37ce11a6ac1750f1cfb8dad8a38ccdd8fd06656f7cfc075f4083c3716221478f1ee24c6b1b70cce3c72afd2ace65c775bc",
    );
    let transcript = hex("e0cc4bc14bec5d13192cdc6622b4fda9676a1b50e456830bb5f07e0121227306");
    let mut signature = hex(
        "a0aa13915c5b80c602e2fd85804f992c771597ad37857ad6bc2a9d7bc5febec37c7294baa23cf69d03e4710bd70813fdac596bc158e756bd371c442e9522de87",
    );
    signature.reverse();
    let message = [
        &[0x20; 64][..],
        b"TLS 1.3, server CertificateVerify\0",
        &transcript,
    ]
    .concat();
    UnparsedPublicKey::new(&GOST_GC256B, public)
        .verify(&message, &signature)
        .unwrap();
}

/// RFC 9548 Appendix A's PKCS#8 document, its key as given on its own, and
/// the certificate's public key.
#[test]
fn rfc9548_private_key() {
    let document = hex(
        "3081e2020101301706082a85030701010102300b06092a85030701020102010440116925f9e6e5b075acf3a48d8112aa4b130e80685bbd1fee679fd659f74d1b56b1bd4c158697172310d9526cd0b8dcea24192c788edfe7f2635f24c5445d5af981818101b48bb75abc290e18655c62a14fb52d5f50844ecc1d1f6004487b4b5c9534696ab7bfab346e5516a9ab3ccef8adb52c3a5855f0cfb364aa6b5dd937e4ecfc9525bf9f6a085076718a45c81ff4921e3e2bbf72bf3eebf3ee1613412665ff13dda7bf275268eb11ae9de707d7f1b884cb6cf4760b9f16f024330d546b881d5ea0ce",
    );
    let mut key = hex(
        "f95a5d44c5245f63f2e7df8e782c1924eadcb8d06c52d91023179786154cbdb1561b4df759d69f67ee1fbd5b68800e134baa12818da4f3ac75b0e5e6f9256911",
    );
    key.reverse();
    let certificate = hex(
        "3082022e308201dba0030201020204018cba84300a06082a850307010103023038310d300b060355040a1304544b3236312730250603550403131e434120544b32363a20474f53542033342e31302d3132203235362d626974301e170d3031303130313030303030305a170d3439313233313030303030305a303b310d300b060355040a1304544b3236312a3028060355040313214f524947494e41544f523a20474f53542033342e31302d3132203531322d6269743081a0301706082a85030701010102300b06092a850307010201020103818400048180b48bb75abc290e18655c62a14fb52d5f50844ecc1d1f6004487b4b5c9534696ab7bfab346e5516a9ab3ccef8adb52c3a5855f0cfb364aa6b5dd937e4ecfc9525bf9f6a085076718a45c81ff4921e3e2bbf72bf3eebf3ee1613412665ff13dda7bf275268eb11ae9de707d7f1b884cb6cf4760b9f16f024330d546b881d5ea0cea3818730818430630603551d23045c305a8014ac6c0e4c4466a24296e29f093b2566f3cba4532aa13ca43a3038310d300b060355040a1304544b3236312730250603550403131e434120544b32363a20474f53542033342e31302d3132203235362d6269748204018cba81301d0603551d0e041604147e065709980cad6b08a857ee7900583ac9d7a0a4300a06082a850307010103020341000a5ea9f1d01ba62f4793ede680cc88d16221d7b22b96b4a9fe607417b67332df17503d43c33dc9aeb9f17979df32f380e4175427d842c8380c5401acfc870410",
    );
    let pair = GostKeyPair::from_pkcs8(&GOST_GC512A, &document).unwrap();
    let own = GostKeyPair::from_private_key(&GOST_GC512A, &key).unwrap();
    assert_eq!(pair.public_key().as_ref(), own.public_key().as_ref());
    assert!(
        certificate
            .windows(128)
            .any(|w| w == own.public_key().as_ref())
    );
    assert!(GostKeyPair::from_pkcs8(&GOST_GC512B, &document).is_err());
    let last = document.len() - 1;
    let mut other_public = document;
    other_public[last] ^= 2;
    assert!(GostKeyPair::from_pkcs8(&GOST_GC512A, &other_public).is_err());
}

/// Every curve signs and verifies what no other key, message or curve
/// does, and its keys go through their encodings.
#[test]
fn round_trips() {
    for algorithm in ALL {
        let key = GostKeyPair::generate(algorithm).unwrap();
        let public = key.public_key().as_ref();
        let message: [u8; 40] = rand::random();
        let signature = key.sign(&message).unwrap();
        let signature = signature.as_ref();
        let verify = |algorithm, public: &[u8], message: &[u8], signature: &[u8]| {
            UnparsedPublicKey::new(algorithm, public).verify(message, signature)
        };
        verify(algorithm, public, &message, signature).unwrap();
        assert_ne!(key.sign(&message).unwrap().as_ref(), signature);
        for bad in damaged(signature, 20) {
            assert!(verify(algorithm, public, &message, &bad).is_err());
        }
        for bad in damaged(public, 20) {
            assert!(verify(algorithm, &bad, &message, signature).is_err());
        }
        assert!(verify(algorithm, public, &message[1..], signature).is_err());
        for other in ALL {
            assert_eq!(
                verify(other, public, &message, signature).is_ok(),
                core::ptr::eq(other, algorithm),
                "{algorithm:?} as {other:?}"
            );
        }
        // `r` and `s` must be in `[1, q - 1]`.
        let half = signature.len() >> 1;
        for bad in [0, 0xff] {
            for range in [0..half, half..2 * half] {
                let mut signature = signature.to_vec();
                signature[range].fill(bad);
                assert!(verify(algorithm, public, &message, &signature).is_err());
            }
        }

        let wrong = [&digest::STREEBOG_512, &digest::STREEBOG_256][usize::from(half == 64)];
        assert!(key.sign_digest(&digest::digest(wrong, &message)).is_err());

        let document = key.to_pkcs8().unwrap();
        for other in ALL {
            let loaded = GostKeyPair::from_pkcs8(other, document.as_ref());
            assert_eq!(loaded.is_ok(), core::ptr::eq(other, algorithm));
        }
        for bad in damaged(document.as_ref(), 100) {
            if let Ok(loaded) = GostKeyPair::from_pkcs8(algorithm, &bad) {
                // A document without the public key says nothing of a
                // changed private one, and may be of version 2 (`bad[4]`).
                assert_eq!(bad.len(), document.as_ref().len());
                assert_eq!(loaded.public_key().as_ref() == public, bad[4] == 1);
            }
        }
        let zero: Vec<u8> = std::vec![0; half];
        assert!(GostKeyPair::from_private_key(algorithm, &zero).is_err());
        assert!(GostKeyPair::from_private_key(algorithm, &[0xff; 64][..half]).is_err());
        assert!(GostKeyPair::from_private_key(algorithm, &[1; 64][..half - 1]).is_err());
    }
}
