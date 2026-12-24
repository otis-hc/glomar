use super::*;
use crate::rand::SystemRandom;
use crate::test_vectors::{damaged, wycheproof};
use crate::weierstrass::tests::fixed;

const ALL: [&Algorithm; 17] = [
    &X25519,
    &X448,
    &ECDH_P256,
    &ECDH_P384,
    &ECDH_P521,
    &ECDH_P256K1,
    &ECDH_BRAINPOOLP256R1,
    &ECDH_BRAINPOOLP384R1,
    &ECDH_BRAINPOOLP512R1,
    &ECDH_SM2,
    &ECDH_GC256A,
    &ECDH_GC256B,
    &ECDH_GC256C,
    &ECDH_GC256D,
    &ECDH_GC512A,
    &ECDH_GC512B,
    &ECDH_GC512C,
];

fn key_from(scalar: &[u8], algorithm: &'static Algorithm) -> EphemeralPrivateKey {
    EphemeralPrivateKey(PrivateKey::from_private_key(algorithm, scalar).unwrap())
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

/// The key exchanges of RFC 9367 Appendix A: on a curve of cofactor 4 and
/// on one of prime order.
#[test]
fn rfc9367_ecdhe() {
    for (algorithm, client, server, client_public, server_public, shared) in [
        (
            &ECDH_GC512C,
            "04040404040404040404040404040404040404040404040404040404040404040404040404040404040404040404040404040404040404040404040404040404",
            "aa3ca4f4a50ac05b3742b135b530a9f22ae4f5e185301dec832e77ba3bcd6af18484848484848484848484848484848484848484848484848484848484848404",
            "05eebdf3ddc1d2f5f3822433241284e77641487938ea88721f26203e9792b5cb97eb70ef02e8f72b7491d4f2cfdc332adf7f1778e854a88ddc2113fec527a15171a04cb0c573793a7aef9bbca486b6b046b2149b46f4332903e5b7c438add05e185efbf45557475a8ccbf6aced1a2eb416f916729d7cef9cbd8334989304afae",
            "2f3c663fe74735a1c421160df0f43266185fd30b6e5d6e88fc4061faeacab338b10a1bd20cb0b4ee757e74a0027d409fe937f01633a1e3f9a5518defd0f89f9d3d9f6cc651413dec2c74366d83c47ee1de4e421f65cd1163e94ea0c2e19ed45d35558b937d9bfdc5ecc2b2a21b4ec3d53b29579a8fd5e074811028fbcf17994f",
            "4de60d21ea8fb9220d146423b490da40ccebc43bc589db79b831a47d6b063007dd03405a1b7976b623dcaa69b011ae106e7e4174385f8626e121b5994363c99f",
        ),
        (
            &ECDH_GC256B,
            "0202020202020202020202020202020202020202020202020202020202020202",
            "8383838383838383838383838383838383838383838383838383838383838383",
            "d35aa795c452450949591d60e7d5c076056d6646f3b80708cdc2e7034de85f68d1122dc32a3b986d40ff910622a06c1226d9ec3a7d3a52e0a37c282c47602a43",
            "3d2fb067e106cc9980fb8842811164ba708bbb5038d5edfbee1d5e5dfbe6f74f1931217c67c2bdf46253db9ce3487241f2dbd84e2dabdf65455851b0b19aefec",
            "985a8659d55a8d48e0e6771396580b2cdcda37e92aee1814d10e1bf2a44f0d24",
        ),
    ] {
        for (key, public, peer) in [
            (client, client_public, server_public),
            (server, server_public, client_public),
        ] {
            let key = key_from(&hex(key), algorithm);
            assert_eq!(key.compute_public_key().unwrap().as_ref(), hex(public));
            let peer = UnparsedPublicKey::new(algorithm, hex(peer));
            assert_eq!(
                agree_ephemeral(key, &peer, <[u8]>::to_vec).unwrap(),
                hex(shared)
            );
        }
    }
}

/// Fresh key pairs agree, for every algorithm; malformed and low-order
/// peer keys, and keys for another algorithm, are rejected.
#[test]
fn agreement_and_rejections() {
    let rng = SystemRandom::new();
    for algorithm in ALL {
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
            agree_ephemeral(fresh(), &UnparsedPublicKey::new(other, pa.as_ref()), |_| ()).is_err()
        );
    }
}

/// A reusable key agrees through every encoding of the peer's public key,
/// round-trips through its own encodings, and rejects foreign ones.
#[test]
fn reusable_keys_and_encodings() {
    for algorithm in ALL {
        let (a, b) = (
            PrivateKey::generate(algorithm).unwrap(),
            PrivateKey::generate(algorithm).unwrap(),
        );
        let pb = b.compute_public_key().unwrap();
        let expected = agree(
            &b,
            UnparsedPublicKey::new(algorithm, a.compute_public_key().unwrap()),
            Unspecified,
            |s| Ok(s.to_vec()),
        )
        .unwrap();
        let agree_with = |peer: &[u8]| {
            let parsed = ParsedPublicKey::try_from(UnparsedPublicKey::new(algorithm, peer))?;
            assert_eq!(parsed.as_ref(), peer);
            let secret = agree(&a, parsed.clone(), Unspecified, |s| Ok(s.to_vec()))?;
            assert_eq!(secret, expected);
            Ok::<_, Unspecified>(parsed.format())
        };

        let spki: PublicKeyX509Der<'_> = pb.as_der().unwrap();
        assert_eq!(agree_with(&spki), Ok(ParsedPublicKeyFormat::X509));
        let raw_bytes = |key: &PrivateKey| -> std::vec::Vec<u8> {
            if algorithm.id.is_ecdh() {
                let be: EcPrivateKeyBin<'_> = key.as_be_bytes().unwrap();
                be.to_vec()
            } else if key.gost_curve().is_some() {
                key.bytes().to_vec()
            } else if algorithm == &X25519 {
                let seed: Curve25519SeedBin<'_> = key.as_be_bytes().unwrap();
                seed.to_vec()
            } else {
                let seed: Curve448SeedBin<'_> = key.as_be_bytes().unwrap();
                seed.to_vec()
            }
        };
        let raw = PrivateKey::from_private_key(algorithm, &raw_bytes(&b)).unwrap();
        assert_eq!(raw.compute_public_key().unwrap().as_ref(), pb.as_ref());

        if algorithm.id.is_ecdh() {
            assert_eq!(
                agree_with(pb.as_ref()),
                Ok(ParsedPublicKeyFormat::Uncompressed)
            );
            let compressed: EcPublicKeyCompressedBin<'_> = pb.as_be_bytes().unwrap();
            assert_eq!(
                agree_with(&compressed),
                Ok(ParsedPublicKeyFormat::Compressed)
            );
            let mut hybrid = pb.as_ref().to_vec();
            hybrid[0] = 0x04 | compressed[0];
            assert_eq!(agree_with(&hybrid), Ok(ParsedPublicKeyFormat::Hybrid));
            hybrid[0] ^= 1;
            assert!(agree_with(&hybrid).is_err());

            let rfc5915: EcPrivateKeyRfc5915Der<'_> = b.as_der().unwrap();
            let pkcs8: Pkcs8V1Der<'_> = b.as_der().unwrap();
            for der in [rfc5915.as_ref(), pkcs8.as_ref()] {
                let parsed = PrivateKey::from_private_key_der(algorithm, der).unwrap();
                assert_eq!(parsed.compute_public_key().unwrap().as_ref(), pb.as_ref());
                let other = PrivateKey::from_private_key_der(&ECDH_P256K1, der);
                assert_eq!(other.is_err(), algorithm != &ECDH_P256K1);
            }
            let zero = std::vec![0; algorithm.id.private_key_len()];
            assert!(PrivateKey::from_private_key(algorithm, &zero).is_err());
        } else {
            assert_eq!(agree_with(pb.as_ref()), Ok(ParsedPublicKeyFormat::Raw));
            let der: Result<Pkcs8V1Der<'_>, _> = b.as_der();
            assert_eq!(der.is_ok(), b.gost_curve().is_some());
            if let Ok(der) = der {
                let parsed = PrivateKey::from_private_key_der(algorithm, der.as_ref()).unwrap();
                assert_eq!(parsed.compute_public_key().unwrap().as_ref(), pb.as_ref());
            }
            let seed: Result<Curve25519SeedBin<'_>, _> = b.as_be_bytes();
            assert_eq!(seed.is_ok(), algorithm == &X25519);
            let seed: Result<Curve448SeedBin<'_>, _> = b.as_be_bytes();
            assert_eq!(seed.is_ok(), algorithm == &X448);
        }

        let other = if algorithm == &X25519 { &X448 } else { &X25519 };
        let foreign = PrivateKey::generate(other).unwrap();
        let foreign = UnparsedPublicKey::new(other, foreign.compute_public_key().unwrap());
        assert_eq!(agree(&a, foreign, "error", |_| Ok(())), Err("error"));
        assert!(PrivateKey::from_private_key(algorithm, &[1]).is_err());
    }
}

/// Wycheproof's ECDH cases through [`agree`]: P-256, P-384 and P-521 peer
/// keys are bare SEC 1 points, secp256k1's and Brainpool's are SPKIs. Compressed points,
/// which `ring`'s API rejects, must be accepted here.
#[test]
fn wycheproof_agree() {
    for (file, algorithm) in [
        ("ecdh_secp256r1_ecpoint_test", &ECDH_P256),
        ("ecdh_secp384r1_ecpoint_test", &ECDH_P384),
        ("ecdh_secp521r1_ecpoint_test", &ECDH_P521),
        ("ecdh_secp256k1_test", &ECDH_P256K1),
        ("ecdh_brainpoolP256r1_test", &ECDH_BRAINPOOLP256R1),
        ("ecdh_brainpoolP384r1_test", &ECDH_BRAINPOOLP384R1),
        ("ecdh_brainpoolP512r1_test", &ECDH_BRAINPOOLP512R1),
    ] {
        for t in wycheproof(file)["testGroups"][0]["tests"]
            .as_array()
            .unwrap()
        {
            let d = fixed(
                t["private"].as_str().unwrap(),
                algorithm.id.private_key_len(),
            );
            let key = PrivateKey::from_private_key(algorithm, &d).unwrap();
            let peer = UnparsedPublicKey::new(algorithm, hex(t["public"].as_str().unwrap()));
            let secret = agree(&key, &peer, Unspecified, |s| Ok(s.to_vec())).ok();
            // The whole point: its x-coordinate is the secret, and it is on
            // the curve.
            let point = agree_point(&key, &peer, <[u8]>::to_vec).ok();
            assert_eq!(point.is_some(), secret.is_some());
            if let (Some(point), Some(secret)) = (point, &secret) {
                assert_eq!(point.get(1..=secret.len()), Some(&secret[..]));
                assert!(
                    ParsedPublicKey::try_from(&UnparsedPublicKey::new(algorithm, point)).is_ok()
                );
            }
            let expected = Some(hex(t["shared"].as_str().unwrap()));
            let id = &t["tcId"];
            let compressed = t["flags"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f == "CompressedPublic");
            match t["result"].as_str().unwrap() {
                "valid" => assert_eq!(secret, expected, "{file} tcId {id}"),
                "invalid" => assert_eq!(secret, None, "{file} tcId {id}"),
                _ if compressed => assert_eq!(secret, expected, "{file} tcId {id}"),
                _ => assert!(secret.is_none() || secret == expected, "{file} tcId {id}"),
            }
        }
    }
}

/// A damaged RFC 5915 or PKCS#8 private key never yields another key: it
/// is rejected, or loads the same one.
#[test]
fn damaged_private_keys_are_rejected() {
    use crate::encoding::{AsDer, EcPrivateKeyRfc5915Der, Pkcs8V1Der};
    for algorithm in ALL.into_iter().filter(|a| a.id.is_ecdh()) {
        let key = PrivateKey::generate(algorithm).unwrap();
        let public = key.compute_public_key().unwrap();
        let rfc5915: EcPrivateKeyRfc5915Der<'_> = key.as_der().unwrap();
        let pkcs8: Pkcs8V1Der<'_> = key.as_der().unwrap();
        for der in [rfc5915.as_ref(), pkcs8.as_ref()] {
            for bad in damaged(der, 150) {
                if let Ok(loaded) = PrivateKey::from_private_key_der(algorithm, &bad) {
                    assert_eq!(
                        loaded.compute_public_key().unwrap().as_ref(),
                        public.as_ref(),
                        "{algorithm:?}: {bad:02x?} loaded as another key"
                    );
                }
            }
        }
    }
}
