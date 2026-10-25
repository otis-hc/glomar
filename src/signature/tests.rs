use super::*;
use crate::rand::SystemRandom;
use crate::test_vectors::{checked_spki, hex, wycheproof};
use std::vec::Vec;

/// Every Wycheproof ECDSA case, DER and P1363: valid signatures verify,
/// invalid ones (BER, wrong lengths, out-of-range `r` and `s`, ...) do not.
#[test]
fn wycheproof_ecdsa() {
    for (file, algorithm) in [
        ("ecdsa_secp256r1_sha256_test", &ECDSA_P256_SHA256_ASN1),
        (
            "ecdsa_secp256r1_sha256_p1363_test",
            &ECDSA_P256_SHA256_FIXED,
        ),
        ("ecdsa_secp384r1_sha256_test", &ECDSA_P384_SHA256_ASN1),
        ("ecdsa_secp384r1_sha384_test", &ECDSA_P384_SHA384_ASN1),
        (
            "ecdsa_secp384r1_sha384_p1363_test",
            &ECDSA_P384_SHA384_FIXED,
        ),
        ("ecdsa_secp521r1_sha512_test", &ECDSA_P521_SHA512_ASN1),
        (
            "ecdsa_secp521r1_sha512_p1363_test",
            &ECDSA_P521_SHA512_FIXED,
        ),
        ("ecdsa_secp256k1_sha256_test", &ECDSA_P256K1_SHA256_ASN1),
        (
            "ecdsa_secp256k1_sha256_p1363_test",
            &ECDSA_P256K1_SHA256_FIXED,
        ),
    ] {
        let json = wycheproof(file);
        let mut valid = 0;
        for group in json["testGroups"].as_array().unwrap() {
            let key = hex(group["publicKey"]["uncompressed"].as_str().unwrap());
            let parsed = ParsedPublicKey::new(algorithm, checked_spki(algorithm, &key, group)).ok();
            let key = UnparsedPublicKey::new(algorithm, &key);
            for t in group["tests"].as_array().unwrap() {
                let (msg, sig) = (
                    hex(t["msg"].as_str().unwrap()),
                    hex(t["sig"].as_str().unwrap()),
                );
                let ok = key.verify(&msg, &sig).is_ok();
                let parsed_ok = parsed
                    .as_ref()
                    .is_some_and(|k| k.verify_sig(&msg, &sig).is_ok());
                assert_eq!(ok, parsed_ok, "{file} tcId {}", t["tcId"]);
                match t["result"].as_str().unwrap() {
                    "valid" => {
                        assert!(ok, "{file} tcId {}", t["tcId"]);
                        valid += 1;
                    }
                    "invalid" => assert!(!ok, "{file} tcId {}", t["tcId"]),
                    _ => {}
                }
            }
        }
        assert!(valid > 50, "{file}: {valid} valid cases");
    }
}

/// With `ring` on P-256 and P-384: each side reads the other's PKCS#8
/// documents with the same public key, and verifies the other's signatures
/// in both formats.
#[test]
fn matches_ring() {
    use ring::signature::{self as theirs, KeyPair as _};
    let rng = SystemRandom::new();
    let ring_rng = ring::rand::SystemRandom::new();
    for (ours, ring_alg, ours_verify, ring_verify) in [
        (
            &ECDSA_P256_SHA256_ASN1_SIGNING,
            &theirs::ECDSA_P256_SHA256_ASN1_SIGNING,
            &ECDSA_P256_SHA256_ASN1,
            &theirs::ECDSA_P256_SHA256_ASN1,
        ),
        (
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            &theirs::ECDSA_P256_SHA256_FIXED_SIGNING,
            &ECDSA_P256_SHA256_FIXED,
            &theirs::ECDSA_P256_SHA256_FIXED,
        ),
        (
            &ECDSA_P384_SHA384_ASN1_SIGNING,
            &theirs::ECDSA_P384_SHA384_ASN1_SIGNING,
            &ECDSA_P384_SHA384_ASN1,
            &theirs::ECDSA_P384_SHA384_ASN1,
        ),
        (
            &ECDSA_P384_SHA384_FIXED_SIGNING,
            &theirs::ECDSA_P384_SHA384_FIXED_SIGNING,
            &ECDSA_P384_SHA384_FIXED,
            &theirs::ECDSA_P384_SHA384_FIXED,
        ),
    ] {
        let msg: Vec<u8> = (0..rand::random_range(0..200))
            .map(|_| rand::random())
            .collect();

        let doc = EcdsaKeyPair::generate_pkcs8(ours, &rng).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(ours, doc.as_ref(), &rng).unwrap();
        let ring_key = theirs::EcdsaKeyPair::from_pkcs8(ring_alg, doc.as_ref(), &ring_rng).unwrap();
        assert_eq!(key.public_key().as_ref(), ring_key.public_key().as_ref());
        let sig = key.sign(&rng, &msg).unwrap();
        theirs::UnparsedPublicKey::new(ring_verify, key.public_key().as_ref())
            .verify(&msg, sig.as_ref())
            .unwrap();

        let ring_doc = theirs::EcdsaKeyPair::generate_pkcs8(ring_alg, &ring_rng).unwrap();
        let ring_key =
            theirs::EcdsaKeyPair::from_pkcs8(ring_alg, ring_doc.as_ref(), &ring_rng).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(ours, ring_doc.as_ref(), &rng).unwrap();
        assert_eq!(key.public_key().as_ref(), ring_key.public_key().as_ref());
        let ring_sig = ring_key.sign(&ring_rng, &msg).unwrap();
        let peer = UnparsedPublicKey::new(ours_verify, ring_key.public_key().as_ref());
        peer.verify(&msg, ring_sig.as_ref()).unwrap();
    }
}

/// Every signing algorithm, and Ed448, round-trips through PKCS#8, signs
/// verifiably, and rejects another message, a mismatched public key and
/// another curve's document.
#[test]
fn round_trips() {
    let rng = SystemRandom::new();
    for alg in [
        &ECDSA_P256_SHA256_FIXED_SIGNING,
        &ECDSA_P384_SHA384_ASN1_SIGNING,
        &ECDSA_P521_SHA512_FIXED_SIGNING,
        &ECDSA_P521_SHA512_ASN1_SIGNING,
        &ECDSA_P256K1_SHA256_FIXED_SIGNING,
        &ECDSA_P256K1_SHA256_ASN1_SIGNING,
    ] {
        let doc = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(alg, doc.as_ref(), &rng).unwrap();
        let sig = key.sign(&rng, b"message").unwrap();
        let peer = UnparsedPublicKey::new(alg.0, key.public_key().as_ref());
        assert!(peer.verify(b"message", sig.as_ref()).is_ok());
        assert!(peer.verify(b"massage", sig.as_ref()).is_err());

        let other = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
        let other = EcdsaKeyPair::from_pkcs8(alg, other.as_ref(), &rng).unwrap();
        assert!(
            UnparsedPublicKey::new(alg.0, other.public_key().as_ref())
                .verify(b"message", sig.as_ref())
                .is_err()
        );
        let private =
            crate::pkcs8::parse_ec(doc.as_ref(), alg.curve.oid(), alg.curve.len()).unwrap();
        assert!(
            EcdsaKeyPair::from_private_key_and_public_key(
                alg,
                private.private_key(),
                other.public_key().as_ref(),
                &rng
            )
            .is_err()
        );
        let wrong_curve = if alg.curve.len() == 32 {
            &ECDSA_P384_SHA384_FIXED_SIGNING
        } else {
            &ECDSA_P256_SHA256_FIXED_SIGNING
        };
        assert!(EcdsaKeyPair::from_pkcs8(wrong_curve, doc.as_ref(), &rng).is_err());
    }

    let doc = Ed448KeyPair::generate_pkcs8(&rng).unwrap();
    let key = Ed448KeyPair::from_pkcs8(doc.as_ref()).unwrap();
    let sig = key.sign(b"message");
    let peer = UnparsedPublicKey::new(&ED448, key.public_key().as_ref());
    assert!(peer.verify(b"message", sig.as_ref()).is_ok());
    assert!(peer.verify(b"massage", sig.as_ref()).is_err());
    assert!(
        UnparsedPublicKey::new(&ED25519, key.public_key().as_ref())
            .verify(b"message", sig.as_ref())
            .is_err()
    );
}

/// ECDSA keys export as SEC 1 integers and points, RFC 5915, PKCS#8 (which
/// `ring` reads) and SPKI, and each export imports back to the same key.
#[test]
fn ecdsa_keys_export_and_import() {
    use crate::encoding::{
        AsBigEndian, AsDer, EcPrivateKeyBin, EcPrivateKeyRfc5915Der, EcPublicKeyCompressedBin,
        EcPublicKeyUncompressedBin,
    };
    let rng = SystemRandom::new();
    for (alg, ring_alg) in [
        (
            &ECDSA_P256_SHA256_ASN1_SIGNING,
            Some(&ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING),
        ),
        (
            &ECDSA_P384_SHA384_FIXED_SIGNING,
            Some(&ring::signature::ECDSA_P384_SHA384_FIXED_SIGNING),
        ),
        (&ECDSA_P521_SHA512_ASN1_SIGNING, None),
        (&ECDSA_P256K1_SHA256_FIXED_SIGNING, None),
    ] {
        let key = EcdsaKeyPair::generate(alg).unwrap();
        let public = key.public_key().as_ref();

        let rfc5915: EcPrivateKeyRfc5915Der<'_> = key.private_key().as_der().unwrap();
        let pkcs8 = key.to_pkcs8v1().unwrap();
        for der in [rfc5915.as_ref(), pkcs8.as_ref()] {
            let imported = EcdsaKeyPair::from_private_key_der(alg, der).unwrap();
            assert_eq!(imported.public_key().as_ref(), public);
        }
        let wrong_curve = if alg.curve.len() == 48 {
            &ECDSA_P256_SHA256_FIXED_SIGNING
        } else {
            &ECDSA_P384_SHA384_FIXED_SIGNING
        };
        assert!(EcdsaKeyPair::from_private_key_der(wrong_curve, rfc5915.as_ref()).is_err());
        if let Some(ring_alg) = ring_alg {
            use ring::signature::KeyPair as _;
            let ring_rng = ring::rand::SystemRandom::new();
            let theirs =
                ring::signature::EcdsaKeyPair::from_pkcs8(ring_alg, pkcs8.as_ref(), &ring_rng)
                    .unwrap();
            assert_eq!(theirs.public_key().as_ref(), public);
        }

        let d: EcPrivateKeyBin<'_> = key.private_key().as_be_bytes().unwrap();
        assert!(
            EcdsaKeyPair::from_private_key_and_public_key(alg, d.as_ref(), public, &rng).is_ok()
        );
        let uncompressed: EcPublicKeyUncompressedBin<'_> = key.public_key().as_be_bytes().unwrap();
        assert_eq!(uncompressed.as_ref(), public);
        let compressed: EcPublicKeyCompressedBin<'_> = key.public_key().as_be_bytes().unwrap();
        let (x, y) = public[1..].split_at(alg.curve.len());
        assert_eq!(compressed.as_ref()[0], 2 | (y[y.len() - 1] & 1));
        assert_eq!(&compressed.as_ref()[1..], x);

        let spki = key.public_key().as_der().unwrap();
        let peer = ParsedPublicKey::new(alg.0, spki.as_ref()).unwrap();
        let msg: [u8; 32] = rand::random();
        peer.verify_sig(&msg, key.sign(&rng, &msg).unwrap().as_ref())
            .unwrap();
        assert!(ParsedPublicKey::new(wrong_curve.0, spki.as_ref()).is_err());
    }
}

/// Wycheproof's `EdDSA` keys parse from SPKI as from raw bytes, and verify
/// through [`ParsedPublicKey`] as the vectors say.
#[test]
fn eddsa_spki_wycheproof() {
    for (file, algorithm) in [("ed25519_test", &ED25519), ("ed448_test", &ED448)] {
        let json = wycheproof(file);
        for group in json["testGroups"].as_array().unwrap() {
            let raw = hex(group["publicKey"]["pk"].as_str().unwrap());
            let parsed =
                ParsedPublicKey::new(algorithm, checked_spki(algorithm, &raw, group)).unwrap();
            for t in group["tests"].as_array().unwrap() {
                let (msg, sig) = (
                    hex(t["msg"].as_str().unwrap()),
                    hex(t["sig"].as_str().unwrap()),
                );
                let ok = parsed.verify_sig(&msg, &sig).is_ok();
                match t["result"].as_str().unwrap() {
                    "valid" => assert!(ok, "{file} tcId {}", t["tcId"]),
                    "invalid" => assert!(!ok, "{file} tcId {}", t["tcId"]),
                    _ => {}
                }
            }
        }
    }
}
