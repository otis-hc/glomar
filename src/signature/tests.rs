use super::*;
use crate::rand::SystemRandom;
use crate::test_vectors::{hex, wycheproof};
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
            let key = UnparsedPublicKey::new(algorithm, &key);
            for t in group["tests"].as_array().unwrap() {
                let (msg, sig) = (
                    hex(t["msg"].as_str().unwrap()),
                    hex(t["sig"].as_str().unwrap()),
                );
                let ok = key.verify(&msg, &sig).is_ok();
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
