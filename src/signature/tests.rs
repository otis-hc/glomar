use super::*;
use crate::rand::SystemRandom;
use crate::test_vectors::{checked_spki, damaged, hex, wycheproof};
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
        (
            "ecdsa_brainpoolP256r1_sha256_test",
            &ECDSA_BRAINPOOLP256R1_SHA256_ASN1,
        ),
        (
            "ecdsa_brainpoolP256r1_sha256_p1363_test",
            &ECDSA_BRAINPOOLP256R1_SHA256_FIXED,
        ),
        (
            "ecdsa_brainpoolP384r1_sha384_test",
            &ECDSA_BRAINPOOLP384R1_SHA384_ASN1,
        ),
        (
            "ecdsa_brainpoolP384r1_sha384_p1363_test",
            &ECDSA_BRAINPOOLP384R1_SHA384_FIXED,
        ),
        (
            "ecdsa_brainpoolP512r1_sha512_test",
            &ECDSA_BRAINPOOLP512R1_SHA512_ASN1,
        ),
        (
            "ecdsa_brainpoolP512r1_sha512_p1363_test",
            &ECDSA_BRAINPOOLP512R1_SHA512_FIXED,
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

/// Wycheproof's Brainpool ECDSA with SHA-3, which glomar pairs only with
/// fixed-length signatures (OpenPGP's): a DER signature that does not parse
/// strictly fails, one that does verifies as `r || s`.
#[test]
fn wycheproof_brainpool_sha3() {
    for (file, algorithm) in [
        (
            "ecdsa_brainpoolP256r1_sha3_256_test",
            &ECDSA_BRAINPOOLP256R1_SHA3_256_FIXED,
        ),
        (
            "ecdsa_brainpoolP512r1_sha3_512_test",
            &ECDSA_BRAINPOOLP512R1_SHA3_512_FIXED,
        ),
    ] {
        let mut valid = 0;
        for group in wycheproof(file)["testGroups"].as_array().unwrap() {
            let key = hex(group["publicKey"]["uncompressed"].as_str().unwrap());
            let len = (key.len() - 1) >> 1;
            let key = UnparsedPublicKey::new(algorithm, &key);
            for t in group["tests"].as_array().unwrap() {
                let msg = hex(t["msg"].as_str().unwrap());
                let mut fixed = std::vec![0; 2 * len];
                let (r, s) = fixed.split_at_mut(len);
                let ok = ecdsa::parse_asn1(&hex(t["sig"].as_str().unwrap()), r, s).is_some()
                    && key.verify(&msg, &fixed).is_ok();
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

/// The curve and hash pairings only `aws-lc-rs` has: it verifies our
/// signatures, and we verify its own where it signs. Verification-only
/// pairings sign through an internal `EcdsaSigningAlgorithm`.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[test]
fn matches_aws_lc_rs() {
    use aws_lc_rs::signature as theirs;
    for (ours, aws) in [
        (&ECDSA_P256_SHA1_ASN1, &theirs::ECDSA_P256_SHA1_ASN1),
        (&ECDSA_P256_SHA512_ASN1, &theirs::ECDSA_P256_SHA512_ASN1),
        (&ECDSA_P384_SHA512_ASN1, &theirs::ECDSA_P384_SHA512_ASN1),
        (&ECDSA_P521_SHA1_ASN1, &theirs::ECDSA_P521_SHA1_ASN1),
        (&ECDSA_P521_SHA1_FIXED, &theirs::ECDSA_P521_SHA1_FIXED),
    ] {
        let signing = std::boxed::Box::leak(std::boxed::Box::new(EcdsaSigningAlgorithm(ours)));
        cross_check_aws_lc_rs(signing, aws, None);
    }
    for (ours, aws) in [
        (
            &ECDSA_P521_SHA224_FIXED_SIGNING,
            &theirs::ECDSA_P521_SHA224_FIXED_SIGNING,
        ),
        (
            &ECDSA_P521_SHA224_ASN1_SIGNING,
            &theirs::ECDSA_P521_SHA224_ASN1_SIGNING,
        ),
        (
            &ECDSA_P521_SHA256_FIXED_SIGNING,
            &theirs::ECDSA_P521_SHA256_FIXED_SIGNING,
        ),
        (
            &ECDSA_P521_SHA256_ASN1_SIGNING,
            &theirs::ECDSA_P521_SHA256_ASN1_SIGNING,
        ),
        (
            &ECDSA_P521_SHA384_FIXED_SIGNING,
            &theirs::ECDSA_P521_SHA384_FIXED_SIGNING,
        ),
        (
            &ECDSA_P521_SHA384_ASN1_SIGNING,
            &theirs::ECDSA_P521_SHA384_ASN1_SIGNING,
        ),
        (
            &ECDSA_P384_SHA3_384_FIXED_SIGNING,
            &theirs::ECDSA_P384_SHA3_384_FIXED_SIGNING,
        ),
        (
            &ECDSA_P384_SHA3_384_ASN1_SIGNING,
            &theirs::ECDSA_P384_SHA3_384_ASN1_SIGNING,
        ),
        (
            &ECDSA_P521_SHA3_512_FIXED_SIGNING,
            &theirs::ECDSA_P521_SHA3_512_FIXED_SIGNING,
        ),
        (
            &ECDSA_P521_SHA3_512_ASN1_SIGNING,
            &theirs::ECDSA_P521_SHA3_512_ASN1_SIGNING,
        ),
        (
            &ECDSA_P256K1_SHA3_256_FIXED_SIGNING,
            &theirs::ECDSA_P256K1_SHA3_256_FIXED_SIGNING,
        ),
        (
            &ECDSA_P256K1_SHA3_256_ASN1_SIGNING,
            &theirs::ECDSA_P256K1_SHA3_256_ASN1_SIGNING,
        ),
    ] {
        cross_check_aws_lc_rs(ours, aws, Some(aws));
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn cross_check_aws_lc_rs(
    ours: &'static EcdsaSigningAlgorithm,
    aws_verify: &'static aws_lc_rs::signature::EcdsaVerificationAlgorithm,
    aws_signing: Option<&'static aws_lc_rs::signature::EcdsaSigningAlgorithm>,
) {
    use aws_lc_rs::signature::{self as theirs, KeyPair as _};
    let rng = SystemRandom::new();
    let msg: Vec<u8> = (0..rand::random_range(0..200))
        .map(|_| rand::random())
        .collect();
    let doc = EcdsaKeyPair::generate_pkcs8(ours, &rng).unwrap();
    let key = EcdsaKeyPair::from_pkcs8(ours, doc.as_ref(), &rng).unwrap();
    let sig = key.sign(&rng, &msg).unwrap();
    let aws_peer = theirs::UnparsedPublicKey::new(aws_verify, key.public_key().as_ref());
    aws_peer.verify(&msg, sig.as_ref()).unwrap();
    assert!(aws_peer.verify(b"other", sig.as_ref()).is_err());

    if let Some(aws_signing) = aws_signing {
        let aws_key = theirs::EcdsaKeyPair::from_pkcs8(aws_signing, doc.as_ref()).unwrap();
        let aws_sig = aws_key
            .sign(&aws_lc_rs::rand::SystemRandom::new(), &msg)
            .unwrap();
        UnparsedPublicKey::new(ours.0, aws_key.public_key().as_ref())
            .verify(&msg, aws_sig.as_ref())
            .unwrap();
    }
}

/// Signing and verifying a precomputed digest interoperates with
/// `aws-lc-rs`, and a digest of another hash is refused.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[test]
fn ecdsa_digest_matches_aws_lc_rs() {
    use aws_lc_rs::signature::{self as theirs, KeyPair as _};
    let rng = SystemRandom::new();
    let msg: Vec<u8> = (0..rand::random_range(0..200))
        .map(|_| rand::random())
        .collect();
    let alg = &ECDSA_P384_SHA384_ASN1_SIGNING;
    let doc = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
    let key = EcdsaKeyPair::from_pkcs8(alg, doc.as_ref(), &rng).unwrap();
    let aws_key =
        theirs::EcdsaKeyPair::from_pkcs8(&theirs::ECDSA_P384_SHA384_ASN1_SIGNING, doc.as_ref())
            .unwrap();
    let digest = crate::digest::digest(&crate::digest::SHA384, &msg);
    let aws_digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA384, &msg);

    let sig = key.sign_digest(&digest).unwrap();
    theirs::UnparsedPublicKey::new(&theirs::ECDSA_P384_SHA384_ASN1, aws_key.public_key())
        .verify_digest(&aws_digest, sig.as_ref())
        .unwrap();
    let aws_sig = aws_key.sign_digest(&aws_digest).unwrap();
    let peer = UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, key.public_key().as_ref());
    peer.verify_digest(&digest, aws_sig.as_ref()).unwrap();
    peer.parse()
        .unwrap()
        .verify_digest_sig(&digest, aws_sig.as_ref())
        .unwrap();

    let sha256 = crate::digest::digest(&crate::digest::SHA256, &msg);
    assert!(key.sign_digest(&sha256).is_err());
    assert!(peer.verify_digest(&sha256, aws_sig.as_ref()).is_err());
}

/// The OpenPGP-only pairings sign the leftmost field-size bytes of their
/// digest, as `aws-lc-rs` verifies them under the curve's native hash; a
/// digest of another hash is refused.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[test]
fn ecdsa_openpgp_pairings_truncate_like_aws_lc_rs() {
    use crate::digest as d;
    use aws_lc_rs::{digest as ad, signature as theirs};
    let rng = SystemRandom::new();
    let msg: Vec<u8> = (0..rand::random_range(0..200))
        .map(|_| rand::random())
        .collect();
    let p256 = (&theirs::ECDSA_P256_SHA256_FIXED, &ad::SHA256);
    let p384 = (&theirs::ECDSA_P384_SHA384_FIXED, &ad::SHA384);
    let k256 = (&theirs::ECDSA_P256K1_SHA256_FIXED, &ad::SHA256);
    for (ours, hash, (aws, aws_hash)) in [
        (&ECDSA_P256_SHA384_FIXED_SIGNING, &d::SHA384, p256),
        (&ECDSA_P256_SHA512_FIXED_SIGNING, &d::SHA512, p256),
        (&ECDSA_P256_SHA3_256_FIXED_SIGNING, &d::SHA3_256, p256),
        (&ECDSA_P256_SHA3_512_FIXED_SIGNING, &d::SHA3_512, p256),
        (&ECDSA_P384_SHA512_FIXED_SIGNING, &d::SHA512, p384),
        (&ECDSA_P384_SHA3_512_FIXED_SIGNING, &d::SHA3_512, p384),
        (&ECDSA_P256K1_SHA384_FIXED_SIGNING, &d::SHA384, k256),
        (&ECDSA_P256K1_SHA512_FIXED_SIGNING, &d::SHA512, k256),
        (&ECDSA_P256K1_SHA3_512_FIXED_SIGNING, &d::SHA3_512, k256),
    ] {
        let key = EcdsaKeyPair::generate(ours).unwrap();
        let sig = key.sign(&rng, &msg).unwrap();
        let digest = d::digest(hash, &msg);
        let peer = UnparsedPublicKey::new(ours.0, key.public_key().as_ref());
        peer.verify(&msg, sig.as_ref()).unwrap();
        peer.verify_digest(&digest, sig.as_ref()).unwrap();
        assert!(peer.verify(b"other", sig.as_ref()).is_err());
        assert!(key.sign_digest(&d::digest(&d::SHA224, &msg)).is_err());

        let truncated = &digest.as_ref()[..aws_hash.output_len()];
        let aws_digest = ad::Digest::import_less_safe(truncated, aws_hash).unwrap();
        theirs::UnparsedPublicKey::new(aws, key.public_key().as_ref())
            .verify_digest(&aws_digest, sig.as_ref())
            .unwrap();
    }

    // A digest shorter than the curve is its integer as is, as is the same
    // digest zero-padded on the left to the curve's own hash.
    for (ours, hash, aws, aws_hash) in [
        (
            &ECDSA_P384_SHA256_FIXED,
            &d::SHA256,
            &theirs::ECDSA_P384_SHA384_FIXED_SIGNING,
            &ad::SHA384,
        ),
        (
            &ECDSA_P384_SHA3_256_FIXED,
            &d::SHA3_256,
            &theirs::ECDSA_P384_SHA384_FIXED_SIGNING,
            &ad::SHA384,
        ),
        (
            &ECDSA_P521_SHA3_256_FIXED,
            &d::SHA3_256,
            &theirs::ECDSA_P521_SHA512_FIXED_SIGNING,
            &ad::SHA512,
        ),
    ] {
        use aws_lc_rs::signature::KeyPair as _;
        let aws_key = theirs::EcdsaKeyPair::generate(aws).unwrap();
        let digest = d::digest(hash, &msg);
        let mut padded = std::vec![0; aws_hash.output_len() - digest.as_ref().len()];
        padded.extend_from_slice(digest.as_ref());
        let sig = aws_key
            .sign_digest(&ad::Digest::import_less_safe(&padded, aws_hash).unwrap())
            .unwrap();
        let peer = UnparsedPublicKey::new(ours, aws_key.public_key().as_ref());
        peer.verify(&msg, sig.as_ref()).unwrap();
        assert!(peer.verify(b"other", sig.as_ref()).is_err());
    }
}

/// The Brainpool composites' shorter digests verify as the same digest
/// zero-padded on the left to the curve's own hash, signed by glomar (no
/// reference implements Brainpool).
#[test]
fn ecdsa_brainpool_short_digests() {
    use crate::digest as d;
    let msg: [u8; 32] = rand::random();
    for (ours, hash, signer, own) in [
        (
            &ECDSA_BRAINPOOLP384R1_SHA256_FIXED,
            &d::SHA256,
            &ECDSA_BRAINPOOLP384R1_SHA384_FIXED_SIGNING,
            &d::SHA384,
        ),
        (
            &ECDSA_BRAINPOOLP384R1_SHA3_256_FIXED,
            &d::SHA3_256,
            &ECDSA_BRAINPOOLP384R1_SHA384_FIXED_SIGNING,
            &d::SHA384,
        ),
        (
            &ECDSA_BRAINPOOLP512R1_SHA256_FIXED,
            &d::SHA256,
            &ECDSA_BRAINPOOLP512R1_SHA512_FIXED_SIGNING,
            &d::SHA512,
        ),
        (
            &ECDSA_BRAINPOOLP512R1_SHA384_FIXED,
            &d::SHA384,
            &ECDSA_BRAINPOOLP512R1_SHA512_FIXED_SIGNING,
            &d::SHA512,
        ),
        (
            &ECDSA_BRAINPOOLP512R1_SHA3_256_FIXED,
            &d::SHA3_256,
            &ECDSA_BRAINPOOLP512R1_SHA512_FIXED_SIGNING,
            &d::SHA512,
        ),
    ] {
        let key = EcdsaKeyPair::generate(signer).unwrap();
        let digest = d::digest(hash, &msg);
        let mut padded = std::vec![0; own.output_len() - digest.as_ref().len()];
        padded.extend_from_slice(digest.as_ref());
        let sig = key
            .sign_digest(&Digest::import_less_safe(&padded, own).unwrap())
            .unwrap();
        let peer = UnparsedPublicKey::new(ours, key.public_key().as_ref());
        peer.verify(&msg, sig.as_ref()).unwrap();
        assert!(peer.verify(b"other", sig.as_ref()).is_err());
    }
}

/// Ed25519's seed and both PKCS#8 versions are `aws-lc-rs`'s bytes for the
/// same key, and read back; digest verification is refused.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[test]
fn ed25519_exports_match_aws_lc_rs() {
    use crate::encoding::{Pkcs8V1Der, Pkcs8V2Der};
    use aws_lc_rs::encoding::AsBigEndian as _;
    let key = Ed25519KeyPair::generate().unwrap();
    let seed = key.seed().unwrap().as_be_bytes().unwrap();
    let aws = aws_lc_rs::signature::Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
    assert_eq!(
        seed.as_ref(),
        aws.seed().unwrap().as_be_bytes().unwrap().as_ref()
    );

    let (v1, v2) = (key.to_pkcs8v1().unwrap(), key.to_pkcs8().unwrap());
    assert_eq!(v1.as_ref(), aws.to_pkcs8v1().unwrap().as_ref());
    assert_eq!(v2.as_ref(), aws.to_pkcs8().unwrap().as_ref());
    let as_v1: Pkcs8V1Der<'_> = key.as_der().unwrap();
    let as_v2: Pkcs8V2Der<'_> = key.as_der().unwrap();
    assert_eq!((&*as_v1, &*as_v2), (v1.as_ref(), v2.as_ref()));
    for doc in [&v1, &v2] {
        let back = Ed25519KeyPair::from_pkcs8_maybe_unchecked(doc.as_ref()).unwrap();
        assert_eq!(back.public_key(), key.public_key());
    }

    let sig = key.try_sign(b"message").unwrap();
    let peer = UnparsedPublicKey::new(&ED25519, key.public_key().as_ref());
    peer.verify(b"message", sig.as_ref()).unwrap();
    let digest = crate::digest::digest(&crate::digest::SHA512, b"message");
    assert!(peer.verify_digest(&digest, sig.as_ref()).is_err());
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
        &ECDSA_BRAINPOOLP256R1_SHA256_ASN1_SIGNING,
        &ECDSA_BRAINPOOLP384R1_SHA384_FIXED_SIGNING,
        &ECDSA_BRAINPOOLP512R1_SHA512_ASN1_SIGNING,
        &SM2_SM3_ASN1_SIGNING,
        &SM2_SM3_FIXED_SIGNING,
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
    let reseeded = Ed448KeyPair::from_seed_unchecked(&key.seed_bytes().unwrap()).unwrap();
    assert_eq!(reseeded.public_key().as_ref(), key.public_key().as_ref());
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
        (&ECDSA_BRAINPOOLP512R1_SHA512_FIXED_SIGNING, None),
        (&SM2_SM3_ASN1_SIGNING, None),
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
        let from_scalar = EcdsaKeyPair::from_private_key(alg, &d).unwrap();
        assert_eq!(from_scalar.public_key().as_ref(), public);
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

/// Every serialization of a generated key pair restores it, and its
/// signatures verify from the raw key and the SPKI. SLH-DSA's small (`s`)
/// sets are left to the ACVP tests: seconds a key in debug builds.
#[test]
fn pqdsa_round_trips() {
    use crate::encoding::{AsRawBytes, Pkcs8V1Der, PqdsaPrivateKeyRaw, PqdsaSeedRaw};
    for (alg, verification) in [
        (&ML_DSA_44_SIGNING, &ML_DSA_44),
        (&ML_DSA_65_SIGNING, &ML_DSA_65),
        (&ML_DSA_87_SIGNING, &ML_DSA_87),
        (&SLH_DSA_SHA2_128F_SIGNING, &SLH_DSA_SHA2_128F),
        (&SLH_DSA_SHA2_192F_SIGNING, &SLH_DSA_SHA2_192F),
        (&SLH_DSA_SHAKE_256F_SIGNING, &SLH_DSA_SHAKE_256F),
    ] {
        let key = PqdsaKeyPair::generate(alg).unwrap();
        let public = key.public_key().as_ref().to_vec();
        assert_eq!(public.len(), alg.public_key_len());

        let pkcs8 = key.to_pkcs8v1().unwrap();
        let der: Pkcs8V1Der<'_> = key.private_key().as_der().unwrap();
        assert_eq!(der.as_ref(), pkcs8.as_ref());
        let raw: PqdsaPrivateKeyRaw<'_> = key.private_key().as_raw_bytes().unwrap();
        let seed: PqdsaSeedRaw<'_> = key.private_key().as_raw_bytes().unwrap();
        assert_eq!(seed.len(), alg.seed_len());
        let from_raw = PqdsaKeyPair::from_raw_private_key(alg, raw.as_ref()).unwrap();
        for restored in [
            PqdsaKeyPair::from_pkcs8(alg, pkcs8.as_ref()).unwrap(),
            PqdsaKeyPair::from_seed(alg, &seed).unwrap(),
        ] {
            assert_eq!(restored.public_key().as_ref(), public, "{alg:?}");
        }
        assert_eq!(from_raw.public_key().as_ref(), public, "{alg:?}");
        let no_seed: Result<PqdsaSeedRaw<'_>, _> = from_raw.private_key().as_raw_bytes();
        assert!(no_seed.is_err());

        let msg: [u8; 32] = rand::random();
        let mut sig = std::vec![0; alg.signature_len()];
        assert!(key.sign(&msg, &mut sig[1..]).is_err());
        assert_eq!(key.sign(&msg, &mut sig).unwrap(), alg.signature_len());
        let spki = key.public_key().as_der().unwrap();
        for encoded in [&public[..], spki.as_ref()] {
            let peer = UnparsedPublicKey::new(verification, encoded);
            peer.verify(&msg, &sig).unwrap();
            peer.parse().unwrap().verify_sig(&msg, &sig).unwrap();
            assert!(peer.verify(&msg[1..], &sig).is_err(), "{alg:?}");
        }

        // A context separates signatures; 255 bytes is the most it can be.
        let ctx: Vec<u8> = (0..rand::random_range(1..=255))
            .map(|_| rand::random())
            .collect();
        key.sign_with_context(&msg, &ctx, &mut sig).unwrap();
        verification
            .verify_with_context(&public, &msg, &ctx, &sig)
            .unwrap();
        assert!(
            verification
                .verify_with_context(&public, &msg, &[], &sig)
                .is_err()
        );
        assert!(
            verification
                .verify_with_context(&public, &msg, &ctx[1..], &sig)
                .is_err()
        );
        assert!(key.sign_with_context(&msg, &[0; 256], &mut sig).is_err());
    }
}

/// RFC 9881 §6's three private key forms, and its Appendix C.1.1.1 seed
/// document.
#[test]
fn ml_dsa_pkcs8_forms() {
    use crate::encoding::{AsRawBytes, PqdsaPrivateKeyRaw};
    let alg = &ML_DSA_44_SIGNING;
    let seed: [u8; 32] = core::array::from_fn(|i| u8::try_from(i).unwrap());
    let key = PqdsaKeyPair::from_seed(alg, &seed).unwrap();
    let mut seed_doc = hex("3034020100300b06096086480165030403110422 8020"
        .replace(' ', "")
        .as_str());
    seed_doc.extend(seed);
    assert_eq!(key.to_pkcs8v1().unwrap().as_ref(), seed_doc);

    let expanded: PqdsaPrivateKeyRaw<'_> = key.private_key().as_raw_bytes().unwrap();
    let expanded: &[u8] = expanded.as_ref();
    // A v1 document around `private_key`, with two-byte DER lengths.
    let tlv = |tag: u8, value: &[u8]| {
        let len = u16::try_from(value.len()).unwrap().to_be_bytes();
        [&[tag, 0x82][..], &len, value].concat()
    };
    let document = |private_key: &[u8]| {
        let algorithm = hex("020100300b0609608648016503040311");
        tlv(0x30, &[&algorithm[..], &tlv(0x04, private_key)].concat())
    };
    let both = |expanded: &[u8]| {
        tlv(
            0x30,
            &[&[0x04, 0x20][..], &seed, &tlv(0x04, expanded)].concat(),
        )
    };
    for form in [tlv(0x04, expanded), both(expanded)] {
        let restored = PqdsaKeyPair::from_pkcs8(alg, &document(&form)).unwrap();
        assert_eq!(restored.public_key().as_ref(), key.public_key().as_ref());
    }
    let mut tampered = expanded.to_vec();
    tampered[100] ^= 1;
    assert!(PqdsaKeyPair::from_pkcs8(alg, &document(&both(&tampered))).is_err());
    assert!(PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, &seed_doc).is_err());
    // An expanded key carries no seed to serialize, as in `aws-lc-rs`.
    let from_raw = PqdsaKeyPair::from_raw_private_key(alg, expanded).unwrap();
    assert!(from_raw.to_pkcs8v1().is_err());
}

/// An expanded ML-DSA key is checked against itself: a change to any byte
/// after `K` (`tr`, `s1`, `s2` or `t0`) is rejected. `K` only seeds
/// signing, so nothing can check it.
#[test]
fn slh_dsa_rejects_a_wrong_root() {
    let alg = &SLH_DSA_SHA2_128F_SIGNING;
    let key = PqdsaKeyPair::generate(alg).unwrap();
    let raw: crate::encoding::PqdsaPrivateKeyRaw<'_> =
        crate::encoding::AsRawBytes::as_raw_bytes(&key.private_key()).unwrap();
    let mut raw = Vec::from(raw.as_ref());
    assert!(PqdsaKeyPair::from_raw_private_key(alg, &raw).is_ok());
    *raw.last_mut().unwrap() ^= 1;
    assert!(PqdsaKeyPair::from_raw_private_key(alg, &raw).is_err());
}

#[test]
fn ml_dsa_rejects_inconsistent_expanded_keys() {
    use crate::encoding::{AsRawBytes, PqdsaPrivateKeyRaw};
    for alg in [&ML_DSA_44_SIGNING, &ML_DSA_65_SIGNING, &ML_DSA_87_SIGNING] {
        let key = PqdsaKeyPair::generate(alg).unwrap();
        let expanded: PqdsaPrivateKeyRaw<'_> = key.private_key().as_raw_bytes().unwrap();
        let mut tampered = expanded.as_ref().to_vec();
        let i = rand::random_range(64..tampered.len());
        tampered[i] ^= rand::random_range(1..=u8::MAX);
        assert!(
            PqdsaKeyPair::from_raw_private_key(alg, &tampered).is_err(),
            "{alg:?} byte {i}"
        );
    }
}

/// Wycheproof's ML-DSA keys parse from SPKI as from raw bytes, and their
/// empty-context cases verify through [`ParsedPublicKey`] as the vectors
/// say.
#[test]
fn ml_dsa_spki_wycheproof() {
    for (file, algorithm) in [
        ("mldsa_44_verify_test", &ML_DSA_44),
        ("mldsa_65_verify_test", &ML_DSA_65),
        ("mldsa_87_verify_test", &ML_DSA_87),
    ] {
        for group in wycheproof(file)["testGroups"].as_array().unwrap() {
            let raw = hex(group["publicKey"].as_str().unwrap());
            let spki = checked_spki(algorithm, &raw, group);
            let Ok(parsed) = ParsedPublicKey::new(algorithm, spki) else {
                continue;
            };
            for t in group["tests"].as_array().unwrap() {
                if t["ctx"].as_str().is_some_and(|ctx| !ctx.is_empty()) {
                    continue;
                }
                let (msg, sig) = (
                    hex(t["msg"].as_str().unwrap()),
                    hex(t["sig"].as_str().unwrap()),
                );
                let ok = parsed.verify_sig(&msg, &sig).is_ok();
                assert_eq!(ok, t["result"] == "valid", "{file} tcId {}", t["tcId"]);
            }
        }
    }
}

/// A damaged PKCS#8 document never yields another key: it is rejected, or
/// (damaged where the key does not depend on it) loads the same key pair,
/// whose signatures verify under the original public key.
#[test]
fn damaged_private_keys_are_rejected() {
    let rng = SystemRandom::new();
    let msg: [u8; 32] = rand::random();
    for alg in [
        &ECDSA_P256_SHA256_ASN1_SIGNING,
        &ECDSA_P384_SHA384_FIXED_SIGNING,
        &ECDSA_P521_SHA512_ASN1_SIGNING,
        &ECDSA_P256K1_SHA256_FIXED_SIGNING,
        &ECDSA_BRAINPOOLP256R1_SHA256_ASN1_SIGNING,
        &SM2_SM3_FIXED_SIGNING,
    ] {
        let doc = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(alg, doc.as_ref(), &rng).unwrap();
        let public = UnparsedPublicKey::new(alg.0, key.public_key().as_ref());
        for bad in damaged(doc.as_ref(), 200) {
            if let Ok(loaded) = EcdsaKeyPair::from_pkcs8(alg, &bad, &rng) {
                let sig = loaded.sign(&rng, &msg).unwrap();
                let verified = public.verify(&msg, sig.as_ref());
                assert!(
                    verified.is_ok(),
                    "{alg:?}: {bad:02x?} loaded as another key"
                );
            }
        }
    }

    let doc = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let key = Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap();
    let public = UnparsedPublicKey::new(&ED25519, key.public_key().as_ref());
    for bad in damaged(doc.as_ref(), 400) {
        if let Ok(loaded) = Ed25519KeyPair::from_pkcs8(&bad) {
            let verified = public.verify(&msg, loaded.sign(&msg).as_ref());
            assert!(
                verified.is_ok(),
                "Ed25519: {bad:02x?} loaded as another key"
            );
        }
    }
    let doc = Ed448KeyPair::generate_pkcs8(&rng).unwrap();
    let key = Ed448KeyPair::from_pkcs8(doc.as_ref()).unwrap();
    let public = UnparsedPublicKey::new(&ED448, key.public_key().as_ref());
    for bad in damaged(doc.as_ref(), 400) {
        if let Ok(loaded) = Ed448KeyPair::from_pkcs8(&bad) {
            let verified = public.verify(&msg, loaded.sign(&msg).as_ref());
            assert!(verified.is_ok(), "Ed448: {bad:02x?} loaded as another key");
        }
    }
}

/// No damaged signature, public key or message verifies, for every
/// signature family: each truncation, extension and flipped bit fails.
#[test]
fn damaged_signatures_keys_and_messages_fail() {
    let rng = SystemRandom::new();
    let msg: [u8; 32] = rand::random();
    let mut cases: Vec<(&'static dyn VerificationAlgorithm, Vec<u8>, Vec<u8>)> = Vec::new();
    for alg in [
        &ECDSA_P256_SHA256_ASN1_SIGNING,
        &ECDSA_P256_SHA256_FIXED_SIGNING,
        &ECDSA_P384_SHA384_ASN1_SIGNING,
        &ECDSA_P521_SHA512_FIXED_SIGNING,
        &ECDSA_P256K1_SHA256_ASN1_SIGNING,
        &ECDSA_BRAINPOOLP384R1_SHA384_FIXED_SIGNING,
        &ECDSA_BRAINPOOLP512R1_SHA512_ASN1_SIGNING,
        &SM2_SM3_ASN1_SIGNING,
        &SM2_SM3_FIXED_SIGNING,
    ] {
        let key = EcdsaKeyPair::generate(alg).unwrap();
        let sig = key.sign(&rng, &msg).unwrap();
        cases.push((
            alg.0,
            key.public_key().as_ref().to_vec(),
            sig.as_ref().to_vec(),
        ));
    }
    let key = Ed25519KeyPair::generate().unwrap();
    let sig = key.sign(&msg).as_ref().to_vec();
    cases.push((&ED25519, key.public_key().as_ref().to_vec(), sig));
    let key = Ed448KeyPair::generate().unwrap();
    let sig = key.sign(&msg).as_ref().to_vec();
    cases.push((&ED448, key.public_key().as_ref().to_vec(), sig));
    for (alg, verification) in [
        (&ML_DSA_65_SIGNING, &ML_DSA_65),
        (&SLH_DSA_SHA2_128F_SIGNING, &SLH_DSA_SHA2_128F),
    ] {
        let key = PqdsaKeyPair::generate(alg).unwrap();
        let mut sig = std::vec![0; alg.signature_len()];
        key.sign(&msg, &mut sig).unwrap();
        cases.push((verification, key.public_key().as_ref().to_vec(), sig));
    }

    for (alg, public, sig) in cases {
        // Both ways in: unparsed, and through a key parsed first.
        let verify = |public: &[u8], msg: &[u8], sig: &[u8]| {
            let key = UnparsedPublicKey::new(alg, public);
            let parsed = key
                .parse()
                .is_ok_and(|key| key.verify_sig(msg, sig).is_ok());
            assert_eq!(
                key.verify(msg, sig).is_ok(),
                parsed,
                "{alg:?}: the two disagree"
            );
            parsed
        };
        assert!(verify(&public, &msg, &sig), "{alg:?}");
        for bad in damaged(&sig, 64) {
            assert!(
                !verify(&public, &msg, &bad),
                "{alg:?}: signature {bad:02x?}"
            );
        }
        for bad in damaged(&public, 64) {
            assert!(!verify(&bad, &msg, &sig), "{alg:?}: public key {bad:02x?}");
        }
        for bad in damaged(&msg, 16) {
            assert!(!verify(&public, &bad, &sig), "{alg:?}: message {bad:02x?}");
        }
    }
}

/// A seed with another key's public key, or one of the wrong length, is
/// rejected for that reason.
#[test]
fn eddsa_seed_must_match_its_public_key() {
    let (seed, other): ([u8; 32], [u8; 32]) = (rand::random(), rand::random());
    let public = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
    let public = public.public_key().as_ref();
    Ed25519KeyPair::from_seed_and_public_key(&seed, public).unwrap();
    let mismatched = Ed25519KeyPair::from_seed_unchecked(&other).unwrap();
    assert_eq!(
        Ed25519KeyPair::from_seed_and_public_key(&seed, mismatched.public_key().as_ref())
            .unwrap_err(),
        KeyRejected::inconsistent_components()
    );
    assert_eq!(
        Ed25519KeyPair::from_seed_and_public_key(&seed, &public[1..]).unwrap_err(),
        KeyRejected::invalid_encoding()
    );
}

/// A Red25519 key survives export and import, an Ed25519 seed converts to
/// its Ed25519 public key, and a blinded pair signs for the blinded public
/// key alone.
#[test]
fn red25519_keys_convert_and_blind() {
    let key = Red25519KeyPair::generate().unwrap();
    let scalar = key.private_key_bytes().unwrap();
    let restored = Red25519KeyPair::from_private_key(scalar.as_ref()).unwrap();
    assert_eq!(restored.public_key().as_ref(), key.public_key().as_ref());
    assert!(Red25519KeyPair::from_private_key(&[0; 32]).is_err());
    assert!(Red25519KeyPair::from_private_key(&scalar.as_ref()[1..]).is_err());

    let seed: [u8; 32] = rand::random();
    let ed25519 = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
    let converted = Red25519KeyPair::from_ed25519_seed(&seed).unwrap();
    assert_eq!(
        converted.public_key().as_ref(),
        ed25519.public_key().as_ref()
    );

    let (alpha, msg): ([u8; 64], [u8; 32]) = (rand::random(), rand::random());
    let blinded = converted.blind(&alpha).unwrap();
    let public = Red25519KeyPair::blind_public_key(ed25519.public_key().as_ref(), &alpha).unwrap();
    assert_eq!(public.as_ref(), blinded.public_key().as_ref());
    let sig = blinded.sign(&msg);
    let verify = |key: &[u8]| UnparsedPublicKey::new(&ED25519, key).verify(&msg, sig.as_ref());
    verify(public.as_ref()).unwrap();
    assert!(verify(ed25519.public_key().as_ref()).is_err());
}
