use super::*;
use crate::agreement::{self, ECDH_SM2};
use crate::signature::{
    self, EcdsaKeyPair, KeyPair, SM2_DEFAULT_ID, SM2_SM3_FIXED, SM2_SM3_FIXED_SIGNING,
    UnparsedPublicKey,
};
use crate::test_vectors::hex;
use ::sm2::dsa::signature::{Signer, Verifier};
use ::sm2::elliptic_curve::point::AffineCoordinates;
use std::string::String;
use std::vec;
use std::vec::Vec;

/// A random private key, as big-endian bytes.
fn random_key() -> (Vec<u8>, PrivateDecryptingKey) {
    loop {
        let d: [u8; 32] = rand::random();
        if let Ok(key) = PrivateDecryptingKey::from_private_key(&d) {
            return (d.to_vec(), key);
        }
    }
}

fn random_bytes(max: usize) -> Vec<u8> {
    (0..rand::random_range(1..=max))
        .map(|_| rand::random())
        .collect()
}

/// OpenSSL's outputs, from RustCrypto `sm2`'s tests: a `C1 || C3 || C2`
/// ciphertext and a signature under a non-default identifier.
#[test]
fn openssl_vectors() {
    let key = PrivateDecryptingKey::from_private_key(&hex(
        "3DDD2A3679BF6F1DFC3B49D3E99114718E48EC170EB4E4D3A82052DAB19E8B50",
    ))
    .unwrap();
    let ciphertext = hex(concat!(
        "041ed68db303f5bc6bce516d5a62e1cd16781d3007df6864d970a56d46a6cecca0",
        "e0d33bfc71e78c440ae6afeef1a18cce473b3e27002189a058ddadc9182c80a3",
        "f13be66476ba6ef66d95a7fb11f30de441b3b66d566e48348bd830e584e7ec37",
        "f9b704ef32eba9055c",
    ));
    let mut out = [0; 9];
    assert_eq!(key.decrypt(&ciphertext, &mut out).unwrap(), b"plaintext");

    let public_key = hex(concat!(
        "0408D77AE04C01CC4C1104360DD8AF6B6F7DF334283D7C1A6AFD5652407B87BEE5",
        "014E2A57C36C150D16324DC664E31E6432359609C4E79847A5B161C8C7364C8A",
    ));
    let sig = hex(concat!(
        "d1dcccedd9fb785e0f67c16b7c52901625c0b69de9bca2144acc7be713cad2fc",
        "f7d1eae6e3a157b36c65f672f738ca8b46298bf149a6510072c431b49cd88b1c",
    ));
    let peer = UnparsedPublicKey::new(&SM2_SM3_FIXED, &public_key);
    let e = |msg| signature::sm2_digest(&public_key, b"example@rustcrypto.org", msg).unwrap();
    assert!(peer.verify_digest(&e(b"testing"), &sig).is_ok());
    assert!(peer.verify_digest(&e(b"tasting"), &sig).is_err());
    assert!(peer.verify(b"testing", &sig).is_err());
}

/// Signatures, encryption and ECDH against RustCrypto's `sm2`, both ways,
/// with random keys, messages and identifiers.
#[test]
fn matches_rustcrypto() {
    let rng = SystemRandom::new();
    for _ in 0..16 {
        let (d, key) = random_key();
        let public = key.public_key().as_ref();
        let secret = ::sm2::SecretKey::from_slice(&d).unwrap();
        let msg = random_bytes(200);

        let default_id = core::str::from_utf8(SM2_DEFAULT_ID).unwrap();
        let theirs = ::sm2::dsa::SigningKey::new(default_id, &secret).unwrap();
        let ours = EcdsaKeyPair::from_private_key(&SM2_SM3_FIXED_SIGNING, &d).unwrap();
        assert_eq!(ours.public_key().as_ref(), public);
        let sig = ours.sign(&rng, &msg).unwrap();
        let sig = ::sm2::dsa::Signature::from_slice(sig.as_ref()).unwrap();
        assert!(theirs.verifying_key().verify(&msg, &sig).is_ok());
        let sig: ::sm2::dsa::Signature = theirs.sign(&msg);
        let peer = UnparsedPublicKey::new(&SM2_SM3_FIXED, public);
        assert!(peer.verify(&msg, &sig.to_bytes()).is_ok());

        let id: String = (0..rand::random_range(0..40))
            .map(|_| char::from(rand::random_range(b' '..=b'~')))
            .collect();
        let e = signature::sm2_digest(public, id.as_bytes(), &msg).unwrap();
        let sig = ours.sign_digest(&e).unwrap();
        let verifying = ::sm2::dsa::VerifyingKey::from_sec1_bytes(&id, public).unwrap();
        let sig = ::sm2::dsa::Signature::from_slice(sig.as_ref()).unwrap();
        assert!(verifying.verify(&msg, &sig).is_ok());

        let mut ciphertext = vec![0; ciphertext_len(msg.len())];
        let ciphertext = key
            .public_key()
            .encrypt(&rng, &msg, &mut ciphertext)
            .unwrap();
        let decrypting = ::sm2::pke::DecryptingKey::from_slice(&d).unwrap();
        assert_eq!(decrypting.decrypt(ciphertext).unwrap(), msg);
        let ciphertext = decrypting
            .encrypting_key()
            .encrypt(&mut rand::rng(), &msg)
            .unwrap();
        let mut plaintext = vec![0; msg.len()];
        assert_eq!(key.decrypt(&ciphertext, &mut plaintext).unwrap(), msg);

        let (peer_d, _) = random_key();
        let peer_key = agreement::PrivateKey::from_private_key(&ECDH_SM2, &peer_d).unwrap();
        let peer_public = peer_key.compute_public_key().unwrap();
        let shared = agreement::agree(
            &agreement::PrivateKey::from_private_key(&ECDH_SM2, &d).unwrap(),
            agreement::UnparsedPublicKey::new(&ECDH_SM2, peer_public.as_ref()),
            (),
            |s| Ok(s.to_vec()),
        )
        .unwrap();
        let point = ::sm2::PublicKey::from_sec1_bytes(peer_public.as_ref()).unwrap();
        let want = (point.to_projective() * *secret.to_nonzero_scalar()).to_affine();
        assert_eq!(shared, want.x().as_slice());
    }
}

/// A flipped bit anywhere fails the check, and leaves nothing in the
/// output; so do truncation and an empty message.
#[test]
fn decryption_rejects_tampering() {
    let rng = SystemRandom::new();
    let (_, key) = random_key();
    let msg = random_bytes(100);
    let mut ciphertext = vec![0; ciphertext_len(msg.len())];
    key.public_key()
        .encrypt(&rng, &msg, &mut ciphertext)
        .unwrap();
    let mut plaintext = vec![0; msg.len()];

    let mut tampered = ciphertext.clone();
    let bit = rand::random_range(0..tampered.len() * 8);
    tampered[bit >> 3] ^= 1 << (bit & 7);
    assert!(key.decrypt(&tampered, &mut plaintext).is_err());
    assert!(plaintext.iter().all(|&b| b == 0));
    assert!(
        key.decrypt(&ciphertext[..ciphertext.len() - 1], &mut plaintext)
            .is_err()
    );
    assert!(
        key.decrypt(&ciphertext[..pke::OVERHEAD], &mut plaintext)
            .is_err()
    );
    assert!(
        key.public_key()
            .encrypt(&rng, b"", &mut ciphertext)
            .is_err()
    );
    assert!(
        key.public_key()
            .encrypt(&rng, &msg, &mut ciphertext[..pke::OVERHEAD])
            .is_err()
    );
}

/// The keys share PKCS#8 and SPKI with SM2 signatures, and reject `n - 1`
/// and other curves.
#[test]
fn key_encodings() {
    use crate::encoding::AsDer;
    let rng = SystemRandom::new();
    let doc = EcdsaKeyPair::generate_pkcs8(&SM2_SM3_FIXED_SIGNING, &rng).unwrap();
    let signing = EcdsaKeyPair::from_pkcs8(&SM2_SM3_FIXED_SIGNING, doc.as_ref(), &rng).unwrap();
    let key = PrivateDecryptingKey::from_pkcs8(doc.as_ref()).unwrap();
    assert_eq!(key.public_key().as_ref(), signing.public_key().as_ref());
    let again = PrivateDecryptingKey::from_pkcs8(key.to_pkcs8v1().unwrap().as_ref()).unwrap();
    assert_eq!(again.public_key().as_ref(), key.public_key().as_ref());
    let spki = signing.public_key().as_der().unwrap();
    let public = PublicEncryptingKey::from_der(spki.as_ref()).unwrap();
    assert_eq!(public.as_ref(), key.public_key().as_ref());

    let n_minus_1 = hex("fffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54122");
    assert!(PrivateDecryptingKey::from_private_key(&n_minus_1).is_err());
    let p256 =
        EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    assert!(PrivateDecryptingKey::from_pkcs8(p256.as_ref()).is_err());
}
