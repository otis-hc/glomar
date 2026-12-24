//! What signatures cover, checked against hashes computed here, and what
//! signing refuses.
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "tests report failure by panicking"
)]

mod common;

use common::{TestRng, random_bytes};
use glomar_pgp::composed::{
    DetachedSignature, KeyType, MessageBuilder, SecretKeyParamsBuilder, SignedSecretKey,
};
use glomar_pgp::crypto::hash::HashAlgorithm;
use glomar_pgp::packet::{
    Signature, SignatureConfig, SignatureType, SignatureVersionSpecific, Subpacket, SubpacketData,
};
use glomar_pgp::ser::Serialize;
use glomar_pgp::types::{KeyDetails, KeyVersion, Password, Timestamp};

fn generate(key_type: KeyType, version: KeyVersion) -> SignedSecretKey {
    SecretKeyParamsBuilder::default()
        .key_type(key_type)
        .version(version)
        .can_sign(true)
        .primary_user_id("Alice <alice@example.org>".into())
        .build()
        .expect("params")
        .generate(TestRng)
        .expect("generates")
}

fn config(key: &SignedSecretKey, typ: SignatureType) -> SignatureConfig {
    let mut config = SignatureConfig::from_key(TestRng, &key.primary_key, typ).expect("config");
    config.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).expect("time"),
        Subpacket::regular(SubpacketData::IssuerFingerprint(key.fingerprint())).expect("issuer"),
    ];
    config
}

/// RFC 9580 §5.2.4: the salt, the signed data, the signature's fields
/// through its hashed subpackets, and the trailer; `sig` keeps the first
/// two octets.
fn hash_starts(sig: &Signature, data: &[u8]) -> [u8; 2] {
    let config = sig.config().expect("known");
    let body = sig.to_bytes().expect("serializes");
    let v6 = body[0] == 6;
    let count = if v6 {
        usize::try_from(u32::from_be_bytes(body[4..8].try_into().expect("four"))).expect("fits") + 8
    } else {
        usize::from(u16::from_be_bytes([body[4], body[5]])) + 6
    };
    let salt = match &config.version_specific {
        SignatureVersionSpecific::V6 { salt } => &salt[..],
        _ => &[],
    };
    let len = u32::try_from(count).expect("fits").to_be_bytes();
    let hashed = [salt, data, &body[..count], &[body[0], 0xff], &len].concat();
    let digest = config.hash_alg.digest(&hashed).expect("hashes");
    [digest[0], digest[1]]
}

/// Standalone, timestamp and third-party confirmation signatures hash what
/// RFC 9580 says, and nothing else verifies.
#[test]
fn standalone_and_confirmation_signatures() {
    let pw = Password::empty();
    for version in [KeyVersion::V4, KeyVersion::V6] {
        let key = generate(KeyType::Ed25519, version);
        let public = key.primary_key.public_key();
        for typ in [SignatureType::Standalone, SignatureType::Timestamp] {
            let sig = config(&key, typ)
                .sign_standalone(&key.primary_key, &pw)
                .expect("signs");
            assert_eq!(sig.signed_hash_value(), Some(hash_starts(&sig, b"")));
            sig.verify_standalone(public).expect("verifies");
            assert!(sig.verify(public, &b""[..]).is_err());
        }

        let sign = |data: &[u8]| {
            config(&key, SignatureType::Binary)
                .sign(&key.primary_key, &pw, data)
                .expect("signs")
        };
        let mut target = sign(&random_bytes(20));
        let body = target.to_bytes().expect("serializes");
        let len = u32::try_from(body.len()).expect("fits").to_be_bytes();
        let seal = config(&key, SignatureType::ThirdParty)
            .sign_confirmation(&key.primary_key, &pw, &target)
            .expect("signs");
        let covered = [&[0x88], &len[..], &body].concat();
        assert_eq!(seal.signed_hash_value(), Some(hash_starts(&seal, &covered)));
        // The seal does not cover the target's unhashed subpackets.
        let note = SubpacketData::PolicyURI("https://example.org".into());
        target
            .unhashed_subpacket_push(Subpacket::regular(note).expect("note"))
            .expect("adds");
        seal.verify_confirmation(public, &target).expect("verifies");
        assert!(seal.verify_confirmation(public, &sign(b"other")).is_err());
        assert!(seal.verify_standalone(public).is_err());
        assert!(target.verify_confirmation(public, &seal).is_err());
    }
}

/// A config signs only what its type names.
#[test]
fn signing_checks_the_signature_type() {
    let key = generate(KeyType::Ed25519, KeyVersion::V4);
    let (signer, public) = (&key.primary_key, key.primary_key.public_key());
    let pw = Password::empty();
    let binary = || config(&key, SignatureType::Binary);
    assert!(
        binary()
            .sign_subkey_binding(signer, public, &pw, public)
            .is_err()
    );
    assert!(
        binary()
            .sign_primary_key_binding(signer, public, &pw, public)
            .is_err()
    );
    assert!(binary().sign_key(signer, &pw, public).is_err());
    assert!(binary().sign_standalone(signer, &pw).is_err());
}

/// Ed448 needs a 64-octet digest: refused before any output or input, not
/// at the end of the message.
#[test]
fn short_digests_are_refused_before_output() {
    let key = generate(KeyType::Ed448, KeyVersion::V6);
    let mut out = Vec::new();
    let mut builder = MessageBuilder::from_bytes("", random_bytes(3000));
    builder.sign(&key.primary_key, Password::empty(), HashAlgorithm::Sha256);
    assert!(builder.to_writer(TestRng, &mut out).is_err());
    assert_eq!(out, []);
    let detached = DetachedSignature::sign_binary_data(
        TestRng,
        &key.primary_key,
        &Password::empty(),
        HashAlgorithm::Sha256,
        std::io::repeat(0),
    );
    assert!(detached.is_err());
}
