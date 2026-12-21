//! The samples of RFC 9580 Appendix A.
#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "tests report failure by panicking"
)]

mod common;

use common::{TestRng, armored};
use glomar_pgp::composed::{
    CleartextSignedMessage, Deserializable, DetachedSignature, Message, SignedPublicKey,
    SignedSecretKey,
};
use glomar_pgp::crypto::hash::HashAlgorithm;
use glomar_pgp::types::{Argon2Limits, KeyDetails, Password};

const APPENDIX: &str = "rfc9580-appendix-a.txt";

fn block(section: &str) -> String {
    armored(APPENDIX, section).remove(0)
}

fn cert() -> SignedPublicKey {
    SignedPublicKey::from_string(&block("A.3.")).expect("A.3").0
}

fn tsk() -> SignedSecretKey {
    SignedSecretKey::from_string(&block("A.4.")).expect("A.4").0
}

#[test]
fn v4_ed25519_legacy() {
    let key = SignedPublicKey::from_string(&block("A.1.")).expect("A.1").0;
    assert_eq!(
        format!("{:X}", key.fingerprint()),
        "C959BDBAFA32A2F89A153B678CFDE12197965A9A"
    );
    let sig = DetachedSignature::from_string(&block("A.2."))
        .expect("A.2")
        .0;
    sig.verify(&key, b"OpenPGP").expect("A.2 verifies");
    assert!(sig.verify(&key, b"OpenPGp").is_err());
}

#[test]
fn v6_keys() {
    let cert = cert();
    let tsk = tsk();
    cert.verify_bindings().expect("A.3 bindings");
    tsk.verify_bindings().expect("A.4 bindings");
    assert_eq!(
        format!("{:X}", cert.fingerprint()),
        "CB186C4F0609A697E4D52DFA6C722B0C1F1E27C18A56708F6525EC27BAD9ACC9"
    );
    assert_eq!(
        format!("{:X}", cert.public_subkeys[0].key.fingerprint()),
        "12C83F1E706F6308FE151A417743A1F033790E93E9978488D1DB378DA9930885"
    );
    assert_eq!(SignedPublicKey::from(tsk), cert);
}

#[test]
fn v6_signed_messages() {
    let cert = cert();
    let cleartext = block("A.6.");
    let (csf, _) = CleartextSignedMessage::from_string(&cleartext).expect("A.6");
    let delimiter = "-----BEGIN PGP SIGNATURE-----";
    let malformed = cleartext.replace(delimiter, &format!("-----\nextra text\n{delimiter}"));
    assert!(CleartextSignedMessage::from_string(&malformed).is_err());
    csf.verify(&cert).expect("A.6 verifies");
    let text = "What we need from the grocery store:\n\n- tofu\n- vegetables\n- noodles\n";
    assert_eq!(csf.signed_text(), text.replace('\n', "\r\n"));

    let armor = block("A.7.");
    let (mut msg, _) = Message::from_string(&armor).expect("A.7");
    assert_eq!(msg.as_data_string().expect("A.7 data"), text);
    msg.verify(&cert).expect("A.7 verifies");
}

#[test]
fn v6_encrypted_messages() {
    let armor = block("A.8.5.");
    let msg = Message::from_string(&armor).expect("A.8").0;
    let mut msg = msg
        .decrypt(&Password::empty(), &tsk())
        .expect("A.8 decrypts");
    assert_eq!(msg.as_data_string().expect("A.8 data"), "Hello, world!");

    for section in ["A.9.5.", "A.10.5.", "A.11.5."] {
        assert_eq!(
            with_password(&block(section), "password").as_deref(),
            Some(&b"Hello, world!"[..]),
            "{section}"
        );
    }
    assert_eq!(with_password(&block("A.10.5."), "Password"), None);
}

/// A.5 and A.12 use Argon2 with 2 GiB of memory, so one test runs them in
/// turn. A.12.2 and A.12.3 differ from A.12.1 only in the cipher.
#[test]
fn argon2() {
    let locked = SignedSecretKey::from_string(&block("A.5.")).expect("A.5").0;
    let data = common::random_bytes(rand::random_range(0..1000));
    let pw = Password::from("correct horse battery staple");
    DetachedSignature::sign_binary_data(
        TestRng,
        &locked.primary_key,
        &pw,
        HashAlgorithm::Sha512,
        &data[..],
    )
    .expect("A.5 unlocks")
    .verify(&cert(), &data)
    .expect("A.5 signs as A.4");

    let a12 = with_password(&block("A.12.1."), "password");
    assert_eq!(a12.as_deref(), Some(&b"Hello, world!"[..]));

    // A.12.1 asks for 1 pass over 2^21 KiB.
    for limits in [
        Argon2Limits {
            max_m_enc: 20,
            ..Argon2Limits::DEFAULT
        },
        Argon2Limits {
            max_t: 0,
            ..Argon2Limits::DEFAULT
        },
    ] {
        limits.set();
        assert_eq!(with_password(&block("A.12.1."), "password"), None);
    }
    Argon2Limits::DEFAULT.set();
}

fn with_password(armor: &str, pw: &str) -> Option<Vec<u8>> {
    let msg = Message::from_string(armor).ok()?.0;
    msg.decrypt_with_password(&pw.into())
        .ok()?
        .as_data_vec()
        .ok()
}
