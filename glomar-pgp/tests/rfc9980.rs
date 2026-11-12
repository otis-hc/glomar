//! The samples of RFC 9980 Appendix A: each key's messages decrypt and
//! verify, and its detached signatures verify.
#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "tests report failure by panicking"
)]

mod common;

use common::armored;
use glomar_pgp::composed::{
    Deserializable, DetachedSignature, Message, SignedPublicKey, SignedSecretKey,
};
use glomar_pgp::types::Password;

const APPENDIX: &str = "rfc9980-appendix-a.txt";
const TEXT: &str = "Testing\n";

fn check_sample(sample: &str) {
    let tsk = SignedSecretKey::from_string(&armored(APPENDIX, &format!("{sample}1."))[0])
        .expect(sample)
        .0;
    let cert = SignedPublicKey::from_string(&armored(APPENDIX, &format!("{sample}2."))[0])
        .expect(sample)
        .0;
    tsk.verify_bindings().expect(sample);
    cert.verify_bindings().expect(sample);
    assert_eq!(SignedPublicKey::from(tsk.clone()), cert, "{sample}");

    let mut checked = 0;
    for section in (3..=4).map(|n| format!("{sample}{n}.")) {
        for armor in armored(APPENDIX, &section) {
            if armor.starts_with("-----BEGIN PGP SIGNATURE") {
                let sig = DetachedSignature::from_string(&armor).expect(&section).0;
                sig.verify(&cert, TEXT.as_bytes()).expect(&section);
                assert!(sig.verify(&cert, b"Testing").is_err(), "{section}");
            } else {
                let msg = Message::from_string(&armor).expect(&section).0;
                let mut msg = msg.decrypt(&Password::empty(), &tsk).expect(&section);
                if matches!(msg, Message::Compressed { .. }) {
                    msg = msg.decompress().expect(&section);
                }
                assert_eq!(msg.as_data_string().expect(&section), TEXT, "{section}");
                msg.verify(&cert).expect(&section);
            }
            checked += 1;
        }
    }
    assert!(checked > 0, "{sample}");
}

#[test]
fn ed25519_ml_kem768_x25519() {
    check_sample("A.1.");
    check_sample("A.2.");
}

#[test]
fn ml_dsa() {
    check_sample("A.3.");
    check_sample("A.4.");
}

#[test]
fn slh_dsa() {
    check_sample("A.5.");
    check_sample("A.6.");
    check_sample("A.7.");
}
