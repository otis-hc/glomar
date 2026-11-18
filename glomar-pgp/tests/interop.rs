//! rPGP's interoperability samples (`vectors/rpgp/rfc9580`): keys and
//! messages other implementations made, the literal data "hello world\n".
#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "tests report failure by panicking"
)]

mod common;

use std::fs::File;

use common::vector_path;
use glomar_pgp::composed::{
    CleartextSignedMessage, Deserializable, Message, SignedPublicKey, SignedSecretKey,
};
use glomar_pgp::ser::Serialize as _;
use glomar_pgp::types::Password;

const CASES: &[&str] = &[
    "v6-25519-annex-a-4",
    "v6-ed448-x448",
    "v6-ed25519-x448",
    "v6-rsa",
    "v6-nistp",
    "v4-ed25519-x25519",
    "v4-rsa",
    "v4-nistp",
    "v4-legacy",
];

fn open(case: &str, file: &str) -> Option<File> {
    File::open(vector_path(&format!("rpgp/rfc9580/{case}/{file}"))).ok()
}

#[test]
fn decrypt_and_verify() {
    for case in CASES {
        let tsk = SignedSecretKey::from_armor_single(open(case, "tsk.asc").expect(case))
            .expect(case)
            .0;
        tsk.verify_bindings().expect(case);
        for file in ["enc-seipdv1.msg", "enc-seipdv2.msg"] {
            let Some(armor) = open(case, file) else {
                continue;
            };
            let msg = Message::from_armor(std::io::BufReader::new(armor))
                .expect(case)
                .0;
            let mut msg = msg.decrypt(&Password::empty(), &tsk).expect(case);
            assert_eq!(
                msg.as_data_string().expect(case),
                "hello world\n",
                "{case} {file}"
            );
        }
        if let Some(csf) = open(case, "csf.msg") {
            let (csf, _) = CleartextSignedMessage::from_armor(csf).expect(case);
            csf.verify(&SignedPublicKey::from(tsk)).expect(case);
        }
    }
}

/// RFC 9580 §9.2: v6 keys must not use the legacy Curve25519 formats.
#[test]
fn v6_legacy_formats_are_rejected() {
    let tsk =
        SignedSecretKey::from_armor_single(open("v6-legacy_illegal", "tsk.asc").expect("tsk"));
    assert!(tsk.is_err());
}

/// A v3 key's fingerprint is MD5 over the bodies of `n` and `e`, without
/// their lengths, and its key ID the low 64 bits of `n` (RFC 4880 §12.2).
#[test]
fn v3_fingerprint() {
    use glomar::digest::{MD5_FOR_LEGACY_USE_ONLY, digest};
    use glomar_pgp::crypto::public_key::PublicKeyAlgorithm;
    use glomar_pgp::packet::PubKeyInner;
    use glomar_pgp::types::{
        KeyDetails as _, KeyVersion, Mpi, PublicParams, RsaPublicParams, Timestamp,
    };

    let mut n = common::random_bytes(256);
    n[0] |= 0x80;
    let e = [1, 0, 1];
    let params = PublicParams::RSA(RsaPublicParams {
        n: Mpi::from_slice(&n),
        e: Mpi::from_slice(&e),
    });
    let key = PubKeyInner::new(
        KeyVersion::V3,
        PublicKeyAlgorithm::RSA,
        Timestamp::now(),
        Some(0),
        params,
    )
    .expect("v3 key");
    let md5 = digest(&MD5_FOR_LEGACY_USE_ONLY, &[n.as_slice(), &e].concat());
    assert_eq!(key.fingerprint().as_ref(), md5.as_ref());
    assert_eq!(key.legacy_key_id().as_ref(), &n[248..]);
}

/// PGP 2.6.3i's v3 RSA key from RNP's test data, IDEA-protected with
/// per-MPI CFB resynchronization and an MD5-derived key (RFC 4880 §5.5.3).
#[test]
fn pgp2_v3_secret_key() {
    let Ok(armor) = File::open(vector_path("rnp/rsav3-s.asc")) else {
        return;
    };
    let key = SignedSecretKey::from_armor_single(armor).expect("parses").0;
    let unlock = |pw: &str| {
        key.primary_key
            .unlock(&pw.into(), |_, _| Ok(()))
            .and_then(|inner| inner)
    };
    unlock("password").expect("unlocks");
    assert!(unlock("wrong").is_err());
}

/// GnuPG's Ed448 v5 key whose seed and subkey binding signature start with
/// a zero octet, which its SOS encoding keeps: the checksum covers it, and
/// the key writes back to the same octets.
#[test]
fn gnupg_ed448_sos_key() {
    let Ok(bytes) = std::fs::read(vector_path("gnupg/ed448-sos.gpg")) else {
        return;
    };
    let key = SignedSecretKey::from_bytes(bytes.as_slice()).expect("parses");
    key.verify_bindings().expect("verifies");
    assert_eq!(key.to_bytes().expect("writes"), bytes);
}
