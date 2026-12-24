//! LibrePGP: Kyber keys, v5 keys and OCB packets, against GnuPG's own
//! samples (`vectors/gnupg/kyber`) and round trips. GnuPG 2.4 reads the rest
//! in `gnupg.rs`.
#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "tests report failure by panicking"
)]

mod common;

use common::{TestRng, random_bytes, vector_path};
use glomar_pgp::composed::{
    DecryptionOptions, Deserializable, EncryptionCaps, Esk, KeyType, KeyUsage, Message,
    MessageBuilder, SecretKeyParamsBuilder, SignedPublicKey, SignedSecretKey, SubkeyParams,
    SubkeyParamsBuilder, TheRing,
};
use glomar_pgp::crypto::aead::ChunkSize;
use glomar_pgp::crypto::ecc_curve::ECCCurve;
use glomar_pgp::crypto::public_key::PublicKeyAlgorithm;
use glomar_pgp::crypto::sym::SymmetricKeyAlgorithm;
use glomar_pgp::packet::SecretSubkey;
use glomar_pgp::ser::Serialize;
use glomar_pgp::types::{
    DecryptionKey, EskType, KeyDetails, KeyVersion, Mpi, Password, PlainSecretParams, SecretParams,
    SigningKey, Timestamp,
};

/// The octets of `(name #hex#)` in one of GnuPG's private key files.
fn s_expression(file: &str, name: &str) -> Vec<u8> {
    let text = std::fs::read_to_string(vector_path(&format!("gnupg/kyber/{file}.key")));
    let text = text.expect("vector");
    let (_, value) = text.split_once(&format!("({name}")).expect(name);
    let value = value.split('#').nth(1).expect(name);
    let digits: Vec<_> = value.bytes().filter(u8::is_ascii_hexdigit).collect();
    let octet = |pair: &[u8]| {
        u8::from_str_radix(std::str::from_utf8(pair).expect("ASCII"), 16).expect("hex")
    };
    digits.chunks(2).map(octet).collect()
}

/// GnuPG's five Kyber samples: its v5 subkeys under v4 primaries bind and
/// are selected, and its messages decrypt.
#[test]
fn gnupg_kyber_samples() {
    for (i, (curve, ecdh, ml_kem, plain)) in [
        (
            ECCCurve::Curve25519Legacy,
            "2F4CD0990D56D41A74456668469E3139A7960CD4",
            "8B2E1355C97C34E0AC1CBC9DFDF2526BFE8990A7",
            "An exotic journey",
        ),
        (
            ECCCurve::Curve448Legacy,
            "8F9ABF3E5BBFC50D168DD524EB8F7263E7B33859",
            "A1598F57316F7FEC3F946895E35A7D2EAE8D3A13",
            "After all, all he did",
        ),
        (
            ECCCurve::BrainpoolP256r1,
            "D54E9B75C3541D95C45E430DAC9645E9FB62C668",
            "EAD718DCE3D2F33A20BFC8BA617844DEF3FFAF3A",
            "Q:\tWhy do",
        ),
        (
            ECCCurve::BrainpoolP384r1,
            "19C87B74004E9839F3D56992B0A9943BF90B56F7",
            "7C31A4A632A49C4E8B1C8CBA53976ADFF714510F",
            "You will gain money",
        ),
        (
            ECCCurve::BrainpoolP512r1,
            "513906BEA5A40F25C9D6EBBCEF62D0784E7235A5",
            "6EC551A7895031EE4543A1C789E16E6A6C229CFC",
            "If more of us valued",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let read = |kind: &str| {
            let path = vector_path(&format!("gnupg/kyber/pqc-sample-{}.{kind}.asc", i + 1));
            std::fs::read_to_string(path).expect("vector")
        };
        let cert = SignedPublicKey::from_string(&read("key")).expect("key").0;
        cert.verify_bindings().expect("binds");
        let sub = &cert.public_subkeys[0].key;
        assert_eq!(sub.algorithm(), PublicKeyAlgorithm::Kyber);
        cert.validate_at(&cert.primary_key.fingerprint(), Timestamp::now())
            .expect("valid")
            .subkey(&sub.fingerprint(), KeyUsage::EncryptStorage)
            .expect("selected");

        let mut secret = Mpi::from_slice(&s_expression(ecdh, "d"))
            .to_bytes()
            .expect("MPI");
        let ml_kem = s_expression(ml_kem, "s");
        secret.extend(u32::try_from(ml_kem.len()).expect("length").to_be_bytes());
        secret.extend(ml_kem);
        let secret = PlainSecretParams::try_from_reader_no_checksum(
            &secret[..],
            KeyVersion::V5,
            PublicKeyAlgorithm::Kyber,
            sub.public_params(),
        )
        .unwrap_or_else(|e| panic!("{curve:?}: {e}"));
        let secret =
            SecretSubkey::new(sub.clone(), SecretParams::Plain(secret)).expect("secret subkey");

        let armored = read("enc");
        let (msg, _) = Message::from_string(&armored).expect("message");
        let Message::Encrypted { esk, .. } = &msg else {
            panic!("not encrypted");
        };
        let session_key = esk
            .iter()
            .find_map(|esk| match esk {
                Esk::PublicKeyEncryptedSessionKey(esk) => secret
                    .decrypt(&Password::empty(), esk.values().ok()?, EskType::V3_4)
                    .expect("unlocks")
                    .ok(),
                Esk::SymKeyEncryptedSessionKey(_) => None,
            })
            .unwrap_or_else(|| panic!("{curve:?}: no session key"));
        let ring = TheRing {
            session_keys: vec![session_key],
            decrypt_options: DecryptionOptions::new().enable_gnupg_aead(),
            ..TheRing::default()
        };
        let (mut msg, _) = msg.decrypt_the_ring(ring, true).expect("decrypts");
        if matches!(msg, Message::Compressed { .. }) {
            msg = msg.decompress().expect("decompresses");
        }
        let text = String::from_utf8(msg.as_data_vec().expect("reads")).expect("UTF-8");
        assert!(text.starts_with(plain), "{curve:?}: {text}");
    }
}

fn kyber_subkey(key_type: KeyType) -> SubkeyParams {
    SubkeyParamsBuilder::default()
        .version(KeyVersion::V5)
        .key_type(key_type)
        .can_encrypt(EncryptionCaps::All)
        .passphrase(Some("sub".into()))
        .build()
        .expect("subkey params")
}

fn generate(primary: KeyType, version: KeyVersion, subkey: SubkeyParams) -> SignedSecretKey {
    SecretKeyParamsBuilder::default()
        .version(version)
        .key_type(primary)
        .can_certify(true)
        .can_sign(true)
        .feature_librepgp(true)
        .primary_user_id("Alice <alice@example.org>".into())
        .subkeys(vec![subkey])
        .build()
        .expect("params")
        .generate(TestRng)
        .expect("generates")
}

/// Every Kyber key type under v4 and v5 primaries: the key survives
/// serialization, and opens a signed message in OCB or SEIPDv1.
#[test]
fn kyber_round_trips() {
    let curves = [
        ECCCurve::Curve25519Legacy,
        ECCCurve::Curve448Legacy,
        ECCCurve::P256,
        ECCCurve::P384,
        ECCCurve::P521,
        ECCCurve::BrainpoolP256r1,
        ECCCurve::BrainpoolP384r1,
        ECCCurve::BrainpoolP512r1,
    ];
    for (i, key_type) in curves
        .into_iter()
        .flat_map(|c| [KeyType::Kyber768(c.clone()), KeyType::Kyber1024(c)])
        .enumerate()
    {
        let name = format!("{key_type:?}");
        let (primary, version) = if i.is_multiple_of(2) {
            (KeyType::Ed25519Legacy, KeyVersion::V4)
        } else {
            (KeyType::Ed448Legacy, KeyVersion::V5)
        };
        let key = generate(primary, version, kyber_subkey(key_type));
        let bytes = key.to_bytes().expect(&name);
        assert_eq!(SignedSecretKey::from_bytes(&bytes[..]).expect(&name), key);
        key.verify_bindings().expect(&name);
        let public = key.to_public_key();
        let features = public.details.users[0].signatures[0].features();
        assert!(features.expect(&name).librepgp_ocb());

        let data = random_bytes(rand::random_range(0..5000));
        let sym = SymmetricKeyAlgorithm::AES256;
        let to = &public.public_subkeys[0].key;
        let builder = MessageBuilder::from_bytes("", data.clone());
        let hash = key.primary_key.hash_alg();
        let sealed = if rand::random() {
            let mut builder = builder.gnupg_ocb(TestRng, sym, ChunkSize::C64B);
            builder.sign(&key.primary_key, Password::empty(), hash);
            builder.encrypt_to_key(TestRng, to).expect(&name);
            builder.to_vec(TestRng)
        } else {
            let mut builder = builder.seipd_v1(TestRng, sym);
            builder.sign(&key.primary_key, Password::empty(), hash);
            builder.encrypt_to_key(TestRng, to).expect(&name);
            builder.to_vec(TestRng)
        }
        .expect(&name);
        let password = Password::from("sub");
        let ring = TheRing {
            secret_keys: vec![&key],
            key_passwords: vec![&password],
            decrypt_options: DecryptionOptions::new().enable_gnupg_aead(),
            ..TheRing::default()
        };
        let msg = Message::from_bytes(&sealed[..]).expect(&name);
        let (mut msg, _) = msg.decrypt_the_ring(ring, true).expect(&name);
        assert_eq!(msg.as_data_vec().expect(&name), data, "{name}");
        msg.verify(&public).expect(&name);
    }
}

/// v5 is for LibrePGP's algorithms, which are for nothing else.
#[test]
fn versions_and_algorithms_must_agree() {
    let subkey = |key_type, version| {
        SubkeyParamsBuilder::default()
            .version(version)
            .key_type(key_type)
            .build()
            .is_ok()
    };
    let kyber = || KeyType::Kyber768(ECCCurve::Curve25519Legacy);
    assert!(subkey(kyber(), KeyVersion::V5));
    assert!(!subkey(kyber(), KeyVersion::V4) && !subkey(kyber(), KeyVersion::V6));
    assert!(!subkey(KeyType::X25519, KeyVersion::V5));
    let primary = SecretKeyParamsBuilder::default()
        .version(KeyVersion::V6)
        .key_type(KeyType::Ed25519)
        .subkeys(vec![kyber_subkey(kyber())])
        .build();
    assert!(primary.is_err());
}
