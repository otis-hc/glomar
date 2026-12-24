//! Keys of every algorithm sign and encrypt random data that reads back.
#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "tests report failure by panicking"
)]

mod common;

use common::{TestRng, random_bytes};
use glomar_pgp::composed::{
    ArmorOptions, Deserializable, DetachedSignature, EncryptionCaps, KeyType, Message,
    MessageBuilder, SecretKeyParamsBuilder, SignedPublicKey, SignedSecretKey, SubkeyParamsBuilder,
};
use glomar_pgp::crypto::aead::{AeadAlgorithm, ChunkSize};
use glomar_pgp::crypto::ecc_curve::ECCCurve;
use glomar_pgp::crypto::hash::HashAlgorithm;
use glomar_pgp::crypto::public_key::PublicKeyAlgorithm;
use glomar_pgp::crypto::sym::SymmetricKeyAlgorithm;
use glomar_pgp::types::{
    CompressionAlgorithm, KeyDetails as _, KeyVersion, Password, SignatureBytes, SigningKey,
};

fn pick<T: Clone>(items: &[T]) -> T {
    items[rand::random_range(0..items.len())].clone()
}

fn generate(primary: KeyType, subkey: KeyType, version: KeyVersion) -> SignedSecretKey {
    let subkey = SubkeyParamsBuilder::default()
        .key_type(subkey)
        .version(version)
        .can_encrypt(EncryptionCaps::All)
        .build()
        .expect("subkey params");
    SecretKeyParamsBuilder::default()
        .key_type(primary)
        .version(version)
        .can_certify(true)
        .can_sign(true)
        .primary_user_id("Alice <alice@example.org>".into())
        .subkeys(vec![subkey])
        .build()
        .expect("params")
        .generate(TestRng)
        .expect("generates")
}

/// Signs, compresses and encrypts random data to `key`, in SEIPDv1 or v2.
fn message_round_trip(key: &SignedSecretKey, public: &SignedPublicKey) {
    let data = random_bytes(rand::random_range(0..5000));
    let aes = [
        SymmetricKeyAlgorithm::AES128,
        SymmetricKeyAlgorithm::AES192,
        SymmetricKeyAlgorithm::AES256,
    ];
    let compression = pick(&[
        None,
        Some(CompressionAlgorithm::ZIP),
        Some(CompressionAlgorithm::ZLIB),
        Some(CompressionAlgorithm::BZip2),
    ]);
    // RFC 9580 §5.2.3.2: ECDSA's digest is at least the curve size.
    let hash = pick(&[
        key.primary_key.hash_alg(),
        HashAlgorithm::Sha512,
        HashAlgorithm::Sha3_512,
    ]);
    let encrypt_to = &public.public_subkeys[0].key;
    let builder = MessageBuilder::from_bytes("", data.clone());
    let encrypted = if rand::random() {
        // RFC 9580 §5.1.6 wraps only AES for X25519, X448 and the ML-KEM
        // composites in v3 PKESKs.
        let legacy_wrap = matches!(
            encrypt_to.algorithm(),
            PublicKeyAlgorithm::RSA | PublicKeyAlgorithm::ECDH | PublicKeyAlgorithm::ElgamalEncrypt
        );
        let sym = pick(&[
            pick(&aes),
            SymmetricKeyAlgorithm::Camellia128,
            SymmetricKeyAlgorithm::Camellia192,
            SymmetricKeyAlgorithm::Camellia256,
            SymmetricKeyAlgorithm::Twofish,
            #[cfg(feature = "legacy")]
            SymmetricKeyAlgorithm::IDEA,
            #[cfg(feature = "legacy")]
            SymmetricKeyAlgorithm::TripleDES,
            #[cfg(feature = "legacy")]
            SymmetricKeyAlgorithm::CAST5,
            SymmetricKeyAlgorithm::Blowfish,
        ]);
        let sym = if legacy_wrap { sym } else { pick(&aes) };
        let mut builder = builder.seipd_v1(TestRng, sym);
        builder
            .sign(&key.primary_key, Password::empty(), hash)
            .encrypt_to_key(TestRng, encrypt_to)
            .expect("v1");
        if let Some(alg) = compression {
            builder.compression(alg);
        }
        builder.to_vec(TestRng).expect("SEIPDv1")
    } else {
        let aead = pick(&[AeadAlgorithm::Eax, AeadAlgorithm::Ocb, AeadAlgorithm::Gcm]);
        let chunk = pick(&[ChunkSize::C64B, ChunkSize::C4KiB]);
        let sym = pick(&[
            pick(&aes),
            SymmetricKeyAlgorithm::Camellia128,
            SymmetricKeyAlgorithm::Camellia192,
            SymmetricKeyAlgorithm::Camellia256,
            SymmetricKeyAlgorithm::Twofish,
        ]);
        let mut builder = builder.seipd_v2(TestRng, sym, aead, chunk);
        builder
            .sign(&key.primary_key, Password::empty(), hash)
            .encrypt_to_key(TestRng, encrypt_to)
            .expect("v2");
        if let Some(alg) = compression {
            builder.compression(alg);
        }
        builder.to_vec(TestRng).expect("SEIPDv2")
    };

    let msg = Message::from_bytes(&encrypted[..]).expect("parses");
    let mut msg = msg.decrypt(&Password::empty(), key).expect("decrypts");
    if matches!(msg, Message::Compressed { .. }) {
        msg = msg.decompress().expect("decompresses");
    }
    assert_eq!(msg.as_data_vec().expect("reads"), data);
    msg.verify(public).expect("verifies");
}

fn check(primary: KeyType, subkey: KeyType, version: KeyVersion) {
    let name = format!("{primary:?} {subkey:?} {version:?}");
    let key = generate(primary, subkey, version);
    let public = key.to_public_key();
    key.verify_bindings().expect("bindings");

    let armored = key
        .to_armored_string(ArmorOptions::default())
        .expect("armors");
    assert_eq!(
        SignedSecretKey::from_string(&armored).expect("dearmors").0,
        key
    );
    let armored = public
        .to_armored_string(ArmorOptions::default())
        .expect("armors");
    assert_eq!(
        SignedPublicKey::from_string(&armored).expect("dearmors").0,
        public
    );

    message_round_trip(&key, &public);

    let data = random_bytes(rand::random_range(1..1000));
    let pw = Password::empty();
    let sig = DetachedSignature::sign_binary_data(
        TestRng,
        &key.primary_key,
        &pw,
        HashAlgorithm::Sha512,
        &data[..],
    )
    .unwrap_or_else(|e| panic!("{name} signs: {e:?}"));
    sig.verify(&public, &data).expect("verifies");
    let mut tampered = data;
    let at = rand::random_range(0..tampered.len());
    tampered[at] ^= 1 << rand::random_range(0..8);
    assert!(sig.verify(&public, &tampered).is_err(), "{name}");
}

#[test]
fn curve25519_and_curve448() {
    check(KeyType::Ed25519, KeyType::X25519, KeyVersion::V6);
    check(KeyType::Ed25519, KeyType::X25519, KeyVersion::V4);
    check(KeyType::Ed448, KeyType::X448, KeyVersion::V6);
    check(
        KeyType::Ed25519Legacy,
        KeyType::ECDH(ECCCurve::Curve25519Legacy),
        KeyVersion::V4,
    );
}

#[test]
fn nist_curves() {
    check(
        KeyType::ECDSA(ECCCurve::P256),
        KeyType::ECDH(ECCCurve::P256),
        KeyVersion::V4,
    );
    check(
        KeyType::ECDSA(ECCCurve::P384),
        KeyType::ECDH(ECCCurve::P384),
        KeyVersion::V6,
    );
    check(
        KeyType::ECDSA(ECCCurve::P521),
        KeyType::ECDH(ECCCurve::P521),
        KeyVersion::V4,
    );
}

#[test]
fn brainpool_curves() {
    let curve = pick(&[
        ECCCurve::BrainpoolP256r1,
        ECCCurve::BrainpoolP384r1,
        ECCCurve::BrainpoolP512r1,
    ]);
    check(
        KeyType::ECDSA(curve.clone()),
        KeyType::ECDH(curve),
        pick(&[KeyVersion::V4, KeyVersion::V6]),
    );
}

#[test]
fn rsa() {
    check(
        KeyType::Rsa(3072),
        KeyType::Rsa(3072),
        pick(&[KeyVersion::V4, KeyVersion::V6]),
    );
}

#[test]
fn post_quantum() {
    check(
        KeyType::MlDsa65Ed25519,
        KeyType::MlKem768X25519,
        KeyVersion::V6,
    );
    check(
        KeyType::MlDsa87Ed448,
        KeyType::MlKem1024X448,
        KeyVersion::V6,
    );
    check(KeyType::Ed25519, KeyType::MlKem768X25519, KeyVersion::V4);
    check(
        KeyType::SlhDsaShake128f,
        KeyType::MlKem768X25519,
        KeyVersion::V6,
    );
}

/// draft-ietf-openpgp-nist-bp-comp's composites.
#[test]
fn nist_bp_composites() {
    check(KeyType::MlDsa65P384, KeyType::MlKem768P384, KeyVersion::V6);
    check(KeyType::MlDsa87P521, KeyType::MlKem1024P521, KeyVersion::V6);
    check(
        KeyType::MlDsa65BrainpoolP384,
        KeyType::MlKem768BrainpoolP384,
        KeyVersion::V6,
    );
    check(
        KeyType::MlDsa87BrainpoolP512,
        KeyType::MlKem1024BrainpoolP512,
        KeyVersion::V6,
    );
}

/// BIP 62's low `s`: the `k256` crate (and so rPGP) rejects the high half.
#[test]
fn secp256k1_signs_low_s() {
    const HALF_ORDER: [u8; 32] = [
        0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b,
        0x20, 0xa0,
    ];
    let key = generate(
        KeyType::ECDSA(ECCCurve::Secp256k1),
        KeyType::ECDH(ECCCurve::P256),
        KeyVersion::V4,
    );
    let public = key.to_public_key();
    message_round_trip(&key, &public);
    for _ in 0..32 {
        let data = random_bytes(64);
        let sig = DetachedSignature::sign_binary_data(
            TestRng,
            &key.primary_key,
            &Password::empty(),
            HashAlgorithm::Sha256,
            &data[..],
        )
        .expect("signs");
        sig.verify(&public, &data).expect("verifies");
        let Some(SignatureBytes::Mpis(mpis)) = sig.signature.signature() else {
            panic!("ECDSA signs MPIs");
        };
        let s = mpis[1].as_ref();
        let s = [vec![0; 32 - s.len()], s.to_vec()].concat();
        assert!(s.as_slice() <= HALF_ORDER.as_slice());
    }
}

/// rPGP clamps X448 secrets before checking a v4 key's checksum, so a key
/// generated unclamped fails to load there.
#[test]
fn x448_secrets_are_generated_clamped() {
    for _ in 0..16 {
        let key = glomar_pgp::crypto::x448::SecretKey::generate(TestRng);
        let secret = key.as_bytes();
        assert_eq!(secret[0] & 3, 0);
        assert_eq!(secret[55] & 0x80, 0x80);
    }
}

/// RFC 9580 §5.5.5.6.1.1: a legacy Curve25519 secret is stored clamped, in big
/// endian. GnuPG uses it as stored.
#[test]
fn legacy_curve25519_secrets_are_generated_clamped() {
    for _ in 0..16 {
        let key =
            glomar_pgp::crypto::ecdh::SecretKey::generate(TestRng, &ECCCurve::Curve25519Legacy)
                .expect("generates");
        let secret = key.to_bytes();
        assert_eq!((secret[31] & 7, secret[0] & 0xc0), (0, 0x40));
    }
}
