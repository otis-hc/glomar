//! Certificate selection, output and resource policies.

#[path = "common/random.rs"]
mod random;

use std::fs;
use std::path::PathBuf;

use glomar_pgp::armor::DearmorOptions;
use glomar_pgp::composed::{
    Any, ArmorOptions, CleartextSignedMessage, DecryptionOptions, Deserializable,
    DetachedSignature, EncryptionCaps, KeyType, KeyUsage, Message, MessageBuilder,
    SecretKeyParamsBuilder, SignedSecretKey, SubkeyParamsBuilder, TheRing,
};
use glomar_pgp::crypto::aead::{AeadAlgorithm, ChunkSize};
use glomar_pgp::crypto::hash::HashAlgorithm;
use glomar_pgp::crypto::sym::SymmetricKeyAlgorithm as Sym;
use glomar_pgp::packet::{
    PacketTrait, RevocationCode, SignatureConfig, SignatureType, Subpacket, SubpacketData, UserId,
};
use glomar_pgp::ser::Serialize;
use glomar_pgp::types::{
    Argon2Limits, CompressionAlgorithm, Duration, KeyDetails as _, KeyVersion, PacketHeaderVersion,
    Password, StringToKey, Timestamp,
};
use random::TestRng;

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

#[test]
fn replace_file_only_on_success() -> Result {
    struct Dir(PathBuf);
    impl Drop for Dir {
        fn drop(&mut self) {
            drop(fs::remove_dir_all(&self.0));
        }
    }
    let path = std::env::temp_dir().join(format!("glomar-pgp-{:x}", rand::random::<u64>()));
    fs::create_dir(&path)?;
    let dir = Dir(path);
    let file = dir.0.join("message");
    let data = random::random_bytes(8193);
    for armored in [false, true] {
        fs::write(&file, &data)?;
        let write = |source| {
            let builder = MessageBuilder::from_file(source);
            if armored {
                builder.to_armored_file(TestRng, &file, ArmorOptions::default())
            } else {
                builder.to_file(TestRng, &file)
            }
        };
        assert!(write(dir.0.join("missing")).is_err());
        assert_eq!(fs::read(&file)?, data);
        write(file.clone())?;
        let mut msg = if armored {
            Message::from_armor_file(&file)?.0
        } else {
            Message::from_file(&file)?
        };
        assert_eq!(msg.as_data_vec()?, data);
        assert_eq!(fs::read_dir(&dir.0)?.count(), 1);
    }
    Ok(())
}

#[test]
fn uncompressed_is_literal_and_limits_include_eof() -> Result {
    let mut builder = MessageBuilder::from_bytes("", "hello");
    builder
        .compression(CompressionAlgorithm::ZIP)
        .compression(CompressionAlgorithm::Uncompressed);
    let bytes = builder.to_vec(TestRng)?;
    assert_eq!(
        bytes,
        MessageBuilder::from_bytes("", "hello").to_vec(TestRng)?
    );
    assert!(
        Message::from_bytes(bytes.as_slice())?
            .as_data_vec_with_limit(4)
            .is_err()
    );
    assert_eq!(
        Message::from_bytes(bytes.as_slice())?.as_data_vec_with_limit(5)?,
        b"hello"
    );
    Ok(())
}

fn checksum() -> ArmorOptions<'static> {
    ArmorOptions {
        include_checksum: true,
        ..ArmorOptions::default()
    }
}

const LIMITS: Argon2Limits = Argon2Limits {
    max_m_enc: 9,
    max_t: 1,
};

#[test]
fn per_message_limits_and_v2_armor() -> Result {
    let pw = Password::from("message");
    let mut builder = MessageBuilder::from_bytes("", "hello").seipd_v2(
        TestRng,
        Sym::AES256,
        AeadAlgorithm::Ocb,
        ChunkSize::default(),
    );
    builder.encrypt_with_password(TestRng, StringToKey::new_argon2(TestRng, 1, 1, 10), &pw)?;
    let armor = builder.to_armored_string(TestRng, checksum())?;
    assert!(!armor.contains("\n="));
    let ring = TheRing {
        message_password: vec![&pw],
        decrypt_options: DecryptionOptions::new().set_argon2_limits(LIMITS),
        ..TheRing::default()
    };
    assert!(
        Message::from_string(&armor)?
            .0
            .decrypt_the_ring(ring, true)
            .is_err()
    );
    assert_eq!(
        Message::from_string(&armor)?
            .0
            .decrypt_with_password(&pw)?
            .as_data_vec()?,
        b"hello"
    );
    Ok(())
}

fn builder(version: KeyVersion) -> SecretKeyParamsBuilder {
    let mut params = SecretKeyParamsBuilder::default();
    params
        .version(version)
        .key_type(KeyType::Ed25519)
        .can_sign(true)
        .can_certify(true)
        .primary_user_id("Alice".into())
        .created_at(Timestamp::from_secs(100));
    params
}

#[test]
fn key_versions_headers_and_password_changes() -> Result {
    assert!(
        SecretKeyParamsBuilder::default()
            .key_type(KeyType::Ed25519)
            .can_sign(true)
            .build()
            .is_err()
    );
    assert!(
        builder(KeyVersion::V6)
            .packet_version(PacketHeaderVersion::Old)
            .build()
            .is_err()
    );
    let pw = Password::from("test");
    for version in [KeyVersion::V4, KeyVersion::V6] {
        let format = if version == KeyVersion::V4 {
            PacketHeaderVersion::Old
        } else {
            PacketHeaderVersion::default()
        };
        let mut key = builder(version)
            .packet_version(format)
            .build()?
            .generate(TestRng)?;
        assert_eq!(key.primary_key.packet_header_version(), format);
        let public = key.to_public_key();
        assert!(
            !public
                .to_armored_string(ArmorOptions::default())?
                .contains("\n=")
        );
        assert_eq!(
            public.to_armored_string(checksum())?.contains("\n="),
            version == KeyVersion::V4
        );
        let original = key.to_bytes()?;
        key.primary_key.set_password(TestRng, &pw)?;
        let mut parsed = SignedSecretKey::from_bytes(key.to_bytes()?.as_slice())?;
        assert_eq!(parsed, key);
        if version == KeyVersion::V6 {
            assert!(
                parsed
                    .primary_key
                    .unlock_with_limits(&pw, LIMITS, |_, _| Ok(()))
                    .is_err()
            );
        }
        parsed.primary_key.remove_password(&pw)?;
        assert_eq!(parsed.to_bytes()?, original);
    }
    Ok(())
}

#[test]
fn signature_armor_roundtrip() -> Result {
    let key = builder(KeyVersion::V4).build()?.generate(TestRng)?;
    let pw = Password::empty();
    let sig = DetachedSignature::sign_binary_data(
        TestRng,
        &key.primary_key,
        &pw,
        HashAlgorithm::Sha256,
        b"hello".as_slice(),
    )?;
    let armor = sig.to_armored_string(checksum())?;
    let opt = DearmorOptions::new().enable_crc24_check();
    let parse = |s: &str| DetachedSignature::from_armor_single_buf_with_options(s.as_bytes(), opt);
    assert_eq!(parse(&armor)?.0, sig);
    let (body, footer) = armor.split_once("\n=").ok_or("missing checksum")?;
    let wrong = if footer.starts_with('A') { "B" } else { "A" };
    let rest = footer.get(1..).ok_or("empty checksum")?;
    let damaged = format!("{body}\n={wrong}{rest}");
    assert!(parse(&damaged).is_err());
    assert!(Any::from_armor_buf_with_options(damaged.as_bytes(), opt).is_err());
    assert!(DetachedSignature::from_string(body).is_err());
    Ok(())
}

#[test]
fn cleartext_preserves_final_cr() -> Result {
    let key = builder(KeyVersion::V4).build()?.generate(TestRng)?;
    let text = "From Alice\n- message\r";
    let clear = CleartextSignedMessage::sign(TestRng, text, &key.primary_key, &Password::empty())?;
    let armor = clear.to_armored_string(checksum())?;
    assert!(armor.contains("\n- From Alice\n- - message"));
    let invalid = armor.replacen("Hash: ", "Hash: none,", 1);
    assert!(CleartextSignedMessage::from_string(&invalid).is_err());
    let (parsed, _) = CleartextSignedMessage::from_string(&armor)?;
    assert_eq!(parsed.signed_text(), clear.signed_text());
    parsed.verify(key.primary_key.public_key())?;
    Ok(())
}

#[test]
fn v6_signature_armor() -> Result {
    let key = builder(KeyVersion::V6).build()?.generate(TestRng)?;
    let pw = Password::empty();
    let clear = CleartextSignedMessage::sign(TestRng, "hello", &key.primary_key, &pw)?
        .to_armored_string(checksum())?;
    assert!(!clear.contains("\nHash:"));
    assert!(!clear.contains("\n="));
    CleartextSignedMessage::from_string(&clear)?
        .0
        .verify(key.primary_key.public_key())?;
    let detached = DetachedSignature::sign_binary_data(
        TestRng,
        &key.primary_key,
        &pw,
        HashAlgorithm::Sha512,
        b"hello".as_slice(),
    )?
    .to_armored_string(checksum())?;
    assert!(!detached.contains("\n="));
    Ok(())
}

#[test]
fn pinned_certificate_and_subkey_revocations() -> Result {
    let version = KeyVersion::V6;
    let sub = SubkeyParamsBuilder::default()
        .version(version)
        .key_type(KeyType::X25519)
        .can_encrypt(EncryptionCaps::All)
        .build()?;
    assert!(
        builder(KeyVersion::V4)
            .subkeys(vec![sub.clone()])
            .build()
            .is_err()
    );
    let secret = builder(version)
        .subkeys(vec![sub])
        .build()?
        .generate(TestRng)?;
    let mut cert = secret.to_public_key();
    let primary = &cert.primary_key;
    let preferences = cert
        .details
        .direct_signatures
        .first()
        .ok_or("missing direct signature")?;
    assert!(
        preferences
            .features()
            .is_some_and(glomar_pgp::packet::Features::seipd_v2)
    );
    assert_eq!(
        preferences.preferred_aead_algs(),
        &[(Sym::AES256, AeadAlgorithm::Ocb)]
    );
    let trusted = primary.fingerprint();
    let now = Timestamp::now();
    let sub = cert.public_subkeys.first_mut().ok_or("missing subkey")?;
    let fingerprint = sub.key.fingerprint();
    assert!(cert.validate_at(&fingerprint, now).is_err());
    let valid = cert.validate_at(&trusted, now)?;
    valid.primary_key(KeyUsage::Sign)?;
    assert!(valid.primary_key(KeyUsage::EncryptStorage).is_err());
    valid.subkey(&fingerprint, KeyUsage::EncryptStorage)?;
    assert!(valid.subkey(&fingerprint, KeyUsage::Sign).is_err());

    let revoke = |typ| -> Result<_> {
        let mut config = SignatureConfig::from_key(TestRng, &secret.primary_key, typ)?;
        config.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(now))?,
            Subpacket::regular(SubpacketData::IssuerFingerprint(trusted.clone()))?,
        ];
        Ok(config)
    };
    let pw = Password::empty();
    let sub = cert.public_subkeys.first_mut().ok_or("missing subkey")?;
    sub.signatures.push(
        revoke(SignatureType::SubkeyRevocation)?.sign_subkey_binding(
            &secret.primary_key,
            primary,
            &pw,
            &sub.key,
        )?,
    );
    assert!(
        cert.validate_at(&trusted, now)?
            .subkey(&fingerprint, KeyUsage::EncryptStorage)
            .is_err()
    );
    cert.details
        .revocation_signatures
        .push(revoke(SignatureType::KeyRevocation)?.sign_key(&secret.primary_key, &pw, primary)?);
    cert.verify_bindings()?;
    assert!(cert.validate_at(&trusted, now).is_err());
    cert.details.revocation_signatures.clear();
    cert.details.direct_signatures.clear();
    assert!(cert.validate_at(&trusted, now).is_err());
    Ok(())
}

#[test]
fn current_self_signature_controls_expiry_and_preferences() -> Result {
    let pw = Password::empty();
    for version in [KeyVersion::V4, KeyVersion::V6] {
        let secret = builder(version).build()?.generate(TestRng)?;
        let mut cert = secret.to_public_key();
        let key = &secret.primary_key;
        let primary = &cert.primary_key;
        let trusted = primary.fingerprint();
        let user = cert.details.users.first_mut().ok_or("missing user")?;
        let direct = version == KeyVersion::V6;
        let typ = if direct {
            SignatureType::Key
        } else {
            SignatureType::CertPositive
        };
        let signatures = if direct {
            &mut cert.details.direct_signatures
        } else {
            &mut user.signatures
        };
        signatures.clear();
        for (time, sym) in [(110, Sym::AES256), (120, Sym::AES128), (180, Sym::AES192)] {
            let mut config = SignatureConfig::from_key(TestRng, key, typ)?;
            config.hashed_subpackets = vec![
                Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                    time,
                )))?,
                Subpacket::regular(SubpacketData::IssuerFingerprint(trusted.clone()))?,
                Subpacket::regular(SubpacketData::KeyExpirationTime(Duration::from_secs(100)))?,
                Subpacket::regular(SubpacketData::PreferredSymmetricAlgorithms(vec![sym]))?,
            ];
            signatures.push(if direct {
                config.sign_key(key, &pw, primary)?
            } else {
                config.sign_certification(key, primary, &pw, user.id.tag(), &user.id)?
            });
        }
        cert.verify_bindings()?;
        let valid = cert.validate_at(&trusted, Timestamp::from_secs(150))?;
        let details = valid.as_unsigned().sign(TestRng, key, primary, &pw)?;
        let sig = if direct {
            details.direct_signatures.first()
        } else {
            details.users.first().and_then(|u| u.signatures.first())
        };
        let sig = sig.ok_or("missing renewed signature")?;
        assert_eq!(sig.preferred_symmetric_algs(), &[Sym::AES128]);
        assert_eq!(sig.key_expiration_time(), Some(Duration::from_secs(100)));
        assert!(
            cert.validate_at(&trusted, Timestamp::from_secs(200))
                .is_err()
        );
    }
    Ok(())
}

/// Lifetimes, added subkeys and User IDs, and revocations, as
/// `validate_at` sees the edited certificate.
#[test]
fn certificates_are_edited() -> Result {
    let pw = Password::from("pw");
    for version in [KeyVersion::V4, KeyVersion::V6] {
        let mut key = builder(version)
            .passphrase(Some("pw".into()))
            .created_at(Timestamp::now())
            .expiration(Some(Duration::from_secs(1000)))
            .build()?
            .generate(TestRng)?;
        let trusted = key.primary_key.fingerprint();
        let at = |seconds| Timestamp::from_secs(key.primary_key.created_at().as_secs() + seconds);
        let (soon, later) = (at(999), at(5000));
        let cert = key.to_public_key();
        cert.validate_at(&trusted, soon)?;
        assert!(cert.validate_at(&trusted, later).is_err());

        let sub = SubkeyParamsBuilder::default()
            .version(version)
            .key_type(KeyType::X25519)
            .can_encrypt(EncryptionCaps::All)
            .expiration(Some(Duration::from_secs(2000)))
            .build()?;
        key.add_subkey(TestRng, &pw, sub)?;
        let sub = key.secret_subkeys.first().ok_or("no subkey")?;
        let sub = sub.key.fingerprint();
        let id = UserId::from_str(PacketHeaderVersion::New, "Alice at work")?;
        key.add_user_id(TestRng, &pw, id.clone())?;
        key.set_expiration(TestRng, &pw, None)?;
        key.verify_bindings()?;
        let cert = key.to_public_key();
        assert_eq!(cert.details.users.len(), 2);
        let valid = cert.validate_at(&trusted, later)?;
        assert!(valid.subkey(&sub, KeyUsage::EncryptStorage).is_err());

        key.set_subkey_expiration(TestRng, &pw, &sub, Some(Duration::from_secs(9000)))?;
        let cert = key.to_public_key();
        let valid = cert.validate_at(&trusted, later)?;
        valid.subkey(&sub, KeyUsage::EncryptStorage)?;
        assert_eq!(valid.as_unsigned(), cert.details.as_unsigned());

        key.revoke_user_id(TestRng, &pw, &id, "moved")?;
        key.revoke_subkey(TestRng, &pw, &sub, RevocationCode::KeyRetired, "old")?;
        let cert = key.to_public_key();
        let valid = cert.validate_at(&trusted, later)?;
        assert!(valid.subkey(&sub, KeyUsage::EncryptStorage).is_err());
        assert!(!format!("{:?}", valid.as_unsigned()).contains("Alice at work"));
        assert!(key.set_subkey_expiration(TestRng, &pw, &sub, None).is_err());
        assert!(
            key.revoke_subkey(TestRng, &pw, &trusted, RevocationCode::NoReason, "")
                .is_err()
        );

        let revocation = key.revocation(TestRng, &pw, RevocationCode::KeyCompromised, "stolen")?;
        assert_eq!(
            revocation.revocation_reason_string().map(|r| &r[..]),
            Some(&b"stolen"[..])
        );
        key.to_public_key().validate_at(&trusted, later)?;
        key.details.revocation_signatures.push(revocation);
        key.verify_bindings()?;
        assert!(key.to_public_key().validate_at(&trusted, later).is_err());
        assert!(key.set_expiration(TestRng, &pw, None).is_err());
    }
    Ok(())
}
