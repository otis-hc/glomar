//! Interoperability with GnuPG for the legacy algorithms no other sample
//! covers: DSA, ElGamal, 1024-bit keys, the Brainpool curves, secp256k1,
//! GnuPG's Ed448 and X448, the 64-bit ciphers, Camellia, Twofish, MD5,
//! RIPEMD-160 and BZip2. GnuPG makes the keys, as glomar generates neither DSA
//! nor ElGamal keys. Skipped without `/usr/bin/gpg`.
#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "tests report failure by panicking"
)]

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;

use common::{TestRng, random_bytes};
use glomar_pgp::composed::{
    ArmorOptions, CleartextSignedMessage, DecryptionOptions, Deserializable, DetachedSignature,
    Edata, EncryptionCaps, KeyType, Message, MessageBuilder, SecretKeyParamsBuilder,
    SignedPublicKey, SignedSecretKey, SubkeyParamsBuilder, TheRing,
};
#[cfg(feature = "legacy")]
use glomar_pgp::crypto::aead::AeadAlgorithm;
use glomar_pgp::crypto::aead::ChunkSize;
use glomar_pgp::crypto::ecc_curve::ECCCurve;
use glomar_pgp::crypto::hash::HashAlgorithm;
use glomar_pgp::crypto::sym::SymmetricKeyAlgorithm;
use glomar_pgp::packet::{RevocationCode, UserId};
use glomar_pgp::ser::Serialize;
use glomar_pgp::types::{
    CompressionAlgorithm, Duration, KeyDetails, KeyVersion, PacketHeaderVersion, Password,
    SigningKey, StringToKey,
};

const GPG: &str = "/usr/bin/gpg";

#[cfg(feature = "legacy")]
fn pick<T: Clone>(items: &[T]) -> T {
    items[rand::random_range(0..items.len())].clone()
}

/// A throwaway GnuPG home.
struct Gpg(PathBuf);

impl Gpg {
    fn new() -> Option<Self> {
        Path::new(GPG).exists().then(|| {
            let dir =
                std::env::temp_dir().join(format!("glomar-pgp-{:016x}", rand::random::<u64>()));
            let mut builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
            builder.create(&dir).expect("temp dir");
            Self(dir)
        })
    }

    fn run(&self, args: &[&str]) -> Vec<u8> {
        self.run_with("", args)
    }

    fn run_with(&self, passphrase: &str, args: &[&str]) -> Vec<u8> {
        let out = Command::new(GPG)
            .env("GNUPGHOME", &self.0)
            .args([
                "--batch",
                "--yes",
                "--pinentry-mode",
                "loopback",
                "--passphrase",
                passphrase,
            ])
            .args(["--trust-model", "always", "--allow-weak-digest-algos"])
            .args(["--allow-old-cipher-algos"])
            .args(args)
            .output()
            .expect("runs gpg");
        assert!(
            out.status.success(),
            "gpg {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        out.stdout
    }

    fn file(&self, name: &str, data: &[u8]) -> String {
        let path = self.0.join(name);
        std::fs::write(&path, data).expect("writes");
        path.to_str().expect("utf-8").to_owned()
    }

    /// A key of `primary` and, if given, an `encrypt` subkey; its secret
    /// key as glomar reads it.
    fn generate(&self, uid: &str, primary: &str, encrypt: Option<&str>) -> SignedSecretKey {
        // GnuPG makes Ed448 and X448 keys, as LibrePGP v5 keys, only so.
        let mode: &[&str] = if primary == "ed448" {
            &["--compliance", "gnupg"]
        } else {
            &[]
        };
        self.run(&[mode, &["--quick-gen-key", uid, primary, "sign", "never"]].concat());
        if let Some(sub) = encrypt {
            let fpr = self.fingerprint(uid);
            self.run(&[mode, &["--quick-add-key", &fpr, sub, "encr", "never"]].concat());
        }
        let armored = self.run(&["--armor", "--export-secret-keys", uid]);
        let key = SignedSecretKey::from_armor_single(&armored[..])
            .expect(primary)
            .0;
        key.verify_bindings().expect(primary);
        key
    }

    fn fingerprint(&self, uid: &str) -> String {
        let out =
            String::from_utf8(self.run(&["--with-colons", "--list-keys", uid])).expect("utf-8");
        out.lines()
            .find_map(|l| l.strip_prefix("fpr:::::::::"))
            .and_then(|l| l.split(':').next())
            .expect("fingerprint")
            .to_owned()
    }
}

impl Drop for Gpg {
    fn drop(&mut self) {
        Command::new("gpgconf")
            .env("GNUPGHOME", &self.0)
            .args(["--kill", "gpg-agent"])
            .status()
            .ok();
        std::fs::remove_dir_all(&self.0).ok();
    }
}

/// Signed and encrypted messages both ways, with DSA and ElGamal or a
/// Brainpool curve, in Camellia or Twofish; then GnuPG's OCB in the same
/// cipher.
#[cfg(feature = "legacy")]
#[test]
fn legacy_keys_both_ways() {
    let Some(gpg) = Gpg::new() else {
        return;
    };
    let curve = pick(&["brainpoolP256r1", "brainpoolP384r1", "brainpoolP512r1"]);
    let (dsa, elg) = pick(&[("dsa2048", "elg2048"), ("dsa3072", "elg3072")]);
    for (uid, primary, sub) in [
        ("dsa@example.org", dsa, elg),
        ("bp@example.org", curve, curve),
    ] {
        let key = gpg.generate(uid, primary, Some(sub));
        let public = SignedPublicKey::from(key.clone());
        let (cipher, sym) = pick(&[
            ("CAMELLIA128", SymmetricKeyAlgorithm::Camellia128),
            ("CAMELLIA192", SymmetricKeyAlgorithm::Camellia192),
            ("CAMELLIA256", SymmetricKeyAlgorithm::Camellia256),
            ("TWOFISH", SymmetricKeyAlgorithm::Twofish),
        ]);
        let hash = if curve == "brainpoolP512r1" && primary == curve {
            HashAlgorithm::Sha512
        } else {
            pick(&[HashAlgorithm::Sha384, HashAlgorithm::Sha512])
        };
        let data = random_bytes(rand::random_range(1..5000));

        let path = gpg.file("plain", &data);
        let theirs = gpg.run(&[
            "--cipher-algo",
            cipher,
            "--digest-algo",
            &hash.to_string(),
            "-u",
            uid,
            "-r",
            uid,
            "--sign",
            "--encrypt",
            "-o",
            "-",
            &path,
        ]);
        let msg = Message::from_bytes(&theirs[..]).expect(primary);
        let mut msg = msg.decrypt(&Password::empty(), &key).expect(primary);
        if matches!(msg, Message::Compressed { .. }) {
            msg = msg.decompress().expect(primary);
        }
        assert_eq!(msg.as_data_vec().expect(primary), data, "{primary}");
        msg.verify(&public).expect(primary);

        let mut builder = MessageBuilder::from_bytes("", data.clone()).seipd_v1(TestRng, sym);
        builder
            .sign(&key.primary_key, Password::empty(), hash)
            .encrypt_to_key(TestRng, &public.public_subkeys[0].key)
            .expect(primary);
        // RFC 9580 §5.1.4: no v6 PKESK to ElGamal.
        let v6 = MessageBuilder::from_bytes("", data.clone())
            .seipd_v2(TestRng, sym, AeadAlgorithm::Ocb, ChunkSize::default())
            .encrypt_to_key(TestRng, &public.public_subkeys[0].key)
            .map(|_| ());
        assert_eq!(v6.is_err(), primary == dsa, "{primary}: {v6:?}");
        let ours = builder.to_vec(TestRng).expect(primary);
        gpg_opens(&gpg, "", &ours, &data, true);

        // GnuPG's OCB Encrypted Data packet, in the same cipher.
        let theirs = gpg.run(&[
            "--force-ocb",
            "--cipher-algo",
            cipher,
            "-r",
            uid,
            "--encrypt",
            "-o",
            "-",
            &path,
        ]);
        let mut msg = open_ocb(&theirs, &key);
        assert_eq!(msg.as_data_vec().expect(cipher), data, "{cipher} OCB");
    }
}

/// RSA signatures over MD5 and RIPEMD-160 verify, and a password-encrypted
/// message with an MD5 S2K decrypts.
#[test]
fn legacy_digests() {
    let Some(gpg) = Gpg::new() else {
        return;
    };
    let key = gpg.generate("rsa@example.org", "rsa2048", None);
    let public = SignedPublicKey::from(key);
    let data = random_bytes(rand::random_range(1..5000));
    let path = gpg.file("plain", &data);
    for digest in ["MD5", "RIPEMD160"] {
        let sig = gpg.run(&[
            "--digest-algo",
            digest,
            "-u",
            "rsa@example.org",
            "--detach-sign",
            "-o",
            "-",
            &path,
        ]);
        let sig = DetachedSignature::from_bytes(&sig[..]).expect(digest);
        assert_eq!(sig.verify(&public, &data).is_ok(), cfg!(feature = "legacy"));
        assert!(sig.verify(&public, b"other").is_err(), "{digest}");
    }

    let password = format!("pw {:x}", rand::random::<u64>());
    let out = gpg.run_with(
        &password,
        &[
            "--s2k-digest-algo",
            "MD5",
            "--s2k-mode",
            "3",
            "--cipher-algo",
            "CAMELLIA256",
            "--symmetric",
            "-o",
            "-",
            &path,
        ],
    );
    let msg = Message::from_bytes(&out[..]).expect("parses");
    let mut msg = msg
        .decrypt_with_password(&password.as_str().into())
        .expect("decrypts");
    if matches!(msg, Message::Compressed { .. }) {
        msg = msg.decompress().expect("decompresses");
    }
    assert_eq!(msg.as_data_vec().expect("reads"), data);
}

/// Decrypts `msg` with `key`, or with `password` if given, and checks it
/// carries `data`; verifies its signature if `signer` is given.
fn open(
    msg: &[u8],
    key: &SignedSecretKey,
    password: Option<&str>,
    signer: Option<&SignedPublicKey>,
    data: &[u8],
) {
    let msg = Message::from_bytes(msg).expect("parses");
    let mut msg = match password {
        Some(pw) => msg.decrypt_with_password(&pw.into()),
        None => msg.decrypt(&Password::empty(), key),
    }
    .expect("decrypts");
    if matches!(msg, Message::Compressed { .. }) {
        msg = msg.decompress().expect("decompresses");
    }
    assert_eq!(msg.as_data_vec().expect("reads"), data);
    if let Some(public) = signer {
        msg.verify(public).expect("verifies");
    }
}

/// `ours` decrypts in GnuPG to `data`, with a good signature if `signed`.
fn gpg_opens(gpg: &Gpg, passphrase: &str, ours: &[u8], data: &[u8], signed: bool) {
    let ours = gpg.file("ours.gpg", ours);
    let out = gpg.file("out", b"");
    let status = gpg.run_with(
        passphrase,
        &["--status-fd", "1", "-o", &out, "--decrypt", &ours],
    );
    let status = String::from_utf8(status).expect("utf-8");
    assert!(status.contains("[GNUPG:] DECRYPTION_OKAY"), "{status}");
    assert_eq!(!signed, !status.contains("[GNUPG:] GOODSIG"), "{status}");
    assert_eq!(std::fs::read(gpg.0.join("out")).expect("reads"), data);
}

/// IDEA, Triple DES, CAST5 and Blowfish in SEIPDv1 both ways, to a key and
/// to a passphrase.
#[test]
fn legacy_64bit_ciphers_both_ways() {
    let Some(gpg) = Gpg::new() else {
        return;
    };
    let uid = "c@example.org";
    let key = gpg.generate(uid, "ed25519", Some("cv25519"));
    let public = SignedPublicKey::from(key.clone());
    let password = format!("pw {:x}", rand::random::<u64>());
    for (name, sym) in [
        ("IDEA", SymmetricKeyAlgorithm::IDEA),
        ("3DES", SymmetricKeyAlgorithm::TripleDES),
        ("CAST5", SymmetricKeyAlgorithm::CAST5),
        ("BLOWFISH", SymmetricKeyAlgorithm::Blowfish),
    ] {
        let data = random_bytes(rand::random_range(1..5000));
        let path = gpg.file("plain", &data);
        let to_key = gpg.run(&["--cipher-algo", name, "-r", uid, "-e", "-o", "-", &path]);
        open(&to_key, &key, None, None, &data);
        let to_pw = gpg.run_with(
            &password,
            &["--cipher-algo", name, "--symmetric", "-o", "-", &path],
        );
        open(&to_pw, &key, Some(&password), None, &data);

        let mut builder = MessageBuilder::from_bytes("", data.clone()).seipd_v1(TestRng, sym);
        if !cfg!(feature = "legacy") && sym != SymmetricKeyAlgorithm::Blowfish {
            assert!(
                builder
                    .encrypt_to_key(TestRng, &public.public_subkeys[0].key)
                    .is_err()
            );
            assert!(builder.to_vec(TestRng).is_err());
            continue;
        }
        builder
            .encrypt_to_key(TestRng, &public.public_subkeys[0].key)
            .expect(name);
        gpg_opens(
            &gpg,
            "",
            &builder.to_vec(TestRng).expect(name),
            &data,
            false,
        );
        let mut builder = MessageBuilder::from_bytes("", data.clone()).seipd_v1(TestRng, sym);
        builder
            .encrypt_with_password(StringToKey::new_default(TestRng), &password.as_str().into())
            .expect(name);
        gpg_opens(
            &gpg,
            &password,
            &builder.to_vec(TestRng).expect(name),
            &data,
            false,
        );
    }
}

/// Signed and encrypted BZip2 both ways, past one 100k block.
#[test]
fn bzip2_both_ways() {
    let Some(gpg) = Gpg::new() else {
        return;
    };
    let uid = "z@example.org";
    let key = gpg.generate(uid, "ed25519", Some("cv25519"));
    let public = SignedPublicKey::from(key.clone());
    let data: Vec<u8> = random_bytes(rand::random_range(1..300_000))
        .iter()
        .map(|b| b'a' + (b & 3))
        .collect();
    let path = gpg.file("plain", &data);
    let theirs = gpg.run(&[
        "--compress-algo",
        "BZIP2",
        "-u",
        uid,
        "-r",
        uid,
        "-s",
        "-e",
        "-o",
        "-",
        &path,
    ]);
    let listed = gpg.run(&["--list-packets", &gpg.file("theirs.gpg", &theirs)]);
    assert!(String::from_utf8_lossy(&listed).contains("compressed packet: algo=3"));
    open(&theirs, &key, None, Some(&public), &data);

    let mut builder = MessageBuilder::from_bytes("", data.clone())
        .seipd_v1(TestRng, SymmetricKeyAlgorithm::AES256);
    builder
        .sign(&key.primary_key, Password::empty(), HashAlgorithm::Sha256)
        .compression(CompressionAlgorithm::BZip2)
        .encrypt_to_key(TestRng, &public.public_subkeys[0].key)
        .expect("encrypts");
    gpg_opens(
        &gpg,
        "",
        &builder.to_vec(TestRng).expect("bzip2"),
        &data,
        true,
    );
}

/// GnuPG's curves beyond RFC 9580: secp256k1 both ways, and Ed448 and X448
/// (LibrePGP v5 keys, which glomar reads but does not sign with) from
/// GnuPG, and encrypted to.
#[test]
fn gnupg_curves() {
    let Some(gpg) = Gpg::new() else {
        return;
    };
    for (uid, curve, sub) in [
        ("k1@example.org", "secp256k1", "secp256k1"),
        ("448@example.org", "ed448", "cv448"),
    ] {
        let key = gpg.generate(uid, curve, Some(sub));
        let public = SignedPublicKey::from(key.clone());
        let data = random_bytes(rand::random_range(1..5000));
        let path = gpg.file("plain", &data);
        let theirs = gpg.run(&[
            "-u",
            uid,
            "-r",
            uid,
            "--sign",
            "--encrypt",
            "-o",
            "-",
            &path,
        ]);
        open(&theirs, &key, None, Some(&public), &data);

        let mut builder = MessageBuilder::from_bytes("", data.clone())
            .seipd_v1(TestRng, SymmetricKeyAlgorithm::AES256);
        let hash = key.primary_key.hash_alg();
        builder.sign(&key.primary_key, Password::empty(), hash);
        let armor = ArmorOptions {
            include_checksum: true,
            ..ArmorOptions::default()
        };
        let text = "- dashed\r\nlast line";
        let clear =
            CleartextSignedMessage::sign(TestRng, text, &key.primary_key, &Password::empty())
                .and_then(|msg| msg.to_armored_string(armor))
                .expect(curve);
        gpg.run(&["--verify", &gpg.file("clear", clear.as_bytes())]);
        builder
            .encrypt_to_key(TestRng, &public.public_subkeys[0].key)
            .expect(curve);
        gpg_opens(
            &gpg,
            "",
            &builder.to_vec(TestRng).expect(curve),
            &data,
            true,
        );
    }
}

/// The status lines of a key and its subkeys and User IDs in GnuPG.
fn listing(gpg: &Gpg, uid: &str) -> Vec<Vec<String>> {
    let out = gpg.run(&["--with-colons", "--fixed-list-mode", "--list-keys", uid]);
    let out = String::from_utf8(out).expect("utf-8");
    out.lines()
        .filter(|l| ["pub:", "sub:", "uid:"].iter().any(|p| l.starts_with(p)))
        .map(|l| l.split(':').map(str::to_owned).collect())
        .collect()
}

/// Opens GnuPG's OCB packet, up to the signed or literal data.
fn open_ocb<'a>(message: &'a [u8], key: &SignedSecretKey) -> Message<'a> {
    let no_password = Password::empty();
    let ring = TheRing {
        secret_keys: vec![key],
        key_passwords: vec![&no_password],
        decrypt_options: DecryptionOptions::new().enable_gnupg_aead(),
        ..TheRing::default()
    };
    let msg = Message::from_bytes(message).expect("parses");
    assert!(matches!(
        &msg,
        Message::Encrypted {
            edata: Edata::GnupgAeadData { .. },
            ..
        }
    ));
    let (msg, _) = msg.decrypt_the_ring(ring, true).expect("decrypts");
    if matches!(msg, Message::Compressed { .. }) {
        return msg.decompress().expect("decompresses");
    }
    msg
}

/// GnuPG takes glomar's v5 key, with its lifetimes, and reads its
/// signatures of every form; OCB opens both ways, to the key and to a
/// passphrase; then GnuPG sees the key's subkey and User ID revoked.
#[test]
fn librepgp_v5_both_ways() {
    let Some(gpg) = Gpg::new() else {
        return;
    };
    let lifetime = Duration::from_secs(rand::random_range(100_000..1_000_000));
    let subkey = SubkeyParamsBuilder::default()
        .version(KeyVersion::V5)
        .key_type(KeyType::ECDH(ECCCurve::Curve448Legacy))
        .can_encrypt(EncryptionCaps::All)
        .expiration(Some(lifetime))
        .build()
        .expect("subkey params");
    let (uid, pw) = ("v5@example.org", Password::empty());
    let mut key = SecretKeyParamsBuilder::default()
        .version(KeyVersion::V5)
        .key_type(KeyType::Ed448Legacy)
        .can_certify(true)
        .can_sign(true)
        .feature_librepgp(true)
        .expiration(Some(lifetime))
        .primary_user_id(uid.into())
        .subkeys(vec![subkey])
        .build()
        .expect("params")
        .generate(TestRng)
        .expect("generates");
    let path = gpg.file("key", &key.to_bytes().expect("serializes"));
    gpg.run(&["--import", &path]);
    let expires = key.primary_key.created_at().as_secs() + lifetime.as_secs();
    for line in listing(&gpg, uid) {
        assert!(
            line[0] == "uid" || line[6] == expires.to_string(),
            "{line:?}"
        );
    }

    let public = key.to_public_key();
    let hash = key.primary_key.hash_alg();
    let text = "- dashed\r\nlast line";
    let plain = gpg.file("plain", text.as_bytes());
    let detached =
        DetachedSignature::sign_binary_data(TestRng, &key.primary_key, &pw, hash, text.as_bytes())
            .expect("detached");
    let detached = gpg.file("sig", &detached.to_bytes().expect("serializes"));
    gpg.run(&["--verify", &detached, &plain]);

    // The literal packet and signature around multiples of the chunk size.
    let sym = SymmetricKeyAlgorithm::AES256;
    for len in [0, 1, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 5000] {
        let data = random_bytes(len);
        let mut builder =
            MessageBuilder::from_bytes("", data.clone()).gnupg_ocb(TestRng, sym, ChunkSize::C64B);
        let password = format!("pw {:x}", rand::random::<u64>());
        let signed = len == 5000;
        if signed {
            builder.sign(&key.primary_key, Password::empty(), hash);
            builder
                .encrypt_to_key(TestRng, &public.public_subkeys[0].key)
                .expect("to key");
        } else {
            let s2k = StringToKey::new_iterated(TestRng, HashAlgorithm::Sha256, 96);
            builder
                .encrypt_with_password(TestRng, s2k, &password.as_str().into())
                .expect("to password");
        }
        let ours = builder.to_vec(TestRng).expect("builds");
        gpg_opens(&gpg, &password, &ours, &data, signed);
    }

    let data = random_bytes(rand::random_range(1..5000));
    let plain = gpg.file("plain", &data);
    // Debian's GnuPG defaults to no OCB.
    let theirs = gpg.run(&[
        "--compliance",
        "gnupg",
        "-u",
        uid,
        "-r",
        uid,
        "--sign",
        "--encrypt",
        "-o",
        "-",
        &plain,
    ]);
    // The features `feature_librepgp` announces make GnuPG choose OCB.
    let mut msg = open_ocb(&theirs, &key);
    assert_eq!(msg.as_data_vec().expect("reads"), data);
    msg.verify(&public).expect("verifies");

    let second = UserId::from_str(PacketHeaderVersion::New, "second@example.org").expect("id");
    let subkey = public.public_subkeys[0].key.fingerprint();
    key.add_user_id(TestRng, &pw, second.clone()).expect("adds");
    key.revoke_user_id(TestRng, &pw, &second, "left")
        .expect("revokes");
    key.revoke_subkey(TestRng, &pw, &subkey, RevocationCode::KeyRetired, "old")
        .expect("revokes");
    let path = gpg.file("key", &key.to_public_key().to_bytes().expect("serializes"));
    gpg.run(&["--import", &path]);
    let lines = listing(&gpg, uid);
    let revoked = |kind: &str| lines.iter().filter(|l| l[0] == kind && l[1] == "r").count();
    assert_eq!(
        (revoked("sub"), revoked("uid"), revoked("pub")),
        (1, 1, 0),
        "{lines:?}"
    );
}

/// 1024-bit RSA, DSA and ElGamal keys, the GnuPG 1.x defaults: RSA
/// signatures over every hash verify, and DSA-signed messages to ElGamal
/// decrypt. glomar's RSA decrypts with 2048 bits or more only.
#[cfg(feature = "legacy")]
#[test]
fn small_legacy_keys() {
    let Some(gpg) = Gpg::new() else {
        return;
    };
    let data = random_bytes(rand::random_range(1..5000));
    let path = gpg.file("plain", &data);

    let key = gpg.generate("r@example.org", "rsa1024", None);
    let public = SignedPublicKey::from(key);
    for digest in [
        "MD5",
        "SHA1",
        "RIPEMD160",
        "SHA224",
        "SHA256",
        "SHA384",
        "SHA512",
    ] {
        let sig = gpg.run(&[
            "--digest-algo",
            digest,
            "-u",
            "r@example.org",
            "--detach-sign",
            "-o",
            "-",
            &path,
        ]);
        let sig = DetachedSignature::from_bytes(&sig[..]).expect(digest);
        sig.verify(&public, &data).expect(digest);
        assert!(sig.verify(&public, b"other").is_err(), "{digest}");
    }

    let uid = "d@example.org";
    let key = gpg.generate(uid, "dsa1024", Some("elg1024"));
    let public = SignedPublicKey::from(key.clone());
    let theirs = gpg.run(&[
        "-u",
        uid,
        "-r",
        uid,
        "--sign",
        "--encrypt",
        "-o",
        "-",
        &path,
    ]);
    open(&theirs, &key, None, Some(&public), &data);
}

/// PGP 2's conventional encryption: a bare SED packet, IDEA keyed with the
/// passphrase's MD5 and resynchronized after the prefix (RFC 4880 §5.7).
/// GnuPG 2.4 writes one behind a SKESK with `--rfc2440`, read here with and
/// without the SKESK. GnuPG can't read a bare SED, not even its own.
#[test]
fn pgp2_conventional_encryption() {
    let Some(gpg) = Gpg::new() else {
        return;
    };
    let data = random_bytes(rand::random_range(1..180));
    let password = format!("pw {:x}", rand::random::<u64>());
    let pw = Password::from(password.as_str());
    let open = |bytes: &[u8]| {
        let ring = TheRing {
            message_password: vec![&pw],
            decrypt_options: DecryptionOptions::new().enable_legacy(),
            ..TheRing::default()
        };
        let (mut msg, _) = Message::from_bytes(bytes)
            .expect("parses")
            .decrypt_the_ring(ring, true)
            .expect("decrypts");
        msg.as_data_vec().expect("reads")
    };

    #[cfg(feature = "legacy")]
    {
        let key = StringToKey::Simple {
            hash_alg: HashAlgorithm::Md5,
        }
        .derive_key(password.as_bytes(), 16)
        .expect("MD5");
        // A binary literal data packet, unnamed and undated, in the old format.
        let mut literal = vec![0xac, u8::try_from(data.len() + 6).expect("short"), b'b', 0];
        literal.extend_from_slice(&[0; 4]);
        literal.extend_from_slice(&data);
        let body = SymmetricKeyAlgorithm::IDEA
            .encrypt(TestRng, key.as_ref(), &literal)
            .expect("encrypts");
        let mut sed = vec![0xa4 | 1, 0, 0];
        sed[1..3].copy_from_slice(&u16::try_from(body.len()).expect("short").to_be_bytes());
        sed.extend_from_slice(&body);
        assert_eq!(open(&sed), data);
    }
    let path = gpg.file("plain", &data);
    let theirs = gpg.run_with(
        &password,
        &[
            "--rfc2440",
            "--symmetric",
            "--cipher-algo",
            "IDEA",
            "--s2k-mode",
            "0",
            "--s2k-digest-algo",
            "MD5",
            "-z",
            "0",
            "-o",
            "-",
            &path,
        ],
    );
    assert_eq!(open(&theirs), data);
    // An old-format SKESK of 4 octets: version 4, IDEA, simple S2K, MD5.
    assert_eq!(theirs[..6], [0x8c, 4, 4, 1, 0, 1]);
    assert_eq!(open(&theirs[6..]), data);
}
