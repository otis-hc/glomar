//! Interoperability with GnuPG for the legacy algorithms no other sample
//! covers: DSA, ElGamal, the Brainpool curves, Camellia, Twofish, and MD5
//! and RIPEMD-160. GnuPG makes the keys, as glomar generates neither DSA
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
    Deserializable, DetachedSignature, Message, MessageBuilder, SignedPublicKey, SignedSecretKey,
};
use glomar_pgp::crypto::hash::HashAlgorithm;
use glomar_pgp::crypto::sym::SymmetricKeyAlgorithm;
use glomar_pgp::types::Password;

const GPG: &str = "/usr/bin/gpg";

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
            std::fs::create_dir(&dir).expect("temp dir");
            Self(dir)
        })
    }

    fn run(&self, args: &[&str]) -> Vec<u8> {
        let out = Command::new(GPG)
            .env("GNUPGHOME", &self.0)
            .args([
                "--batch",
                "--yes",
                "--pinentry-mode",
                "loopback",
                "--passphrase",
                "",
            ])
            .args(["--trust-model", "always", "--allow-weak-digest-algos"])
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
        self.run(&["--quick-gen-key", uid, primary, "sign", "never"]);
        if let Some(sub) = encrypt {
            let fpr = self.fingerprint(uid);
            self.run(&["--quick-add-key", &fpr, sub, "encr", "never"]);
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
/// Brainpool curve, in Camellia or Twofish.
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
        let ours = gpg.file("ours.gpg", &builder.to_vec(TestRng).expect(primary));
        let status = gpg.run(&[
            "--status-fd",
            "1",
            "-o",
            &gpg.file("out", b""),
            "--decrypt",
            &ours,
        ]);
        let status = String::from_utf8(status).expect("utf-8");
        assert!(status.contains("[GNUPG:] GOODSIG"), "{primary}: {status}");
        assert!(
            status.contains("[GNUPG:] DECRYPTION_OKAY"),
            "{primary}: {status}"
        );
        assert_eq!(
            std::fs::read(gpg.0.join("out")).expect("reads"),
            data,
            "{primary}"
        );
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
        sig.verify(&public, &data).expect(digest);
        assert!(sig.verify(&public, b"other").is_err(), "{digest}");
    }

    let password = format!("pw {:x}", rand::random::<u64>());
    let out = Command::new(GPG)
        .env("GNUPGHOME", &gpg.0)
        .args([
            "--batch",
            "--yes",
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            &password,
        ])
        .args([
            "--s2k-digest-algo",
            "MD5",
            "--s2k-mode",
            "3",
            "--cipher-algo",
            "CAMELLIA256",
        ])
        .args(["--symmetric", "-o", "-", &path])
        .output()
        .expect("runs gpg");
    assert!(out.status.success());
    let msg = Message::from_bytes(&out.stdout[..]).expect("parses");
    let mut msg = msg
        .decrypt_with_password(&password.as_str().into())
        .expect("decrypts");
    if matches!(msg, Message::Compressed { .. }) {
        msg = msg.decompress().expect("decompresses");
    }
    assert_eq!(msg.as_data_vec().expect("reads"), data);
}
