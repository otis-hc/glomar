//! OpenSSL's legacy encrypted PEM keys (`Proc-Type: 4,ENCRYPTED`), as
//! `openssl rsa -traditional -aes256` and `openssl ec -des3` write them.
//! Skipped without `/usr/bin/openssl`.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    missing_docs,
    reason = "tests report failure by panicking"
)]

use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};

use glomar_ssh::keys::{self, Error};

/// `openssl <args>` fed `input`; its output.
fn openssl(args: &[&str], input: &str) -> String {
    let mut child = Command::new("/usr/bin/openssl")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "openssl {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn reads_legacy_encrypted_pem() {
    if !Path::new("/usr/bin/openssl").is_file() {
        return;
    }
    let password: String = (0..rand::random_range(1..30))
        .map(|_| rand::random_range('a'..='z'))
        .collect();
    let pass = format!("pass:{password}");
    for (algorithm, generate, convert) in [
        ("RSA", "rsa_keygen_bits:2048", &["rsa", "-traditional"][..]),
        // `openssl ec` writes RFC 5915's `EC PRIVATE KEY` already.
        ("EC", "ec_paramgen_curve:P-384", &["ec"][..]),
    ] {
        let plain = openssl(
            &["genpkey", "-algorithm", algorithm, "-pkeyopt", generate],
            "",
        );
        let expected = keys::decode_secret_key(&plain, None).unwrap();
        for cipher in ["-aes128", "-aes192", "-aes256", "-des3"] {
            let mut args = convert.to_vec();
            args.extend([cipher, "-passout", &pass]);
            let encrypted = openssl(&args, &plain);
            assert!(encrypted.contains("Proc-Type: 4,ENCRYPTED"), "{cipher}");

            let read = keys::decode_secret_key(&encrypted, Some(&password)).unwrap();
            assert_eq!(read.public_key(), expected.public_key(), "{cipher}");
            for wrong in [None, Some(format!("{password}x"))] {
                assert!(
                    matches!(
                        keys::decode_secret_key(&encrypted, wrong.as_deref()),
                        Err(Error::KeyIsEncrypted)
                    ),
                    "{cipher}"
                );
            }
        }
    }
}
