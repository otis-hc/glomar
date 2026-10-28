//! HPKE against RFC 9180's test vectors, and with rustls's AWS-LC provider as
//! the other party.

use std::error::Error;

use rustls::crypto::hpke::{EncapsulatedSecret, HpkePrivateKey};
use serde_json::Value;
use tachyon_rustls::hpke::ALL_SUPPORTED_SUITES;

type Result<T = ()> = std::result::Result<T, Box<dyn Error>>;

/// Every base-mode vector for one of our suites, through every sequence
/// number. Encapsulation draws its own key, so the interop test covers it.
#[test]
fn opens_rfc9180_test_vectors() -> Result {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../vectors/cfrg-hpke/test-vectors.json"
    );
    let vectors: Vec<Value> = serde_json::from_str(&std::fs::read_to_string(path)?)?;
    let matched: Vec<_> = vectors
        .iter()
        .filter(|vector| vector["mode"] == 0)
        .filter_map(|vector| {
            let suite = ALL_SUPPORTED_SUITES.iter().find(|suite| {
                let suite = suite.suite();
                [
                    u16::from(suite.kem),
                    u16::from(suite.sym.kdf_id),
                    u16::from(suite.sym.aead_id),
                ]
                .into_iter()
                .zip(["kem_id", "kdf_id", "aead_id"])
                .all(|(id, key)| vector[key].as_u64() == Some(u64::from(id)))
            })?;
            Some((vector, suite))
        })
        .collect();
    // All but the three P-384 suites, which have no vectors.
    assert_eq!(matched.len(), 12);

    for (vector, suite) in matched {
        let mut opener = suite.setup_opener(
            &EncapsulatedSecret(hex(&vector["enc"])?),
            &hex(&vector["info"])?,
            &HpkePrivateKey::from(hex(&vector["skRm"])?),
        )?;
        for encryption in vector["encryptions"].as_array().ok_or("no encryptions")? {
            let plaintext = opener.open(&hex(&encryption["aad"])?, &hex(&encryption["ct"])?)?;
            assert_eq!(plaintext, hex(&encryption["pt"])?);
        }
    }
    Ok(())
}

/// Each party seals and opens for the other, over several sequence numbers;
/// a forged ciphertext fails to open without using one up.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[test]
fn interoperates_with_aws_lc_rs() -> Result {
    use rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES as THEIRS;

    for &ours in ALL_SUPPORTED_SUITES {
        // AWS-LC has no X448; there, both parties are ours.
        let theirs = THEIRS
            .iter()
            .copied()
            .find(|theirs| theirs.suite() == ours.suite())
            .unwrap_or(ours);
        for (sender, recipient) in [(ours, theirs), (theirs, ours)] {
            let (public_key, private_key) = recipient.generate_key_pair()?;
            let info = random_bytes(0..64);
            let (enc, mut sealer) = sender.setup_sealer(&info, &public_key)?;
            let mut opener = recipient.setup_opener(&enc, &info, &private_key)?;
            for _ in 0..rand::random_range(1..4) {
                let (aad, plaintext) = (random_bytes(0..64), random_bytes(0..1024));
                let ciphertext = sealer.seal(&aad, &plaintext)?;

                let mut forged = ciphertext.clone();
                let byte = forged
                    .get_mut(rand::random_range(0..ciphertext.len()))
                    .ok_or("out of range")?;
                *byte ^= 1 << rand::random_range(0..8);
                assert!(opener.open(&aad, &forged).is_err());

                assert_eq!(opener.open(&aad, &ciphertext)?, plaintext);
            }
        }
    }
    Ok(())
}

fn hex(value: &Value) -> Result<Vec<u8>> {
    let (pairs, rest) = value
        .as_str()
        .ok_or("not a string")?
        .as_bytes()
        .as_chunks::<2>();
    if !rest.is_empty() {
        return Err("odd hex length".into());
    }
    pairs
        .iter()
        .map(|pair| Ok(u8::from_str_radix(std::str::from_utf8(pair)?, 16)?))
        .collect()
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn random_bytes(len: std::ops::Range<usize>) -> Vec<u8> {
    (0..rand::random_range(len))
        .map(|_| rand::random())
        .collect()
}
