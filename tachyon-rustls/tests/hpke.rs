//! HPKE against RFC 9180's and draft-ietf-hpke-pq-05's test vectors, and with
//! rustls's AWS-LC provider as the other party.

use std::collections::HashSet;
use std::error::Error;

use rustls::crypto::hpke::{EncapsulatedSecret, Hpke, HpkePrivateKey};
use serde_json::Value;
use tachyon_rustls::hpke::ALL_SUPPORTED_SUITES;

type Result<T = ()> = std::result::Result<T, Box<dyn Error>>;

/// Every base-mode vector for one of our suites, through every sequence
/// number. Encapsulation draws its own key, so the interop test covers it.
#[test]
fn opens_test_vectors() -> Result {
    // Every KEM with every KDF and every AEAD, each once.
    let ids: HashSet<_> = ALL_SUPPORTED_SUITES
        .iter()
        .map(|suite| ids(*suite))
        .collect();
    assert_eq!(
        (ALL_SUPPORTED_SUITES.len(), ids.len()),
        (11 * 7 * 3, 11 * 7 * 3)
    );

    // RFC 9180's export-only suites aside, every vector is ours. Its
    // P-256, P-521, X25519 and X448 KEMs come with HKDF-SHA256 and -SHA512.
    assert_eq!(open_vectors("cfrg-hpke/test-vectors.json")?, 24);
    // Every post-quantum KEM, and DHKEMs with every SHA-3 KDF.
    assert_eq!(open_vectors("hpke-pq/test-vectors.json")?, 13);
    Ok(())
}

/// Opens every encryption of each base-mode vector in `path` whose suite is
/// ours, and returns how many vectors that was.
fn open_vectors(path: &str) -> Result<usize> {
    let path = format!("{}/../vectors/{path}", env!("CARGO_MANIFEST_DIR"));
    let vectors: Vec<Value> = serde_json::from_str(&std::fs::read_to_string(path)?)?;
    let matched: Vec<_> = vectors
        .iter()
        .filter(|vector| vector["mode"] == 0)
        .filter_map(|vector| Some((vector, find_suite(vector)?)))
        .collect();
    for (vector, suite) in &matched {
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
    Ok(matched.len())
}

fn find_suite(vector: &Value) -> Option<&'static dyn Hpke> {
    ALL_SUPPORTED_SUITES.iter().copied().find(|&suite| {
        ids(suite)
            .into_iter()
            .zip(["kem_id", "kdf_id", "aead_id"])
            .all(|(id, key)| vector[key].as_u64() == Some(u64::from(id)))
    })
}

/// The suite's KEM, KDF and AEAD identifiers.
fn ids(suite: &dyn Hpke) -> [u16; 3] {
    let suite = suite.suite();
    [
        u16::from(suite.kem),
        u16::from(suite.sym.kdf_id),
        u16::from(suite.sym.aead_id),
    ]
}

/// Each party seals and opens for the other, over several sequence numbers;
/// a forged ciphertext fails to open without using one up.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[test]
fn interoperates_with_aws_lc_rs() -> Result {
    use rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES as THEIRS;

    for &ours in ALL_SUPPORTED_SUITES {
        // AWS-LC lacks X448, the post-quantum KEMs and the SHA-3 KDFs;
        // there, both parties are ours.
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
