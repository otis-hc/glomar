//! HPKE through rustls's API, with rustls's AWS-LC provider as the other
//! party. `glomar::hpke` checks the test vectors.

use std::collections::HashSet;

use glomar_rustls::hpke::ALL_SUPPORTED_SUITES;
use rustls::crypto::hpke::Hpke;

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

/// Every KEM with every KDF and every AEAD but export-only, each once.
#[test]
fn every_suite_once() {
    let ids: HashSet<_> = ALL_SUPPORTED_SUITES
        .iter()
        .map(|suite| ids(*suite))
        .collect();
    assert_eq!(
        (ALL_SUPPORTED_SUITES.len(), ids.len()),
        (12 * 7 * 3, 12 * 7 * 3)
    );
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

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn random_bytes(len: std::ops::Range<usize>) -> Vec<u8> {
    (0..rand::random_range(len))
        .map(|_| rand::random())
        .collect()
}
