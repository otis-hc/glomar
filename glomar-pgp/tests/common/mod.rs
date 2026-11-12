//! Test vectors and a random source for the integration tests.

#![allow(dead_code, reason = "each test uses part of it")]

use std::path::PathBuf;

/// A file of the workspace's `vectors/`.
pub(crate) fn vector_path(path: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../vectors")
        .join(path)
}

/// The armored blocks of section `section` ("A.6.") of an RFC appendix in
/// `vectors/openpgp/`, without the RFC's indentation. A block runs to the
/// first `-----END` line, so a cleartext signed message keeps its signature.
pub(crate) fn armored(appendix: &str, section: &str) -> Vec<String> {
    let text =
        std::fs::read_to_string(vector_path(&format!("openpgp/{appendix}"))).expect("vector");
    let mut lines = text
        .lines()
        .skip_while(|l| !l.starts_with(&format!("{section}  ")))
        .enumerate()
        .take_while(|&(i, l)| i == 0 || !l.starts_with("A."))
        .map(|(_, l)| l.strip_prefix("   ").unwrap_or(l));
    let mut blocks = Vec::new();
    while let Some(begin) = lines.find(|l| l.starts_with("-----BEGIN")) {
        let mut block = format!("{begin}\n");
        for line in lines.by_ref() {
            block.push_str(line);
            block.push('\n');
            if line.starts_with("-----END") {
                break;
            }
        }
        blocks.push(block);
    }
    blocks
}

/// rPGP's random source, from `rand`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct TestRng;

impl rand_core::RngCore for TestRng {
    fn next_u32(&mut self) -> u32 {
        rand::random()
    }

    fn next_u64(&mut self) -> u64 {
        rand::random()
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        rand::fill(dest);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        rand::fill(dest);
        Ok(())
    }
}

impl rand_core::CryptoRng for TestRng {}

/// `len` random bytes.
pub(crate) fn random_bytes(len: usize) -> Vec<u8> {
    let mut out = vec![0; len];
    rand::fill(out.as_mut_slice());
    out
}
