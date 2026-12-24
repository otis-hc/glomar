//! Test vectors and a random source for the integration tests.

#![allow(dead_code, reason = "each test uses part of it")]

use std::path::PathBuf;

include!("random.rs");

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
