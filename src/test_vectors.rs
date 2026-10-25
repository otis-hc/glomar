//! Loading the pinned test vectors in `vectors/` (tests only).

use crate::encoding::AsDer;
use crate::signature::{ParsedPublicKey, VerificationAlgorithm};
use serde_json::Value;
use std::{string::String, vec::Vec};

pub(crate) fn hex(s: &str) -> Vec<u8> {
    assert!(s.len() & 1 == 0, "odd hex length");
    s.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

pub(crate) fn hex_array<const N: usize>(s: &str) -> [u8; N] {
    hex(s).try_into().unwrap()
}

fn load(path: &str) -> Value {
    let full = String::from(env!("CARGO_MANIFEST_DIR")) + "/vectors/" + path;
    let text = std::fs::read_to_string(&full).unwrap_or_else(|e| panic!("{full}: {e}"));
    serde_json::from_str(&text).unwrap()
}

pub(crate) fn wycheproof(name: &str) -> Value {
    load(&(String::from("wycheproof/") + name + ".json"))
}

/// An ACVP vector set: its prompt and expected results, parsed once.
pub(crate) struct Acvp {
    prompt: Value,
    expected: Value,
}

/// One ACVP test, borrowed from its [`Acvp`] set.
pub(crate) struct AcvpCase<'a> {
    pub(crate) group: &'a Value,
    pub(crate) test: &'a Value,
    pub(crate) expected: &'a Value,
    pub(crate) expected_group: &'a Value,
}

impl Acvp {
    pub(crate) fn load(dir: &str) -> Self {
        Self {
            prompt: load(&(String::from("acvp/") + dir + "/prompt.json")),
            expected: load(&(String::from("acvp/") + dir + "/expectedResults.json")),
        }
    }

    /// Every test, matched to its expected result by `tcId`. Borrows only:
    /// copying each test's group exhausted memory on the larger sets.
    pub(crate) fn cases(&self) -> Vec<AcvpCase<'_>> {
        let mut expected = std::collections::HashMap::new();
        for group in self.expected["testGroups"].as_array().unwrap() {
            for test in group["tests"].as_array().unwrap() {
                expected.insert(test["tcId"].as_u64().unwrap(), (group, test));
            }
        }
        let mut cases = Vec::new();
        for group in self.prompt["testGroups"].as_array().unwrap() {
            for test in group["tests"].as_array().unwrap() {
                let (expected_group, expected) = expected[&test["tcId"].as_u64().unwrap()];
                cases.push(AcvpCase {
                    group,
                    test,
                    expected,
                    expected_group,
                });
            }
        }
        assert!(!cases.is_empty(), "no tests");
        cases
    }
}

/// A Wycheproof group's `publicKeyDer`, having checked that it and the
/// group's `raw` key are accepted or rejected together as a
/// [`ParsedPublicKey`], and both re-encode to exactly that SPKI.
pub(crate) fn checked_spki(
    algorithm: &'static dyn VerificationAlgorithm,
    raw: &[u8],
    group: &Value,
) -> Vec<u8> {
    let spki = hex(group["publicKeyDer"].as_str().unwrap());
    let from_raw = ParsedPublicKey::new(algorithm, raw);
    let from_spki = ParsedPublicKey::new(algorithm, &spki);
    assert_eq!(from_raw.is_ok(), from_spki.is_ok(), "{algorithm:?}");
    for parsed in [from_raw, from_spki].iter().flatten() {
        assert_eq!(parsed.as_der().unwrap().as_ref(), spki, "{algorithm:?}");
    }
    spki
}
