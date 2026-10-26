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

/// One key of draft-irtf-cfrg-rsa-guidance's Appendix B: its modulus size,
/// PKCS#8 document, and implicit-rejection cases.
pub(crate) struct RsaGuidanceKey {
    pub(crate) bits: usize,
    pub(crate) pkcs8: Vec<u8>,
    pub(crate) cases: Vec<RsaGuidanceCase>,
}

/// A ciphertext and the message it decrypts to, real or synthetic.
pub(crate) struct RsaGuidanceCase {
    pub(crate) name: String,
    pub(crate) ciphertext: Vec<u8>,
    pub(crate) message: Vec<u8>,
}

/// Appendix B of draft-irtf-cfrg-rsa-guidance-08, parsed from the pinned
/// text: page headers and footers dropped, hex and base64 joined across
/// lines.
pub(crate) fn rsa_guidance() -> Vec<RsaGuidanceKey> {
    enum Field {
        None,
        Key,
        Ciphertext,
        Hex,
        Ascii,
    }
    let path = String::from(env!("CARGO_MANIFEST_DIR"))
        + "/vectors/rsa-guidance/draft-irtf-cfrg-rsa-guidance-08-appendix-b.txt";
    let text = std::fs::read_to_string(&path).unwrap();
    let (mut keys, mut field, mut base64) =
        (Vec::<RsaGuidanceKey>::new(), Field::None, String::new());
    for line in text.lines() {
        let trimmed = line.trim();
        if line.starts_with("Kario ") || line.starts_with("Internet-Draft ") || trimmed.is_empty() {
            continue;
        }
        let is_hex = trimmed.bytes().all(|b| b.is_ascii_hexdigit());
        if let Some(bits) = line
            .strip_prefix("B.")
            .and_then(|l| l.split_once("-bit key"))
        {
            let bits = bits.0.rsplit(' ').next().unwrap().parse().unwrap();
            keys.push(RsaGuidanceKey {
                bits,
                pkcs8: Vec::new(),
                cases: Vec::new(),
            });
            field = Field::None;
        } else if line.starts_with("B.") {
            let name = String::from(line.split_once("  ").unwrap().1);
            let key = keys.last_mut().unwrap();
            key.cases.push(RsaGuidanceCase {
                name,
                ciphertext: Vec::new(),
                message: Vec::new(),
            });
            field = Field::None;
        } else if trimmed == "-----BEGIN PRIVATE KEY-----" {
            field = Field::Key;
        } else if trimmed == "-----END PRIVATE KEY-----" {
            keys.last_mut().unwrap().pkcs8 = decode_base64(&base64);
            base64.clear();
            field = Field::None;
        } else if trimmed == "Hex encoded ciphertext:" {
            field = Field::Ciphertext;
        } else if trimmed.starts_with("Hex encoded") && trimmed.ends_with("message:") {
            field = Field::Hex;
        } else if trimmed.starts_with("ASCII encoded") && trimmed.ends_with("message:") {
            field = Field::Ascii;
        } else {
            let case = keys.last_mut().and_then(|k| k.cases.last_mut());
            match (&field, case) {
                (Field::Key, _) => base64.push_str(trimmed),
                (Field::Ciphertext, Some(c)) if is_hex => c.ciphertext.extend(hex(trimmed)),
                (Field::Hex, Some(c)) if is_hex => c.message.extend(hex(trimmed)),
                (Field::Ascii, Some(c)) => {
                    c.message = trimmed.as_bytes().to_vec();
                    field = Field::None;
                }
                _ => field = Field::None,
            }
        }
    }
    for key in &mut keys {
        key.cases.retain(|c| !c.ciphertext.is_empty());
    }
    keys
}

fn decode_base64(text: &str) -> Vec<u8> {
    let (mut out, mut acc, mut bits) = (Vec::new(), 0u32, 0);
    for c in text.bytes().filter(|&c| c != b'=') {
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => panic!("not base64: {c}"),
        };
        acc = (acc << 6 | u32::from(value)) & 0xffff;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits).to_le_bytes()[0]);
        }
    }
    out
}
