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

/// `count` damaged copies of `valid`: its last byte cut, a byte appended, then
/// a random truncation or (three times in four) a random flipped bit each.
pub(crate) fn damaged(valid: &[u8], count: usize) -> Vec<Vec<u8>> {
    let mut out = std::vec![
        valid[..valid.len() - 1].to_vec(),
        [valid, &[rand::random()]].concat(),
    ];
    while out.len() < count {
        let mut copy = valid.to_vec();
        if rand::random_ratio(1, 4) {
            copy.truncate(rand::random_range(0..valid.len()));
        } else {
            let bit = rand::random_range(0..valid.len() * 8);
            copy[bit >> 3] ^= 1 << (bit & 7);
        }
        out.push(copy);
    }
    out
}

/// `vectors/{path}` as text.
pub(crate) fn text(path: &str) -> String {
    let full = String::from(env!("CARGO_MANIFEST_DIR")) + "/vectors/" + path;
    std::fs::read_to_string(&full).unwrap_or_else(|e| panic!("{full}: {e}"))
}

pub(crate) fn load(path: &str) -> Value {
    serde_json::from_str(&text(path)).unwrap()
}

/// RFC 9180's (`cfrg-hpke`) or draft-ietf-hpke-pq-05's (`hpke-pq`) vectors.
pub(crate) fn hpke(dir: &str) -> Value {
    load(&(String::from(dir) + "/test-vectors.json"))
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

/// One case of draft-connolly-cfrg-xwing-kem-11's Appendix C.
#[derive(Default)]
pub(crate) struct XWingCase {
    pub(crate) seed: Vec<u8>,
    pub(crate) sk: Vec<u8>,
    pub(crate) pk: Vec<u8>,
    pub(crate) eseed: Vec<u8>,
    pub(crate) ct: Vec<u8>,
    pub(crate) ss: Vec<u8>,
}

impl XWingCase {
    fn field(&mut self, label: &str) -> &mut Vec<u8> {
        match label {
            "seed" => &mut self.seed,
            "sk" => &mut self.sk,
            "pk" => &mut self.pk,
            "eseed" => &mut self.eseed,
            "ct" => &mut self.ct,
            "ss" => &mut self.ss,
            _ => panic!("{label}"),
        }
    }
}

/// Appendix C of draft-connolly-cfrg-xwing-kem-11, parsed from the pinned
/// text: a label starts each field, its hex runs on in indented lines, and
/// page headers and footers in between are skipped.
pub(crate) fn xwing() -> Vec<XWingCase> {
    let path = String::from(env!("CARGO_MANIFEST_DIR"))
        + "/vectors/xwing/draft-connolly-cfrg-xwing-kem-11-appendix-c.txt";
    let text = std::fs::read_to_string(&path).unwrap();
    let (mut cases, mut label) = (Vec::<XWingCase>::new(), "");
    for line in text.lines() {
        let trimmed = line.trim();
        if line.starts_with(' ') {
            if !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
                cases.last_mut().unwrap().field(label).extend(hex(trimmed));
            }
            continue;
        }
        let (word, value) = trimmed.split_once(' ').unwrap_or((trimmed, ""));
        if word == "seed" {
            cases.push(XWingCase::default());
        }
        if matches!(word, "seed" | "sk" | "pk" | "eseed" | "ct" | "ss") {
            label = word;
            cases
                .last_mut()
                .unwrap()
                .field(label)
                .extend(hex(value.trim()));
        }
    }
    cases
}

/// One `TurboSHAKE` case of RFC 9861 §5: the output's last `expected.len()`
/// bytes are `expected`.
pub(crate) struct TurboShakeCase {
    pub(crate) strength: u32,
    pub(crate) message: Vec<u8>,
    pub(crate) domain: u8,
    pub(crate) len: usize,
    pub(crate) expected: Vec<u8>,
}

/// RFC 9861 §5's `TurboSHAKE` vectors, parsed from the pinned text: a header
/// ``TurboSHAKE<strength>(M=<message>, D=`<domain>`, <len>)``, then the output
/// as spaced hex between backticks. Messages are `` `00`^0 ``, spaced hex,
/// or `ptn(17**k bytes)`, the repeated `00 01 .. FA` pattern.
pub(crate) fn turboshake() -> Vec<TurboShakeCase> {
    let path =
        String::from(env!("CARGO_MANIFEST_DIR")) + "/vectors/turboshake/rfc9861-section-5.txt";
    let text = std::fs::read_to_string(&path).unwrap();
    let spaced_hex = |s: &str| hex(&s.replace([' ', '`'], ""));
    let mut cases = Vec::<TurboShakeCase>::new();
    let mut lines = text.lines().map(str::trim);
    while let Some(line) = lines.next() {
        let Some(header) = line.strip_prefix("TurboSHAKE") else {
            continue;
        };
        let (strength, rest) = header.split_once("(M=").unwrap();
        let (message, rest) = rest.split_once(", D=`").unwrap();
        let (domain, rest) = rest.split_once("`, ").unwrap();
        let (len, _) = rest.split_once(')').unwrap();
        let message = match message.strip_prefix("ptn(17**") {
            Some(power) => {
                let power = power.strip_suffix(" bytes)").unwrap().parse().unwrap();
                (0..=0xfa_u8).cycle().take(17_usize.pow(power)).collect()
            }
            None if message == "`00`^0" => Vec::new(),
            None => spaced_hex(message),
        };
        let mut expected = Vec::new();
        for line in lines.by_ref() {
            expected.extend(spaced_hex(line));
            if line.ends_with('`') {
                break;
            }
        }
        cases.push(TurboShakeCase {
            strength: strength.parse().unwrap(),
            message,
            domain: spaced_hex(domain)[0],
            len: len.parse().unwrap(),
            expected,
        });
    }
    cases
}

/// One case of draft-irtf-cfrg-concrete-hybrid-kems-03's Appendix A.
#[derive(Default)]
pub(crate) struct HybridKemCase {
    pub(crate) kem: String,
    pub(crate) seed: Vec<u8>,
    pub(crate) randomness: Vec<u8>,
    pub(crate) encapsulation_key: Vec<u8>,
    pub(crate) decapsulation_key: Vec<u8>,
    pub(crate) ciphertext: Vec<u8>,
    pub(crate) shared_secret: Vec<u8>,
}

impl HybridKemCase {
    /// The field `label` names, or `None` for the per-component keys,
    /// which the whole-key fields already cover.
    fn field(&mut self, label: &str) -> Option<&mut Vec<u8>> {
        match label {
            "seed" => Some(&mut self.seed),
            "randomness" => Some(&mut self.randomness),
            "encapsulation_key" => Some(&mut self.encapsulation_key),
            "decapsulation_key" => Some(&mut self.decapsulation_key),
            "ciphertext" => Some(&mut self.ciphertext),
            "shared_secret" => Some(&mut self.shared_secret),
            "decapsulation_key_pq" | "decapsulation_key_t" => None,
            _ => panic!("{label}"),
        }
    }
}

/// Appendix A of draft-irtf-cfrg-concrete-hybrid-kems-03, parsed from the
/// pinned text: `A.n.  <KEM>` heads each KEM's cases, `<label> = <hex>`
/// starts a field, whose hex runs on in hex-only lines, split at any digit;
/// page headers and footers in between are skipped.
pub(crate) fn concrete_hybrid_kems() -> Vec<HybridKemCase> {
    let path = String::from(env!("CARGO_MANIFEST_DIR"))
        + "/vectors/concrete-hybrid-kems/draft-irtf-cfrg-concrete-hybrid-kems-03-appendix-a.txt";
    let text = std::fs::read_to_string(&path).unwrap();
    let (mut cases, mut kem, mut label) = (Vec::<HybridKemCase>::new(), "", String::new());
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some((section, name)) = line.split_once(".  ")
            && section.starts_with("A.")
        {
            kem = name;
        } else if let Some((field, value)) = trimmed.split_once(" = ") {
            if field == "seed" {
                cases.push(HybridKemCase {
                    kem: kem.into(),
                    ..HybridKemCase::default()
                });
            }
            label = field.into();
            if let Some(out) = cases.last_mut().unwrap().field(&label) {
                out.extend(value.bytes());
            }
        } else if !trimmed.is_empty()
            && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
            && let Some(out) = cases.last_mut().unwrap().field(&label)
        {
            out.extend(trimmed.bytes());
        }
    }
    for case in &mut cases {
        for label in [
            "seed",
            "randomness",
            "encapsulation_key",
            "decapsulation_key",
            "ciphertext",
            "shared_secret",
        ] {
            let field = case.field(label).unwrap();
            *field = hex(core::str::from_utf8(field).unwrap());
        }
    }
    cases
}

/// `sm4` re-exports the `cipher` version `aes-gcm`, `ccm` and `cmac` take.
use ::sm4::cipher as rc;

/// `RustCrypto`'s block cipher traits on the test references of ciphers
/// it has no crate for, so its GCM, CCM and CMAC serve as their oracles.
macro_rules! reference_cipher {
    ($name:ident, $key_size:ident, |$key:ident, $block:ident| $encrypt:expr) => {
        #[derive(Clone)]
        pub(crate) struct $name(Vec<u8>);

        impl rc::KeySizeUser for $name {
            type KeySize = rc::consts::$key_size;
        }

        impl rc::KeyInit for $name {
            fn new(key: &rc::Key<Self>) -> Self {
                Self(key.to_vec())
            }
        }

        impl rc::BlockSizeUser for $name {
            type BlockSize = rc::consts::U16;
        }

        impl rc::ParBlocksSizeUser for $name {
            type ParBlocksSize = rc::consts::U1;
        }

        impl rc::BlockCipherEncrypt for $name {
            fn encrypt_with_backend(
                &self,
                f: impl rc::BlockCipherEncClosure<BlockSize = Self::BlockSize>,
            ) {
                f.call(self);
            }
        }

        impl rc::BlockCipherEncBackend for $name {
            fn encrypt_block(&self, mut block: rc::InOut<'_, '_, rc::Block<Self>>) {
                let ($key, $block): (&[u8], [u8; 16]) =
                    (&self.0, block.get_in().as_slice().try_into().unwrap());
                let out: [u8; 16] = $encrypt;
                block.get_out().copy_from_slice(&out);
            }
        }
    };
}

reference_cipher!(AriaReference128, U16, |key, block| {
    crate::aria::tests::reference(key, block, false)
});
reference_cipher!(AriaReference192, U24, |key, block| {
    crate::aria::tests::reference(key, block, false)
});
reference_cipher!(AriaReference256, U32, |key, block| {
    crate::aria::tests::reference(key, block, false)
});
reference_cipher!(SeedReference, U16, |key, block| {
    crate::seed::tests::reference(&key.try_into().unwrap(), block, false)
});
