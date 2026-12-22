use super::*;
use crate::test_vectors::{Acvp, hex, wycheproof};
use std::vec::Vec;

struct Len(usize);

impl KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

/// Every Wycheproof case: the valid ones derive `okm`, and the invalid ones
/// (longer than `255 * HashLen`) are refused by `expand`.
#[test]
fn wycheproof_vectors() {
    for (file, algorithm) in [
        ("hkdf_sha1_test", HKDF_SHA1_FOR_LEGACY_USE_ONLY),
        ("hkdf_sha256_test", HKDF_SHA256),
        ("hkdf_sha384_test", HKDF_SHA384),
        ("hkdf_sha512_test", HKDF_SHA512),
    ] {
        let json = wycheproof(file);
        for group in json["testGroups"].as_array().unwrap() {
            for t in group["tests"].as_array().unwrap() {
                let field = |name: &str| hex(t[name].as_str().unwrap());
                let size = usize::try_from(t["size"].as_u64().unwrap()).unwrap();
                let prk = Salt::new(algorithm, &field("salt")).extract(&field("ikm"));
                let info = field("info");
                let info = [info.as_slice()];
                let okm = prk.expand(&info, Len(size));
                if t["result"] == "valid" {
                    let mut out = std::vec![0; size];
                    okm.unwrap().fill(&mut out).unwrap();
                    assert_eq!(out, field("okm"), "{file} tcId {}", t["tcId"]);
                } else {
                    assert!(okm.is_err(), "{file} tcId {}", t["tcId"]);
                }
            }
        }
    }
}

/// NIST ACVP KDA HKDF (SP 800-56C rev. 2 §5.1), one-step expansion, for
/// the hashes HKDF is offered with: `IKM = Z || T` (the hybrid shared
/// secret), and `info` the fixed info `uPartyInfo || vPartyInfo || L`, each
/// party's ID then its ephemeral data, if any, and `L` in bits as 32 bits.
/// AFT cases give the DKM; VAL cases a DKM, matched exactly when valid.
/// Multi-expansion groups are skipped.
#[test]
fn acvp() {
    let set = Acvp::load("KDA-HKDF-Sp800-56Cr2");
    let mut checked = 0;
    for case in set.cases() {
        let (g, t) = (case.group, case.test);
        let Some(algorithm) = (match g["kdfConfiguration"]["hmacAlg"].as_str() {
            Some("SHA2-224") => Some(HKDF_SHA224),
            Some("SHA2-256") => Some(HKDF_SHA256),
            Some("SHA2-384") => Some(HKDF_SHA384),
            Some("SHA2-512") => Some(HKDF_SHA512),
            Some("SHA2-512/224") => Some(HKDF_SHA512_224),
            Some("SHA2-512/256") => Some(HKDF_SHA512_256),
            Some("SHA3-224") => Some(HKDF_SHA3_224),
            Some("SHA3-256") => Some(HKDF_SHA3_256),
            Some("SHA3-384") => Some(HKDF_SHA3_384),
            Some("SHA3-512") => Some(HKDF_SHA3_512),
            _ => None,
        }) else {
            continue;
        };
        let config = &g["kdfConfiguration"];
        assert_eq!(config["fixedInfoPattern"], "uPartyInfo||vPartyInfo||l");
        assert_eq!(config["fixedInfoEncoding"], "concatenation");
        let field = |v: &serde_json::Value, n: &str| v[n].as_str().map_or_else(Vec::new, hex);
        let p = &t["kdfParameter"];
        let ikm = [field(p, "z"), field(p, "t")].concat();
        let bits = u32::try_from(p["l"].as_u64().unwrap()).unwrap();
        let mut info = Vec::new();
        for party in [&t["fixedInfoPartyU"], &t["fixedInfoPartyV"]] {
            info.extend(field(party, "partyId"));
            info.extend(field(party, "ephemeralData"));
        }
        info.extend(bits.to_be_bytes());
        let prk = Salt::new(algorithm, &field(p, "salt")).extract(&ikm);
        let mut dkm = std::vec![0; usize::try_from(bits >> 3).unwrap()];
        prk.expand(&[&info], Len(dkm.len()))
            .unwrap()
            .fill(&mut dkm)
            .unwrap();
        let id = &t["tcId"];
        match case.expected["testPassed"].as_bool() {
            Some(valid) => assert_eq!(dkm == field(t, "dkm"), valid, "tcId {id}"),
            None => assert_eq!(dkm, field(case.expected, "dkm"), "tcId {id}"),
        }
        checked += 1;
    }
    assert!(checked >= 600, "only {checked} cases");
}

/// An AEAD key derived with `into()` seals as one built from the same
/// output by hand, for the shortest and longest keys.
#[test]
fn derives_aead_keys() {
    use crate::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
    let ikm: [u8; 32] = rand::random();
    let prk = Salt::new(HKDF_SHA256, b"salt").extract(&ikm);
    for alg in [&aead::AES_128_GCM, &aead::AES_SIV_CMAC_512] {
        let derived: UnboundKey = prk.expand(&[b"key"], alg).unwrap().into();
        let mut bytes = std::vec![0; alg.key_len()];
        prk.expand(&[b"key"], Len(bytes.len()))
            .unwrap()
            .fill(&mut bytes)
            .unwrap();
        let by_hand = UnboundKey::new(alg, &bytes).unwrap();
        let (nonce, msg): ([u8; 12], [u8; 40]) = rand::random();
        let sealed = [derived, by_hand].map(|key| {
            let mut in_out = msg.to_vec();
            LessSafeKey::new(key)
                .seal_in_place_append_tag(
                    Nonce::assume_unique_for_key(nonce),
                    Aad::empty(),
                    &mut in_out,
                )
                .unwrap();
            in_out
        });
        assert_eq!(sealed[0], sealed[1], "{alg:?}");
    }
}

/// HKDF from `RustCrypto`'s `hkdf` over its `sha1`, `sha2` and `sha3`.
fn rustcrypto<D>(salt: &[u8], ikm: &[u8], info: &[&[u8]], okm: &mut [u8])
where
    D: ::hmac::digest::Digest + ::hmac::digest::common::BlockSizeUser + Clone,
{
    ::hkdf::SimpleHkdf::<D>::new(Some(salt), ikm)
        .expand_multi_info(info, okm)
        .unwrap();
}

/// Random salts, secrets, multi-part infos and output lengths agree with
/// `RustCrypto` for every algorithm, SHA-3 included.
#[test]
fn matches_rustcrypto() {
    type Oracle = fn(&[u8], &[u8], &[&[u8]], &mut [u8]);
    let random = |len| -> Vec<u8> { (0..len).map(|_| rand::random()).collect() };
    let algorithms: [(Algorithm, Oracle); 11] = [
        (HKDF_SHA1_FOR_LEGACY_USE_ONLY, rustcrypto::<::sha1::Sha1>),
        (HKDF_SHA224, rustcrypto::<::sha2::Sha224>),
        (HKDF_SHA512_224, rustcrypto::<::sha2::Sha512_224>),
        (HKDF_SHA512_256, rustcrypto::<::sha2::Sha512_256>),
        (HKDF_SHA256, rustcrypto::<::sha2::Sha256>),
        (HKDF_SHA384, rustcrypto::<::sha2::Sha384>),
        (HKDF_SHA512, rustcrypto::<::sha2::Sha512>),
        (HKDF_SHA3_224, rustcrypto::<::sha3::Sha3_224>),
        (HKDF_SHA3_256, rustcrypto::<::sha3::Sha3_256>),
        (HKDF_SHA3_384, rustcrypto::<::sha3::Sha3_384>),
        (HKDF_SHA3_512, rustcrypto::<::sha3::Sha3_512>),
    ];
    for (ours, theirs) in algorithms {
        for _ in 0..16 {
            let (salt, ikm) = (
                random(rand::random_range(0..200)),
                random(rand::random_range(0..200)),
            );
            let info = random(rand::random_range(0..100));
            let cut = rand::random_range(0..=info.len());
            let info = [&info[..cut], &info[cut..]];
            let len = rand::random_range(0..=ours.len() * 255);
            let (mut a, mut b) = (std::vec![0; len], std::vec![0; len]);
            Salt::new(ours, &salt)
                .extract(&ikm)
                .expand(&info, Len(len))
                .unwrap()
                .fill(&mut a)
                .unwrap();
            theirs(&salt, &ikm, &info, &mut b);
            assert_eq!(a, b, "{ours:?}");
        }
    }
}

/// The TLS 1.3 key schedule of RFC 9367 Appendix A.1, up to the handshake
/// secret.
#[test]
fn streebog_tls13_schedule() {
    let expect = |prk: &Prk, transcript: &[u8], expected: &str| {
        let info: [&[u8]; 5] = [&[0, 32], b"\x0dtls13 derived", &[32], transcript, &[]];
        let mut out = [0; 32];
        prk.expand(&info, Len(32)).unwrap().fill(&mut out).unwrap();
        assert_eq!(out, crate::test_vectors::hex_array(expected));
        out
    };
    let early = Salt::new(HKDF_STREEBOG_256, &[0; 32]).extract(&[0; 32]);
    let empty = digest::digest(&digest::STREEBOG_256, &[]);
    let derived = expect(
        &early,
        empty.as_ref(),
        "dbc3c826d877a3b7d2d2453dbfdc6cfbfb1151b3e84f0c8f26011d8d5bf3edf7",
    );
    let handshake = Salt::new(HKDF_STREEBOG_256, &derived)
        .extract(&hex("4de60d21ea8fb9220d146423b490da40ccebc43bc589db79b831a47d6b063007dd03405a1b7976b623dcaa69b011ae106e7e4174385f8626e121b5994363c99f"));
    let expected = Prk::new_less_safe(
        HKDF_STREEBOG_256,
        &hex("44245e2c4332d1f78b0f8d16f403eb69ed2a4053847cdc39fa8b3d2974f745e7"),
    );
    let expand = |prk: &Prk| {
        let mut out = [0; 32];
        prk.expand(&[], Len(32)).unwrap().fill(&mut out).unwrap();
        out
    };
    assert_eq!(expand(&handshake), expand(&expected));
}
