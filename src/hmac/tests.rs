use super::*;
use crate::test_vectors::{Acvp, hex, wycheproof};
use std::vec::Vec;

/// Every Wycheproof case, truncated tags included: a valid tag is a prefix
/// of ours, an invalid one is not, and `verify` accepts exactly the valid
/// full-length tags.
#[test]
fn wycheproof_vectors() {
    for (file, algorithm) in [
        ("hmac_sha1_test", HMAC_SHA1_FOR_LEGACY_USE_ONLY),
        ("hmac_sha224_test", HMAC_SHA224),
        ("hmac_sha256_test", HMAC_SHA256),
        ("hmac_sha384_test", HMAC_SHA384),
        ("hmac_sha512_test", HMAC_SHA512),
        ("hmac_sha3_224_test", HMAC_SHA3_224),
        ("hmac_sha3_256_test", HMAC_SHA3_256),
        ("hmac_sha3_384_test", HMAC_SHA3_384),
        ("hmac_sha3_512_test", HMAC_SHA3_512),
    ] {
        let json = wycheproof(file);
        for group in json["testGroups"].as_array().unwrap() {
            let tag_len = usize::try_from(group["tagSize"].as_u64().unwrap() >> 3).unwrap();
            for t in group["tests"].as_array().unwrap() {
                let field = |name: &str| hex(t[name].as_str().unwrap());
                let (key, msg, expected) = (field("key"), field("msg"), field("tag"));
                let key = Key::new(algorithm, &key);
                let valid = t["result"] == "valid";
                let tag = sign(&key, &msg);
                assert_eq!(
                    tag.as_ref()[..tag_len] == expected[..],
                    valid,
                    "{file} tcId {}",
                    t["tcId"]
                );
                if tag_len == algorithm.digest_algorithm().output_len() {
                    assert_eq!(verify(&key, &msg, &expected).is_ok(), valid);
                }
            }
        }
    }
}

/// RFC 2202 §2 (HMAC-MD5) and RFC 2286 §2 (HMAC-RIPEMD-160): the same
/// seven cases, but for the length of the short keys.
#[test]
fn rfc2202_and_rfc2286() {
    let cases = |short: usize| {
        let long = std::vec![0xaa; 80];
        [
            (std::vec![0x0b; short], b"Hi There".to_vec()),
            (b"Jefe".to_vec(), b"what do ya want for nothing?".to_vec()),
            (std::vec![0xaa; short], std::vec![0xdd; 50]),
            ((1..=25).collect(), std::vec![0xcd; 50]),
            (std::vec![0x0c; short], b"Test With Truncation".to_vec()),
            (
                long.clone(),
                b"Test Using Larger Than Block-Size Key - Hash Key First".to_vec(),
            ),
            (
                long,
                b"Test Using Larger Than Block-Size Key and Larger Than One Block-Size Data"
                    .to_vec(),
            ),
        ]
    };
    for (algorithm, short, tags) in [
        (
            HMAC_MD5_FOR_LEGACY_USE_ONLY,
            16,
            [
                "9294727a3638bb1c13f48ef8158bfc9d",
                "750c783e6ab0b503eaa86e310a5db738",
                "56be34521d144c88dbb8c733f0e8b3f6",
                "697eaf0aca3a3aea3a75164746ffaa79",
                "56461ef2342edc00f9bab995690efd4c",
                "6b1ab7fe4bd7bf8f0b62e6ce61b9d0cd",
                "6f630fad67cda0ee1fb1f562db3aa53e",
            ],
        ),
        (
            HMAC_RIPEMD160,
            20,
            [
                "24cb4bd67d20fc1a5d2ed7732dcc39377f0a5668",
                "dda6c0213a485a9e24f4742064a7f033b43c4069",
                "b0b105360de759960ab4f35298e116e295d8e7c1",
                "d5ca862f4d21d5e610e18b4cf1beb97a4365ecf4",
                "7619693978f91d90539ae786500ff3d8e0518e39",
                "6466ca07ac5eac29e1bd523e5ada7605b791fd8b",
                "69ea60798d71616cce5fd0871e23754cd75d5a0a",
            ],
        ),
    ] {
        for ((key, msg), tag) in cases(short).iter().zip(tags) {
            let key = Key::new(algorithm, key);
            assert_eq!(sign(&key, msg).as_ref(), hex(tag), "{algorithm:?}");
            assert!(verify(&key, msg, &hex(tag)).is_ok());
        }
    }
}

/// NIST ACVP HMAC (revision 2.0) for every hash: each MAC, truncated to
/// `macLen`, is a prefix of ours. Keys and messages are whole bytes.
#[test]
fn acvp() {
    for (dir, algorithm) in [
        ("HMAC-SHA-1-2.0", HMAC_SHA1_FOR_LEGACY_USE_ONLY),
        ("HMAC-SHA2-224-2.0", HMAC_SHA224),
        ("HMAC-SHA2-256-2.0", HMAC_SHA256),
        ("HMAC-SHA2-384-2.0", HMAC_SHA384),
        ("HMAC-SHA2-512-2.0", HMAC_SHA512),
        ("HMAC-SHA3-224-2.0", HMAC_SHA3_224),
        ("HMAC-SHA3-256-2.0", HMAC_SHA3_256),
        ("HMAC-SHA3-384-2.0", HMAC_SHA3_384),
        ("HMAC-SHA3-512-2.0", HMAC_SHA3_512),
    ] {
        let set = Acvp::load(dir);
        let cases = set.cases();
        for case in &cases {
            let (t, field) = (case.test, |v: &serde_json::Value, n: &str| {
                hex(v[n].as_str().unwrap())
            });
            assert_eq!(t["msgLen"].as_u64().unwrap() & 7, 0, "{dir}");
            let mac = field(case.expected, "mac");
            assert_eq!(
                mac.len() * 8,
                usize::try_from(t["macLen"].as_u64().unwrap()).unwrap()
            );
            let tag = sign(&Key::new(algorithm, &field(t, "key")), &field(t, "msg"));
            assert_eq!(tag.as_ref()[..mac.len()], mac, "{dir} tcId {}", t["tcId"]);
        }
        assert!(cases.len() >= 100, "{dir}");
    }
}

/// HMAC from `RustCrypto`'s `hmac` over its `sha1`, `sha2`, `sha3`,
/// `ascon-hash` and `sm3`.
fn rustcrypto<D>(key: &[u8], msg: &[u8]) -> Vec<u8>
where
    D: ::hmac::digest::Digest + ::hmac::digest::common::BlockSizeUser,
{
    use ::hmac::Mac as _;
    let mut mac = <::hmac::SimpleHmac<D> as ::hmac::digest::KeyInit>::new_from_slice(key).unwrap();
    mac.update(msg);
    mac.finalize().into_bytes().to_vec()
}

type Oracle = fn(&[u8], &[u8]) -> Vec<u8>;

/// Every algorithm, with `RustCrypto`'s HMAC over the same hash.
const ALGORITHMS: [(Algorithm, Oracle); 13] = [
    (HMAC_SHA1_FOR_LEGACY_USE_ONLY, rustcrypto::<::sha1::Sha1>),
    (HMAC_SHA512_224, rustcrypto::<::sha2::Sha512_224>),
    (HMAC_SHA512_256, rustcrypto::<::sha2::Sha512_256>),
    (HMAC_SHA224, rustcrypto::<::sha2::Sha224>),
    (HMAC_SHA256, rustcrypto::<::sha2::Sha256>),
    (HMAC_SHA384, rustcrypto::<::sha2::Sha384>),
    (HMAC_SHA512, rustcrypto::<::sha2::Sha512>),
    (HMAC_SHA3_224, rustcrypto::<::sha3::Sha3_224>),
    (HMAC_SHA3_256, rustcrypto::<::sha3::Sha3_256>),
    (HMAC_SHA3_384, rustcrypto::<::sha3::Sha3_384>),
    (HMAC_SHA3_512, rustcrypto::<::sha3::Sha3_512>),
    (HMAC_ASCON_HASH256, rustcrypto::<::ascon_hash::AsconHash256>),
    (HMAC_SM3, rustcrypto::<::sm3::Sm3>),
];

/// Random keys (on both sides of every block length) and messages, fed in
/// two pieces, agree with `RustCrypto` for every algorithm.
#[test]
fn matches_rustcrypto_incrementally() {
    let random = |len| -> Vec<u8> { (0..len).map(|_| rand::random()).collect() };
    for (ours, theirs) in ALGORITHMS {
        for _ in 0..16 {
            let key = random(rand::random_range(0..300));
            let msg = random(rand::random_range(0..300));
            let cut = rand::random_range(0..=msg.len());
            let key_value = Key::new(ours, &key);
            let mut ctx = Context::with_key(&key_value);
            ctx.update(&msg[..cut]);
            ctx.update(&msg[cut..]);
            assert_eq!(ctx.sign().as_ref(), theirs(&key, &msg), "{ours:?}");
            let mut out = random(ours.tag_len() + rand::random_range(0..8));
            let tag = sign_to_buffer(&key_value, &msg, &mut out).unwrap();
            assert_eq!(tag, theirs(&key, &msg), "{ours:?}");
            assert!(sign_to_buffer(&key_value, &msg, &mut out[..ours.tag_len() - 1]).is_err());
        }
    }
}

/// RFC 7836 Appendix B, examples 1 and 2.
#[test]
fn streebog_vectors() {
    let key = hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    for (algorithm, expected) in [
        (
            HMAC_STREEBOG_256,
            "a1aa5f7de402d7b3d323f2991c8d4534013137010a83754fd0af6d7cd4922ed9",
        ),
        (
            HMAC_STREEBOG_512,
            "a59bab22ecae19c65fbde6e5f4e9f5d8549d31f037f9df9b905500e171923a773d5f1530f2ed7e964cb2eedc29e9ad2f3afe93b2814f79f5000ffc0366c251e6",
        ),
    ] {
        let tag = sign(
            &Key::new(algorithm, &key),
            &hex("0126bdb87800af214341456563780100"),
        );
        assert_eq!(tag.as_ref(), hex(expected));
    }
}
