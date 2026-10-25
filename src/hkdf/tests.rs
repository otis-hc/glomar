use super::*;
use crate::test_vectors::{hex, wycheproof};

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
    let random = |len| -> std::vec::Vec<u8> { (0..len).map(|_| rand::random()).collect() };
    let algorithms: [(Algorithm, Oracle); 8] = [
        (HKDF_SHA1_FOR_LEGACY_USE_ONLY, rustcrypto::<::sha1::Sha1>),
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
