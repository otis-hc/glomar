use super::*;
use crate::test_vectors::{Acvp, hex, wycheproof};
use std::vec::Vec;

fn algorithm(key_len: usize) -> Option<Algorithm> {
    match key_len {
        16 => Some(AES_128),
        24 => Some(AES_192),
        32 => Some(AES_256),
        _ => None,
    }
}

/// NIST ACVP CMAC-AES and CMAC-TDES (tags truncated to `macLen`) and
/// Wycheproof; only full tags are accepted by `verify`. The TDES keys
/// refused are exactly keying option 2's, `K1 = K3`.
#[test]
fn vectors() {
    let mut checked = 0;
    for dir in ["CMAC-AES-1.0", "CMAC-TDES-1.0"] {
        let set = Acvp::load(dir);
        let mut checked_here = 0;
        for case in set.cases() {
            let (g, t, e) = (case.group, case.test, case.expected);
            let mac_len = usize::try_from(g["macLen"].as_u64().unwrap() >> 3).unwrap();
            let raw_key = hex(t["key"].as_str().unwrap());
            let alg = if dir == "CMAC-TDES-1.0" {
                DES_EDE3_FOR_LEGACY_USE_ONLY
            } else {
                algorithm(raw_key.len()).unwrap()
            };
            let Ok(k) = Key::new(alg, &raw_key) else {
                assert_eq!(g["keyingOption"], 2, "{dir} tcId {}", t["tcId"]);
                continue;
            };
            let msg = hex(t["message"].as_str().unwrap());
            if g["direction"] == "gen" {
                assert_eq!(
                    &sign(&k, &msg).unwrap().as_ref()[..mac_len],
                    hex(e["mac"].as_str().unwrap()),
                    "{dir} tcId {}",
                    t["tcId"]
                );
            } else if mac_len == alg.tag_len() {
                let ok = verify(&k, &msg, &hex(t["mac"].as_str().unwrap())).is_ok();
                let want = e["testPassed"].as_bool().unwrap();
                assert_eq!(ok, want, "{dir} tcId {}", t["tcId"]);
            }
            checked_here += 1;
        }
        assert!(
            checked_here > 50,
            "{dir}: only {checked_here} cases checked"
        );
        checked += checked_here;
    }
    for group in wycheproof("aes_cmac_test")["testGroups"]
        .as_array()
        .unwrap()
    {
        if group["tagSize"] != 128 {
            continue;
        }
        for t in group["tests"].as_array().unwrap() {
            let raw_key = hex(t["key"].as_str().unwrap());
            let Some(a) = algorithm(raw_key.len()) else {
                continue;
            };
            let k = Key::new(a, &raw_key).unwrap();
            let ok = verify(
                &k,
                &hex(t["msg"].as_str().unwrap()),
                &hex(t["tag"].as_str().unwrap()),
            )
            .is_ok();
            assert_eq!(ok, t["result"] == "valid", "tcId {}", t["tcId"]);
            checked += 1;
        }
    }
    assert!(checked > 500, "only {checked} cases checked");
}

/// Every cipher agrees with `RustCrypto`'s `cmac` on random messages fed
/// in random pieces.
#[test]
fn matches_rustcrypto() {
    use crate::test_vectors::{
        AriaReference128, AriaReference192, AriaReference256, SeedReference,
    };
    use ::cmac::{Cmac, Mac, digest::KeyInit};
    fn theirs<M: Mac + KeyInit>(key: &[u8], msg: &[u8]) -> Vec<u8> {
        <M as KeyInit>::new_from_slice(key)
            .unwrap()
            .chain_update(msg)
            .finalize()
            .into_bytes()
            .to_vec()
    }
    type Oracle = fn(&[u8], &[u8]) -> Vec<u8>;
    let algorithms: [(Algorithm, Oracle); 15] = [
        (AES_128, theirs::<Cmac<::aes::Aes128>>),
        (AES_192, theirs::<Cmac<::aes::Aes192>>),
        (AES_256, theirs::<Cmac<::aes::Aes256>>),
        (
            DES_EDE3_FOR_LEGACY_USE_ONLY,
            theirs::<Cmac<::des::TdesEde3>>,
        ),
        (SM4, theirs::<Cmac<::sm4::Sm4>>),
        (ARIA_128, theirs::<Cmac<AriaReference128>>),
        (ARIA_192, theirs::<Cmac<AriaReference192>>),
        (ARIA_256, theirs::<Cmac<AriaReference256>>),
        (SEED, theirs::<Cmac<SeedReference>>),
        (CAMELLIA_128, theirs::<Cmac<::camellia::Camellia128>>),
        (CAMELLIA_192, theirs::<Cmac<::camellia::Camellia192>>),
        (CAMELLIA_256, theirs::<Cmac<::camellia::Camellia256>>),
        (TWOFISH_128, theirs::<Cmac<::twofish::Twofish>>),
        (TWOFISH_192, theirs::<Cmac<::twofish::Twofish>>),
        (TWOFISH_256, theirs::<Cmac<::twofish::Twofish>>),
    ];
    let random = |len: usize| -> Vec<u8> { (0..len).map(|_| ::rand::random()).collect() };
    for (alg, oracle) in algorithms {
        let (raw_key, msg) = (random(alg.key_len()), random(::rand::random_range(0..300)));
        let cut = ::rand::random_range(0..=msg.len());
        let mut ctx = Context::with_key(&Key::new(alg, &raw_key).unwrap());
        ctx.update(&msg[..cut]).unwrap();
        ctx.update(&msg[cut..]).unwrap();
        assert_eq!(
            ctx.sign().unwrap().as_ref(),
            oracle(&raw_key, &msg),
            "{alg:?}"
        );
    }
}

/// A `Context` fed the message in random pieces signs as the one-shot
/// `sign` and `sign_to_buffer`, and `verify` accepts exactly that tag.
#[test]
fn incremental_matches_one_shot() {
    let alg = [AES_128, DES_EDE3_FOR_LEGACY_USE_ONLY][::rand::random_range(0..2)];
    let raw_key: [u8; 24] = ::rand::random();
    let key = Key::new(alg, &raw_key[..alg.key_len()]).unwrap();
    let tag_len = alg.tag_len();
    let msg: Vec<u8> = (0..::rand::random_range(0..200))
        .map(|_| ::rand::random())
        .collect();
    let mut ctx = Context::with_key(&key);
    let mut rest = &msg[..];
    while !rest.is_empty() {
        let (piece, tail) = rest.split_at(::rand::random_range(1..=rest.len()));
        ctx.update(piece).unwrap();
        rest = tail;
    }
    let tag = sign(&key, &msg).unwrap();
    assert_eq!(ctx.clone().sign().unwrap().as_ref(), tag.as_ref());
    assert_eq!(tag.as_ref().len(), tag_len);
    let mut out = std::vec![0; tag_len + ::rand::random_range(0..8)];
    assert_eq!(sign_to_buffer(&key, &msg, &mut out).unwrap(), tag.as_ref());
    assert!(sign_to_buffer(&key, &msg, &mut out[..tag_len - 1]).is_err());
    assert!(ctx.verify(tag.as_ref()).is_ok());
    let mut forged = tag.as_ref().to_vec();
    let byte = ::rand::random_range(0..forged.len());
    forged[byte] ^= 1 << ::rand::random_range(0..8);
    assert!(verify(&key, &msg, &forged).is_err());
}
