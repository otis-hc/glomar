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

/// NIST ACVP CMAC-AES (tags truncated to `macLen`) and Wycheproof; only
/// full tags are accepted by `verify`.
#[test]
fn vectors() {
    let mut checked = 0;
    let set = Acvp::load("CMAC-AES-1.0");
    for case in set.cases() {
        let (g, t, e) = (case.group, case.test, case.expected);
        let mac_len = usize::try_from(g["macLen"].as_u64().unwrap() >> 3).unwrap();
        let k = Key::new(
            algorithm(hex(t["key"].as_str().unwrap()).len()).unwrap(),
            &hex(t["key"].as_str().unwrap()),
        )
        .unwrap();
        let msg = hex(t["message"].as_str().unwrap());
        if g["direction"] == "gen" {
            assert_eq!(
                &sign(&k, &msg).unwrap().as_ref()[..mac_len],
                hex(e["mac"].as_str().unwrap()),
                "tcId {}",
                t["tcId"]
            );
        } else if mac_len == TAG_LEN {
            let ok = verify(&k, &msg, &hex(t["mac"].as_str().unwrap())).is_ok();
            assert_eq!(ok, e["testPassed"].as_bool().unwrap(), "tcId {}", t["tcId"]);
        }
        checked += 1;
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

/// Agrees with `RustCrypto`'s `cmac` on random messages fed in random pieces.
#[test]
fn matches_rustcrypto() {
    use ::cmac::{Cmac, Mac, digest::KeyInit};
    let random = |len: usize| -> Vec<u8> { (0..len).map(|_| ::rand::random()).collect() };
    for key_len in [16, 24, 32] {
        let (raw_key, msg) = (random(key_len), random(::rand::random_range(0..300)));
        let cut = ::rand::random_range(0..=msg.len());
        let mut ctx = Context::with_key(&Key::new(algorithm(key_len).unwrap(), &raw_key).unwrap());
        ctx.update(&msg[..cut]).unwrap();
        ctx.update(&msg[cut..]).unwrap();
        let theirs = match key_len {
            16 => Cmac::<::aes::Aes128>::new_from_slice(&raw_key)
                .unwrap()
                .chain_update(&msg)
                .finalize()
                .into_bytes()
                .to_vec(),
            24 => Cmac::<::aes::Aes192>::new_from_slice(&raw_key)
                .unwrap()
                .chain_update(&msg)
                .finalize()
                .into_bytes()
                .to_vec(),
            _ => Cmac::<::aes::Aes256>::new_from_slice(&raw_key)
                .unwrap()
                .chain_update(&msg)
                .finalize()
                .into_bytes()
                .to_vec(),
        };
        assert_eq!(ctx.sign().unwrap().as_ref(), theirs.as_slice());
    }
}

/// A `Context` fed the message in random pieces signs as the one-shot
/// `sign` and `sign_to_buffer`, and `verify` accepts exactly that tag.
#[test]
fn incremental_matches_one_shot() {
    let key = Key::new(AES_128, &::rand::random::<[u8; 16]>()).unwrap();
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
    let mut out = std::vec![0; TAG_LEN + ::rand::random_range(0..8)];
    assert_eq!(sign_to_buffer(&key, &msg, &mut out).unwrap(), tag.as_ref());
    assert!(sign_to_buffer(&key, &msg, &mut out[..TAG_LEN - 1]).is_err());
    assert!(ctx.verify(tag.as_ref()).is_ok());
    let mut forged = tag.as_ref().to_vec();
    let byte = ::rand::random_range(0..forged.len());
    forged[byte] ^= 1 << ::rand::random_range(0..8);
    assert!(verify(&key, &msg, &forged).is_err());
}
