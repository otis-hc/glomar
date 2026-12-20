use super::*;
use crate::test_vectors::{Acvp, hex, wycheproof};
use std::vec::Vec;

fn cipher(key_len: usize) -> Option<&'static AesBlockCipher> {
    match key_len {
        16 => Some(&AES_128),
        24 => Some(&AES_192),
        32 => Some(&AES_256),
        _ => None,
    }
}

fn wrap_with(raw_key: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Unspecified> {
    let mut out = std::vec![0; plaintext.len() + 8];
    AesKek::new(cipher(raw_key.len()).unwrap(), raw_key)?
        .wrap(plaintext, &mut out)
        .map(|o| o.to_vec())
}

fn unwrap_with(raw_key: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, Unspecified> {
    let mut out = std::vec![0; ciphertext.len()];
    AesKek::new(cipher(raw_key.len()).unwrap(), raw_key)?
        .unwrap(ciphertext, &mut out)
        .map(|o| o.to_vec())
}

/// NIST ACVP KW (forward cipher) and Wycheproof: valid cases wrap and
/// unwrap, invalid ones fail to unwrap.
#[test]
fn vectors() {
    let mut checked = 0;
    let set = Acvp::load("ACVP-AES-KW-1.0");
    for case in set.cases() {
        let (g, t, e) = (case.group, case.test, case.expected);
        if g["kwCipher"] != "cipher" {
            continue;
        }
        let raw_key = hex(t["key"].as_str().unwrap());
        if g["direction"] == "encrypt" {
            let ct = wrap_with(&raw_key, &hex(t["pt"].as_str().unwrap())).unwrap();
            assert_eq!(ct, hex(e["ct"].as_str().unwrap()), "tcId {}", t["tcId"]);
        } else {
            let pt = unwrap_with(&raw_key, &hex(t["ct"].as_str().unwrap())).ok();
            assert_eq!(pt, e["pt"].as_str().map(hex), "tcId {}", t["tcId"]);
        }
        checked += 1;
    }
    for group in wycheproof("aes_wrap_test")["testGroups"]
        .as_array()
        .unwrap()
    {
        for t in group["tests"].as_array().unwrap() {
            let field = |name: &str| hex(t[name].as_str().unwrap());
            let (raw_key, msg, ct) = (field("key"), field("msg"), field("ct"));
            if cipher(raw_key.len()).is_none() || t["result"] == "acceptable" {
                continue;
            }
            if t["result"] == "valid" {
                assert_eq!(
                    wrap_with(&raw_key, &msg),
                    Ok(ct.clone()),
                    "tcId {}",
                    t["tcId"]
                );
                assert_eq!(unwrap_with(&raw_key, &ct), Ok(msg), "tcId {}", t["tcId"]);
            } else {
                assert!(unwrap_with(&raw_key, &ct).is_err(), "tcId {}", t["tcId"]);
            }
            checked += 1;
        }
    }
    assert!(checked > 200, "only {checked} cases checked");
}

/// Agrees with `RustCrypto`'s `aes-kw` on random keys of random length.
#[test]
fn matches_rustcrypto() {
    use ::aes_kw::cipher::KeyInit;
    let random = |len: usize| -> Vec<u8> { (0..len).map(|_| rand::random()).collect() };
    for key_len in [16, 24, 32] {
        let (raw_key, pt) = (random(key_len), random(8 * rand::random_range(2..40)));
        let mut theirs = std::vec![0; pt.len() + 8];
        match key_len {
            16 => ::aes_kw::KwAes128::new_from_slice(&raw_key)
                .unwrap()
                .wrap_key(&pt, &mut theirs)
                .unwrap(),
            24 => ::aes_kw::KwAes192::new_from_slice(&raw_key)
                .unwrap()
                .wrap_key(&pt, &mut theirs)
                .unwrap(),
            _ => ::aes_kw::KwAes256::new_from_slice(&raw_key)
                .unwrap()
                .wrap_key(&pt, &mut theirs)
                .unwrap(),
        };
        assert_eq!(wrap_with(&raw_key, &pt).unwrap(), theirs);
        assert_eq!(unwrap_with(&raw_key, &theirs).unwrap(), pt);
    }
}

/// Camellia KW (RFC 3657) agrees with `aes-kw`'s KW over `RustCrypto`'s
/// Camellia for every key size, and a tampered wrap fails, zeroed.
#[test]
fn camellia_matches_rustcrypto() {
    use ::aes_kw::AesKw;
    use ::aes_kw::cipher::KeyInit;
    use ::camellia::{Camellia128, Camellia192, Camellia256};
    let random = |len: usize| -> Vec<u8> { (0..len).map(|_| rand::random()).collect() };
    for cipher in [&CAMELLIA_128, &CAMELLIA_192, &CAMELLIA_256] {
        let (raw_key, pt) = (
            random(cipher.key_len()),
            random(8 * rand::random_range(2..40)),
        );
        let mut theirs = std::vec![0; pt.len() + 8];
        match cipher.key_len() {
            16 => AesKw::<Camellia128>::new_from_slice(&raw_key)
                .unwrap()
                .wrap_key(&pt, &mut theirs)
                .unwrap(),
            24 => AesKw::<Camellia192>::new_from_slice(&raw_key)
                .unwrap()
                .wrap_key(&pt, &mut theirs)
                .unwrap(),
            _ => AesKw::<Camellia256>::new_from_slice(&raw_key)
                .unwrap()
                .wrap_key(&pt, &mut theirs)
                .unwrap(),
        };
        let kek = || CamelliaKek::new(cipher, &raw_key).unwrap();
        let mut ours = std::vec![0; pt.len() + 8];
        assert_eq!(kek().wrap(&pt, &mut ours).unwrap(), theirs, "{cipher:?}");
        let mut out = std::vec![0; pt.len()];
        assert_eq!(kek().unwrap(&theirs, &mut out).unwrap(), pt, "{cipher:?}");
        let byte = rand::random_range(0..theirs.len());
        theirs[byte] ^= 1 << rand::random_range(0..8);
        assert!(kek().unwrap(&theirs, &mut out).is_err(), "{cipher:?}");
        assert!(out.iter().all(|&b| b == 0), "{cipher:?}");
    }
}

fn wrap_padded_with(raw_key: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Unspecified> {
    let mut out = std::vec![0; plaintext.len().next_multiple_of(8) + 8];
    AesKek::new(cipher(raw_key.len()).unwrap(), raw_key)?
        .wrap_with_padding(plaintext, &mut out)
        .map(|o| o.to_vec())
}

fn unwrap_padded_with(raw_key: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, Unspecified> {
    let mut out = std::vec![0; ciphertext.len()];
    AesKek::new(cipher(raw_key.len()).unwrap(), raw_key)?
        .unwrap_with_padding(ciphertext, &mut out)
        .map(|o| o.to_vec())
}

/// KWP: NIST ACVP (forward cipher), Wycheproof, and `RustCrypto`'s `aes-kw`
/// on random keys and key data of random length, the one-block case
/// (up to 8 bytes) included.
#[test]
fn kwp_vectors_and_rustcrypto() {
    use ::aes_kw::cipher::KeyInit;
    let mut checked = 0;
    let set = Acvp::load("ACVP-AES-KWP-1.0");
    for case in set.cases() {
        let (g, t, e) = (case.group, case.test, case.expected);
        if g["kwCipher"] != "cipher" {
            continue;
        }
        let raw_key = hex(t["key"].as_str().unwrap());
        if g["direction"] == "encrypt" {
            let ct = wrap_padded_with(&raw_key, &hex(t["pt"].as_str().unwrap())).unwrap();
            assert_eq!(ct, hex(e["ct"].as_str().unwrap()), "tcId {}", t["tcId"]);
        } else {
            let pt = unwrap_padded_with(&raw_key, &hex(t["ct"].as_str().unwrap())).ok();
            assert_eq!(pt, e["pt"].as_str().map(hex), "tcId {}", t["tcId"]);
        }
        checked += 1;
    }
    for group in wycheproof("aes_kwp_test")["testGroups"].as_array().unwrap() {
        for t in group["tests"].as_array().unwrap() {
            let field = |name: &str| hex(t[name].as_str().unwrap());
            let (raw_key, msg, ct) = (field("key"), field("msg"), field("ct"));
            if cipher(raw_key.len()).is_none() {
                continue;
            }
            let unwrapped = unwrap_padded_with(&raw_key, &ct);
            if t["result"] == "valid" {
                assert_eq!(
                    wrap_padded_with(&raw_key, &msg).unwrap(),
                    ct,
                    "tcId {}",
                    t["tcId"]
                );
                assert_eq!(unwrapped.unwrap(), msg, "tcId {}", t["tcId"]);
            } else {
                assert!(unwrapped.is_err(), "tcId {}", t["tcId"]);
            }
            checked += 1;
        }
    }
    assert!(checked > 200, "only {checked} cases checked");

    for key_len in [16, 24, 32] {
        let raw_key: Vec<u8> = (0..key_len).map(|_| rand::random()).collect();
        let pt: Vec<u8> = (0..rand::random_range(1..100))
            .map(|_| rand::random())
            .collect();
        let mut buf = std::vec![0; pt.len().next_multiple_of(8) + 8];
        let theirs = match key_len {
            16 => ::aes_kw::KwpAes128::new_from_slice(&raw_key)
                .unwrap()
                .wrap_key(&pt, &mut buf),
            24 => ::aes_kw::KwpAes192::new_from_slice(&raw_key)
                .unwrap()
                .wrap_key(&pt, &mut buf),
            _ => ::aes_kw::KwpAes256::new_from_slice(&raw_key)
                .unwrap()
                .wrap_key(&pt, &mut buf),
        }
        .unwrap()
        .to_vec();
        assert_eq!(wrap_padded_with(&raw_key, &pt).unwrap(), theirs);
        assert_eq!(unwrap_padded_with(&raw_key, &theirs).unwrap(), pt);
    }
}
