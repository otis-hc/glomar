use super::*;
use crate::test_vectors::{hex, rsa_guidance, wycheproof};
use std::vec::Vec;

const OAEP: [&OaepAlgorithm; 4] = [
    &OAEP_SHA1_MGF1SHA1,
    &OAEP_SHA256_MGF1SHA256,
    &OAEP_SHA384_MGF1SHA384,
    &OAEP_SHA512_MGF1SHA512,
];

fn field(value: &serde_json::Value, name: &str) -> Vec<u8> {
    hex(value[name].as_str().unwrap())
}

/// Every Wycheproof OAEP and PKCS#1 v1.5 decryption case: valid ciphertexts
/// give the message, invalid ones (bad padding, wrong label, `c >= n`, ...)
/// an error, except that PKCS#1 v1.5's bad padding is rejected implicitly:
/// a message, the same one each time (checked against known answers in
/// [`implicit_rejection`]).
#[test]
fn wycheproof_decrypt() {
    for (file, algorithm) in [
        ("rsa_oaep_2048_sha1_mgf1sha1_test", Some(OAEP[0])),
        ("rsa_oaep_2048_sha256_mgf1sha256_test", Some(OAEP[1])),
        ("rsa_oaep_2048_sha384_mgf1sha384_test", Some(OAEP[2])),
        ("rsa_oaep_3072_sha512_mgf1sha512_test", Some(OAEP[3])),
        ("rsa_oaep_4096_sha256_mgf1sha256_test", Some(OAEP[1])),
        ("rsa_pkcs1_2048_test", None),
        ("rsa_pkcs1_4096_test", None),
    ] {
        let json = wycheproof(file);
        let mut valid = 0;
        for group in json["testGroups"].as_array().unwrap() {
            let key = PrivateDecryptingKey::from_pkcs8(&field(group, "privateKeyPkcs8")).unwrap();
            let (oaep, pkcs1) = (
                OaepPrivateDecryptingKey::new(key.clone()).unwrap(),
                Pkcs1PrivateDecryptingKey::new(key).unwrap(),
            );
            for t in group["tests"].as_array().unwrap() {
                let (ct, mut out) = (field(t, "ct"), std::vec![0; oaep.min_output_size()]);
                let result = match algorithm {
                    Some(alg) => oaep.decrypt(alg, &ct, &mut out, Some(&field(t, "label"))),
                    None => pkcs1.decrypt(&ct, &mut out),
                };
                match t["result"].as_str().unwrap() {
                    "valid" => {
                        assert_eq!(
                            result.unwrap(),
                            field(t, "msg"),
                            "{file} tcId {}",
                            t["tcId"]
                        );
                        valid += 1;
                    }
                    _ if algorithm.is_some() => {
                        assert!(result.is_err(), "{file} tcId {}", t["tcId"]);
                    }
                    _ => {
                        let first = result.map(|m| m.to_vec());
                        let again = pkcs1.decrypt(&ct, &mut out).map(|m| m.to_vec());
                        assert_eq!(first, again, "{file} tcId {}", t["tcId"]);
                    }
                }
                if algorithm.is_none() {
                    session_key(&pkcs1, &ct, t);
                }
            }
        }
        assert!(valid >= 10, "{file}: {valid} valid cases");
    }
}

/// draft-irtf-cfrg-rsa-guidance-08 Appendix B: each ciphertext, valid or
/// not, decrypts to the listed message, real or synthetic, as OpenSSL's
/// implicit rejection gives it. Keys whose primes are not a multiple of 512
/// bits are rejected, as by every constructor here.
#[test]
fn implicit_rejection() {
    let mut checked = 0;
    for key in rsa_guidance() {
        let Ok(private) = PrivateDecryptingKey::from_pkcs8(&key.pkcs8) else {
            assert_ne!(key.bits & 1023, 0, "{}-bit key rejected", key.bits);
            continue;
        };
        let pkcs1 = Pkcs1PrivateDecryptingKey::new(private).unwrap();
        let mut out = std::vec![0; pkcs1.min_output_size()];
        for case in &key.cases {
            assert_eq!(
                pkcs1.decrypt(&case.ciphertext, &mut out).unwrap(),
                case.message,
                "{}-bit key: {}",
                key.bits,
                case.name
            );
            checked += 1;
        }
    }
    assert!(checked >= 30, "only {checked} cases");
}

/// `decrypt_session_key` gives a valid case's message to a buffer of its
/// length and leaves one a byte longer or shorter, or any invalid case's,
/// as it was, never failing on the padding.
fn session_key(key: &Pkcs1PrivateDecryptingKey, ct: &[u8], t: &serde_json::Value) {
    let valid = t["result"].as_str().unwrap() == "valid";
    let msg = field(t, "msg");
    for len in [msg.len(), msg.len() + 1, msg.len().saturating_sub(1)] {
        let before: Vec<u8> = (0..len).map(|_| rand::random()).collect();
        let mut out = before.clone();
        let expected = if valid && len == msg.len() {
            &msg
        } else {
            &before
        };
        match key.decrypt_session_key(ct, &mut out) {
            Ok(()) => assert_eq!(&out, expected, "tcId {} len {len}", t["tcId"]),
            // Only public faults: the ciphertext's length or range, or `len`.
            Err(_) => assert!(
                !valid || len > key.key_size_bytes() - 11,
                "tcId {} len {len}",
                t["tcId"]
            ),
        }
    }
}

/// Random messages of every allowed length and random labels round-trip
/// through each scheme, with the public key passed through its X.509
/// encoding; longer messages and other labels are rejected.
#[test]
fn round_trips() {
    let json = wycheproof("rsa_oaep_2048_sha256_mgf1sha256_test");
    let key = PrivateDecryptingKey::from_pkcs8(&field(&json["testGroups"][0], "privateKeyPkcs8"))
        .unwrap();
    let public =
        PublicEncryptingKey::from_der(key.public_key().as_der().unwrap().as_ref()).unwrap();
    assert_eq!(public.key_size_bits(), 2048);
    let (oaep, oaep_public) = (
        OaepPrivateDecryptingKey::new(key.clone()).unwrap(),
        OaepPublicEncryptingKey::new(public.clone()).unwrap(),
    );
    let random = |len| -> Vec<u8> { (0..len).map(|_| rand::random()).collect() };
    let (mut ct, mut out) = ([0; 256], [0; 256]);
    for alg in OAEP {
        let max = oaep_public.max_plaintext_size(alg);
        let (msg, label) = (
            random(rand::random_range(0..=max)),
            random(rand::random_range(0..40)),
        );
        let ct = oaep_public
            .encrypt(alg, &msg, &mut ct, Some(&label))
            .unwrap();
        assert_eq!(oaep.decrypt(alg, ct, &mut out, Some(&label)).unwrap(), msg);
        assert!(oaep.decrypt(alg, ct, &mut out, Some(b"other")).is_err());
        assert!(
            oaep_public
                .encrypt(alg, &random(max + 1), &mut [0; 256], None)
                .is_err()
        );
    }

    let (pkcs1, pkcs1_public) = (
        Pkcs1PrivateDecryptingKey::new(key).unwrap(),
        Pkcs1PublicEncryptingKey::new(public).unwrap(),
    );
    let max = pkcs1_public.max_plaintext_size();
    let msg = random(rand::random_range(0..=max));
    let first = pkcs1_public.encrypt(&msg, &mut ct).unwrap().to_vec();
    assert_eq!(pkcs1.decrypt(&first, &mut out).unwrap(), msg);
    assert_ne!(pkcs1_public.encrypt(&msg, &mut ct).unwrap(), first);
    assert!(pkcs1_public.encrypt(&random(max + 1), &mut ct).is_err());
}

#[test]
fn shift_out_moves_any_offset() {
    for len in [1, 255, 256, 512] {
        let block: Vec<u8> = (0..len).map(|_| rand::random()).collect();
        let by = rand::random_range(0..=len);
        let mut shifted = block.clone();
        eme::shift_out(&mut shifted, by);
        let mut expected = block[by..].to_vec();
        expected.resize(len, 0);
        assert_eq!(shifted, expected, "len {len}, by {by}");
    }
    let mut block = [7; 256];
    eme::shift_out(&mut block, 256);
    assert_eq!(block, [0; 256]);
}
