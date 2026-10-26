use super::*;
use crate::test_vectors::{Acvp, hex, wycheproof};
use std::vec::Vec;

fn key(algorithm: &'static Algorithm, bytes: &[u8]) -> UnboundCipherKey {
    UnboundCipherKey::new(algorithm, bytes).unwrap()
}

fn aes(key_len: usize) -> &'static Algorithm {
    match key_len {
        16 => &AES_128,
        24 => &AES_192,
        _ => &AES_256,
    }
}

fn iv(bytes: &[u8]) -> EncryptionContext {
    EncryptionContext::Iv128(FixedLength::try_from(bytes).unwrap())
}

/// NIST ACVP ECB, CBC, CFB128, CTR and XTS: every byte-aligned AFT case.
#[test]
fn acvp() {
    for dir in [
        "ACVP-AES-ECB-1.0",
        "ACVP-AES-CBC-1.0",
        "ACVP-AES-CFB128-1.0",
        "ACVP-AES-CTR-1.0",
        "ACVP-AES-XTS-2.0",
    ] {
        let set = Acvp::load(dir);
        let mut checked = 0;
        for case in set.cases() {
            let (group, test, result) = (case.group, case.test, case.expected);
            if group["testType"] != "AFT" {
                continue;
            }
            let field = |v: &serde_json::Value, name: &str| v[name].as_str().map(hex);
            let bits = test["payloadLen"]
                .as_u64()
                .or_else(|| test["dataUnitLen"].as_u64());
            let whole_unit =
                test["dataUnitLen"].is_null() || test["dataUnitLen"] == test["payloadLen"];
            if bits.is_some_and(|b| b & 7 != 0) || !whole_unit {
                continue;
            }
            let raw_key = field(test, "key").unwrap();
            let encrypt = group["direction"] == "encrypt";
            let (input, expected) = if encrypt {
                (field(test, "pt").unwrap(), field(result, "ct").unwrap())
            } else {
                (field(test, "ct").unwrap(), field(result, "pt").unwrap())
            };
            // CTR puts an encryption IV in the expected results.
            let mut context = field(test, "iv")
                .or_else(|| field(result, "iv"))
                .map(|v| iv(&v));
            let (encrypting, decrypting) = match dir {
                "ACVP-AES-ECB-1.0" => {
                    context = Some(EncryptionContext::None);
                    let a = aes(raw_key.len());
                    (
                        EncryptingKey::ecb(key(a, &raw_key)),
                        DecryptingKey::ecb(key(a, &raw_key)),
                    )
                }
                "ACVP-AES-CBC-1.0" => {
                    let a = aes(raw_key.len());
                    (
                        EncryptingKey::cbc(key(a, &raw_key)),
                        DecryptingKey::cbc(key(a, &raw_key)),
                    )
                }
                "ACVP-AES-CFB128-1.0" => {
                    let a = aes(raw_key.len());
                    (
                        EncryptingKey::cfb128(key(a, &raw_key)),
                        DecryptingKey::cfb128(key(a, &raw_key)),
                    )
                }
                "ACVP-AES-CTR-1.0" => {
                    let a = aes(raw_key.len());
                    (
                        EncryptingKey::ctr(key(a, &raw_key)),
                        DecryptingKey::ctr(key(a, &raw_key)),
                    )
                }
                _ => {
                    let a = if raw_key.len() == 32 {
                        &AES_128_XTS
                    } else {
                        &AES_256_XTS
                    };
                    let tweak = test["sequenceNumber"].as_u64().map_or_else(
                        || field(test, "tweakValue").unwrap(),
                        |n| u128::from(n).to_le_bytes().to_vec(),
                    );
                    context = Some(iv(&tweak));
                    (
                        EncryptingKey::xts(key(a, &raw_key)),
                        DecryptingKey::xts(key(a, &raw_key)),
                    )
                }
            };
            let mut data = input;
            if encrypt {
                encrypting
                    .unwrap()
                    .less_safe_encrypt(&mut data, context.unwrap())
                    .unwrap();
            } else {
                decrypting
                    .unwrap()
                    .decrypt(&mut data, context.unwrap().into())
                    .unwrap();
            }
            assert_eq!(data, expected, "{dir} tcId {}", test["tcId"]);
            checked += 1;
        }
        assert!(checked > 50, "{dir}: only {checked} cases checked");
    }
}

/// Wycheproof CBC with PKCS#7 (bad padding must be rejected) and XTS-AES-128
/// and -256, whose short IVs are the tweak's leading bytes.
#[test]
fn wycheproof_modes() {
    let mut checked = 0;
    for group in wycheproof("aes_cbc_pkcs5_test")["testGroups"]
        .as_array()
        .unwrap()
    {
        for t in group["tests"].as_array().unwrap() {
            let field = |name: &str| hex(t[name].as_str().unwrap());
            let a = aes(field("key").len());
            let mut ct = field("ct");
            let decrypting = PaddedBlockDecryptingKey::cbc_pkcs7(key(a, &field("key"))).unwrap();
            let pt = decrypting
                .decrypt(&mut ct, iv(&field("iv")).into())
                .map(|p| p.to_vec());
            if t["result"] == "valid" {
                assert_eq!(pt, Ok(field("msg")), "tcId {}", t["tcId"]);
                let mut msg = field("msg");
                let encrypting =
                    PaddedBlockEncryptingKey::cbc_pkcs7(key(a, &field("key"))).unwrap();
                encrypting
                    .less_safe_encrypt(&mut msg, iv(&field("iv")))
                    .unwrap();
                assert_eq!(msg, field("ct"), "tcId {}", t["tcId"]);
            } else if pt.is_err() {
                // A whole-block ciphertext failed only on its padding: no
                // plaintext may be left behind.
                if !ct.is_empty() && ct.as_chunks::<16>().1.is_empty() {
                    assert!(ct.iter().all(|&b| b == 0), "tcId {}", t["tcId"]);
                }
            } else {
                panic!("tcId {} accepted", t["tcId"]);
            }
            checked += 1;
        }
    }
    for group in wycheproof("aes_xts_test")["testGroups"].as_array().unwrap() {
        let algorithm = match group["keySize"].as_u64() {
            Some(256) => &AES_128_XTS,
            Some(512) => &AES_256_XTS,
            _ => continue, // XTS-AES-192 is not standardized
        };
        for t in group["tests"].as_array().unwrap() {
            let field = |name: &str| hex(t[name].as_str().unwrap());
            let mut tweak = [0; 16];
            tweak.iter_mut().zip(field("iv")).for_each(|(t, v)| *t = v);
            let mut data = field("msg");
            let encrypting = EncryptingKey::xts(key(algorithm, &field("key"))).unwrap();
            encrypting.less_safe_encrypt(&mut data, iv(&tweak)).unwrap();
            assert_eq!(data, field("ct"), "tcId {}", t["tcId"]);
            let decrypting = DecryptingKey::xts(key(algorithm, &field("key"))).unwrap();
            assert_eq!(
                decrypting.decrypt(&mut data, iv(&tweak).into()).unwrap(),
                field("msg")
            );
            checked += 1;
        }
    }
    assert!(checked > 200, "only {checked} cases checked");
}

/// `RustCrypto`'s CTR, CFB128, CBC and ECB encryption with cipher `C`.
fn rustcrypto<C>(raw_key: &[u8], raw_iv: &[u8], tail: &[u8], blocks: &[u8]) -> [Vec<u8>; 4]
where
    C: ::aes::cipher::BlockCipherEncrypt
        + ::aes::cipher::KeyInit
        + ::aes::cipher::BlockSizeUser<BlockSize = ::aes::cipher::consts::U16>,
{
    use ::aes::cipher::{Array, BlockModeEncrypt, KeyInit, KeyIvInit, StreamCipher};
    let (mut ctr, mut cfb, mut cbc, mut ecb) = (
        tail.to_vec(),
        tail.to_vec(),
        blocks.to_vec(),
        blocks.to_vec(),
    );
    ::ctr::Ctr128BE::<C>::new_from_slices(raw_key, raw_iv)
        .unwrap()
        .apply_keystream(&mut ctr);
    ::cfb_mode::Encryptor::<C>::new_from_slices(raw_key, raw_iv)
        .unwrap()
        .encrypt(&mut cfb);
    ::cbc::Encryptor::<C>::new_from_slices(raw_key, raw_iv)
        .unwrap()
        .encrypt_blocks(Array::slice_as_chunks_mut(&mut cbc).0);
    ::ecb::Encryptor::<C>::new_from_slice(raw_key)
        .unwrap()
        .encrypt_blocks(Array::slice_as_chunks_mut(&mut ecb).0);
    [ctr, cfb, cbc, ecb]
}

/// CTR, CFB128, CBC and ECB agree with `RustCrypto` for every key size on
/// random lengths, which reach every batch and tail path.
#[test]
fn matches_rustcrypto() {
    let random = |len: usize| -> Vec<u8> { (0..len).map(|_| rand::random()).collect() };
    for key_len in [16, 24, 32] {
        let (raw_key, raw_iv) = (random(key_len), random(16));
        let count = || {
            if cfg!(miri) {
                39
            } else {
                rand::random_range(0..80)
            }
        };
        let blocks = random(16 * count());
        let tail = random(16 * count() + rand::random_range(0..16));
        let a = aes(key_len);
        let run = |encrypting: Result<EncryptingKey, Unspecified>,
                   data: &[u8],
                   context: EncryptionContext| {
            let mut data = data.to_vec();
            encrypting
                .unwrap()
                .less_safe_encrypt(&mut data, context)
                .unwrap();
            data
        };
        let ours = [
            run(EncryptingKey::ctr(key(a, &raw_key)), &tail, iv(&raw_iv)),
            run(EncryptingKey::cfb128(key(a, &raw_key)), &tail, iv(&raw_iv)),
            run(EncryptingKey::cbc(key(a, &raw_key)), &blocks, iv(&raw_iv)),
            run(
                EncryptingKey::ecb(key(a, &raw_key)),
                &blocks,
                EncryptionContext::None,
            ),
        ];
        let theirs = match key_len {
            16 => rustcrypto::<::aes::Aes128>(&raw_key, &raw_iv, &tail, &blocks),
            24 => rustcrypto::<::aes::Aes192>(&raw_key, &raw_iv, &tail, &blocks),
            _ => rustcrypto::<::aes::Aes256>(&raw_key, &raw_iv, &tail, &blocks),
        };
        assert_eq!(ours, theirs, "AES-{}", key_len * 8);
    }
}

/// `encrypt` picks a fresh random IV and returns it as the context that
/// `decrypt` needs; IVs of any other length than 16 bytes are refused.
#[test]
fn random_ivs_round_trip() {
    let raw: [u8; 32] = rand::random();
    let msg: Vec<u8> = (0..rand::random_range(0..5) * 16)
        .map(|_| rand::random())
        .collect();
    for (encrypting, decrypting) in [
        (
            EncryptingKey::ctr(key(&AES_256, &raw)),
            DecryptingKey::ctr(key(&AES_256, &raw)),
        ),
        (
            EncryptingKey::cbc(key(&AES_256, &raw)),
            DecryptingKey::cbc(key(&AES_256, &raw)),
        ),
    ] {
        let (encrypting, decrypting) = (encrypting.unwrap(), decrypting.unwrap());
        let (mut first, mut second) = (msg.clone(), msg.clone());
        let context = encrypting.encrypt(&mut first).unwrap();
        encrypting.encrypt(&mut second).unwrap();
        assert!(msg.is_empty() || first != second, "IV reused");
        assert_eq!(decrypting.decrypt(&mut first, context).unwrap(), msg);
    }
    let wrong = rand::random_range(0..40);
    if wrong != 16 {
        let bytes = std::vec![0; wrong];
        assert!(FixedLength::<16>::try_from(&bytes[..]).is_err());
    }
}
