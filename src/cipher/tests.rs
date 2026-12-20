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

/// SP 800-38A Appendix F: CFB1 (F.3.1), CFB8 (F.3.7) and OFB (F.4.1) with
/// AES-128, both ways.
#[test]
fn sp800_38a_feedback_modes() {
    type Pair = (
        fn(UnboundCipherKey) -> Result<EncryptingKey, Unspecified>,
        fn(UnboundCipherKey) -> Result<DecryptingKey, Unspecified>,
    );
    let raw_key = hex("2b7e151628aed2a6abf7158809cf4f3c");
    let raw_iv = hex("000102030405060708090a0b0c0d0e0f");
    let cases: [(Pair, &str, &str); 3] = [
        ((EncryptingKey::cfb1, DecryptingKey::cfb1), "6bc1", "68b3"),
        (
            (EncryptingKey::cfb8, DecryptingKey::cfb8),
            "6bc1bee22e409f96e93d7e117393172aae2d",
            "3b79424c9c0dd436bace9e0ed4586a4f32b9",
        ),
        (
            (EncryptingKey::ofb, DecryptingKey::ofb),
            "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51\
             30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
            "3b3fd92eb72dad20333449f8e83cfb4a7789508d16918f03f53c52dac54ed825\
             9740051e9c5fecf64344f7a82260edcc304c6528f659c77866a510d9c1d6ae5e",
        ),
    ];
    for ((encrypting, decrypting), pt, ct) in cases {
        let mut data = hex(pt);
        let encrypting = encrypting(key(&AES_128, &raw_key)).unwrap();
        encrypting
            .less_safe_encrypt(&mut data, iv(&raw_iv))
            .unwrap();
        assert_eq!(data, hex(ct), "{:?}", encrypting.mode());
        let decrypting = decrypting(key(&AES_128, &raw_key)).unwrap();
        assert_eq!(
            decrypting.decrypt(&mut data, iv(&raw_iv).into()).unwrap(),
            hex(pt)
        );
    }
}

/// Wycheproof's CBC with PKCS#7 cases in `file`, `algorithm` picking the
/// cipher by key length: bad padding must be rejected. Returns the number
/// of cases.
fn wycheproof_cbc_pkcs7(file: &str, algorithm: fn(usize) -> &'static Algorithm) -> usize {
    let mut checked = 0;
    for group in wycheproof(file)["testGroups"].as_array().unwrap() {
        for t in group["tests"].as_array().unwrap() {
            let field = |name: &str| hex(t[name].as_str().unwrap());
            let a = algorithm(field("key").len());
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
    checked
}

/// Wycheproof CBC with PKCS#7 for AES and Camellia, and XTS-AES-128 and
/// -256, whose short IVs are the tweak's leading bytes.
#[test]
fn wycheproof_modes() {
    let camellia = |len| match len {
        16 => &CAMELLIA_128,
        24 => &CAMELLIA_192,
        _ => &CAMELLIA_256,
    };
    assert!(wycheproof_cbc_pkcs7("camellia_cbc_pkcs5_test", camellia) > 200);
    let mut checked = wycheproof_cbc_pkcs7("aes_cbc_pkcs5_test", aes);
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
        let count = || rand::random_range(0..80);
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
        let mut sealed = ours[1].clone();
        let plain = DecryptingKey::cfb128(key(a, &raw_key))
            .unwrap()
            .decrypt(&mut sealed, iv(&raw_iv).into())
            .unwrap();
        assert_eq!(plain, tail, "AES-{} CFB decryption", key_len * 8);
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
    for mode in [OperatingMode::CTR, OperatingMode::CBC] {
        let encrypting = encrypting(mode, key(&AES_256, &raw));
        let decrypting = decrypting(mode, key(&AES_256, &raw));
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

/// Padded CBC and ECB are the unpadded modes on the PKCS#7-padded message.
#[test]
fn padded_matches_unpadded() {
    let raw: [u8; 32] = rand::random();
    let iv_bytes: [u8; 16] = rand::random();
    let msg: Vec<u8> = (0..rand::random_range(0..80))
        .map(|_| rand::random())
        .collect();
    let pad = 16 - (msg.len() & 15);
    let padded_msg: Vec<u8> = msg
        .iter()
        .copied()
        .chain(core::iter::repeat_n(u8::try_from(pad).unwrap(), pad))
        .collect();
    let context = |mode| match mode {
        OperatingMode::CBC => iv(&iv_bytes),
        _ => EncryptionContext::None,
    };
    for mode in [OperatingMode::CBC, OperatingMode::ECB] {
        let (padded, unpadded) = match mode {
            OperatingMode::CBC => (
                PaddedBlockEncryptingKey::cbc_pkcs7(key(&AES_256, &raw)),
                EncryptingKey::cbc(key(&AES_256, &raw)),
            ),
            _ => (
                PaddedBlockEncryptingKey::ecb_pkcs7(key(&AES_256, &raw)),
                EncryptingKey::ecb(key(&AES_256, &raw)),
            ),
        };
        let (mut ours, mut expected) = (msg.clone(), padded_msg.clone());
        padded
            .unwrap()
            .less_safe_encrypt(&mut ours, context(mode))
            .unwrap();
        unpadded
            .unwrap()
            .less_safe_encrypt(&mut expected, context(mode))
            .unwrap();
        assert_eq!(ours, expected, "{mode:?}, {} bytes", msg.len());
    }
}

/// An XTS data unit is at most `2^20` blocks, a partial last one included
/// (SP 800-38E §4).
#[test]
fn xts_data_unit_limit() {
    let encrypting = EncryptingKey::xts(key(&AES_128_XTS, &rand::random::<[u8; 32]>())).unwrap();
    let mut data = std::vec![0; 16 << 20];
    assert!(
        encrypting
            .less_safe_encrypt(&mut data, iv(&[0; 16]))
            .is_ok()
    );
    data.resize(data.len() + rand::random_range(1..=16), 0);
    assert!(
        encrypting
            .less_safe_encrypt(&mut data, iv(&[0; 16]))
            .is_err()
    );
}

/// XTS (IEEE 1619 §5.3.1, with §5.3.2's stealing) over a `RustCrypto` cipher.
fn xts_reference<C>(raw_key: &[u8], tweak: &[u8], data: &[u8]) -> Vec<u8>
where
    C: ::aes::cipher::BlockCipherEncrypt
        + ::aes::cipher::KeyInit
        + ::aes::cipher::BlockSizeUser<BlockSize = ::aes::cipher::consts::U16>,
{
    let (key1, key2) = raw_key.split_at(raw_key.len() >> 1);
    let encrypt = |key: &[u8], block: u128| {
        let mut block = block.to_le_bytes().into();
        C::new_from_slice(key).unwrap().encrypt_block(&mut block);
        u128::from_le_bytes(block.as_slice().try_into().unwrap())
    };
    let double = |t: u128| (t << 1) ^ if t >> 127 == 1 { 0x87 } else { 0 };
    let xex =
        |p: &[u8; 16], t: u128| (encrypt(key1, u128::from_le_bytes(*p) ^ t) ^ t).to_le_bytes();
    let mut t = encrypt(key2, u128::from_le_bytes(tweak.try_into().unwrap()));
    let (blocks, tail) = data.as_chunks::<16>();
    let whole = blocks.len() - usize::from(!tail.is_empty());
    let mut out = Vec::new();
    for block in &blocks[..whole] {
        out.extend(xex(block, t));
        t = double(t);
    }
    if !tail.is_empty() {
        let cc = xex(&blocks[whole], t);
        let mut pp = cc;
        pp[..tail.len()].copy_from_slice(tail);
        out.extend(xex(&pp, double(t)));
        out.extend(&cc[..tail.len()]);
    }
    out
}

/// XTS with SM4, Camellia and Twofish matches the reference on random
/// lengths and round-trips. XTS-SM4 matches OpenSSL's IEEE 1619 vector
/// (`evpciph_sm4.txt`), which GB/T 17964-2021's variant fails from the
/// second block.
#[test]
fn xts_other_ciphers() {
    type Reference = fn(&[u8], &[u8], &[u8]) -> Vec<u8>;
    let random = |len: usize| -> Vec<u8> { (0..len).map(|_| rand::random()).collect() };
    let ciphers: [(&'static Algorithm, Reference); 5] = [
        (&SM4_XTS, xts_reference::<::sm4::Sm4>),
        (&CAMELLIA_128_XTS, xts_reference::<::camellia::Camellia128>),
        (&CAMELLIA_256_XTS, xts_reference::<::camellia::Camellia256>),
        (&TWOFISH_128_XTS, xts_reference::<::twofish::Twofish>),
        (&TWOFISH_256_XTS, xts_reference::<::twofish::Twofish>),
    ];
    for (algorithm, reference) in ciphers {
        let (raw_key, tweak) = (random(algorithm.key_len()), random(16));
        let data = random(rand::random_range(16..1300));
        let mut sealed = data.clone();
        let context = EncryptingKey::xts(key(algorithm, &raw_key))
            .unwrap()
            .less_safe_encrypt(&mut sealed, iv(&tweak))
            .unwrap();
        assert_eq!(sealed, reference(&raw_key, &tweak, &data), "{algorithm:?}");
        let opened = DecryptingKey::xts(key(algorithm, &raw_key))
            .unwrap()
            .decrypt(&mut sealed, context)
            .unwrap();
        assert_eq!(opened, data, "{algorithm:?}");
    }

    let mut data = hex(concat!(
        "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51",
        "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17",
    ));
    EncryptingKey::xts(key(
        &SM4_XTS,
        &hex("2b7e151628aed2a6abf7158809cf4f3c000102030405060708090a0b0c0d0e0f"),
    ))
    .unwrap()
    .less_safe_encrypt(&mut data, iv(&hex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")))
    .unwrap();
    assert_eq!(
        data,
        hex(concat!(
            "e9538251c71d7b80bbe4483fef497bd1b3db1a3e60408c575d63ff7db39f8326",
            "0869f9e2585fec9f0b863bf8fd784b8627d16c0db6d2cfc7",
        ))
    );
}

/// A key from HKDF output is the key built from the same bytes.
#[test]
fn hkdf_keys_match_their_bytes() {
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, &rand::random::<[u8; 32]>()).extract(b"secret");
    let info: [u8; 8] = rand::random();
    for algorithm in [&AES_128, &AES_256, &AES_256_XTS] {
        let mut bytes = std::vec![0; algorithm.key_len()];
        prk.expand(&[&info], algorithm)
            .unwrap()
            .fill(&mut bytes)
            .unwrap();
        let derived = UnboundCipherKey::from(prk.expand(&[&info], algorithm).unwrap());
        let (derived, built) = if matches!(
            algorithm.id(),
            AlgorithmId::Aes128Xts | AlgorithmId::Aes256Xts
        ) {
            (
                EncryptingKey::xts(derived),
                EncryptingKey::xts(key(algorithm, &bytes)),
            )
        } else {
            (
                EncryptingKey::ctr(derived),
                EncryptingKey::ctr(key(algorithm, &bytes)),
            )
        };
        let tweak: [u8; 16] = rand::random();
        let (mut a, mut b) = ([7; 32], [7; 32]);
        derived
            .unwrap()
            .less_safe_encrypt(&mut a, iv(&tweak))
            .unwrap();
        built
            .unwrap()
            .less_safe_encrypt(&mut b, iv(&tweak))
            .unwrap();
        assert_eq!(a, b);
    }
}

/// `cbc_iso10126` agrees with `aws-lc-rs`'s: random padding is stripped
/// by its length byte alone, and a length byte of 0 or above 16 is refused.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[test]
fn cbc_iso10126_matches_aws_lc_rs() {
    use aws_lc_rs::cipher as theirs;
    let raw: [u8; 32] = rand::random();
    let iv_bytes: [u8; 16] = rand::random();
    let msg: Vec<u8> = (0..rand::random_range(0..80))
        .map(|_| rand::random())
        .collect();
    let pad = 16 - (msg.len() & 15);
    for last in [u8::try_from(pad).unwrap(), 0, rand::random_range(17..=255)] {
        let mut data = msg.clone();
        data.extend((1..pad).map(|_| rand::random::<u8>()));
        data.push(last);
        EncryptingKey::cbc(key(&AES_256, &raw))
            .unwrap()
            .less_safe_encrypt(&mut data, iv(&iv_bytes))
            .unwrap();
        let mut aws_data = data.clone();

        let ours = PaddedBlockDecryptingKey::cbc_iso10126(key(&AES_256, &raw))
            .unwrap()
            .decrypt(&mut data, DecryptionContext::Iv128(iv_bytes.into()))
            .map(|p| p.to_vec());
        let aws_key = theirs::UnboundCipherKey::new(&theirs::AES_256, &raw).unwrap();
        let aws = theirs::PaddedBlockDecryptingKey::cbc_iso10126(aws_key)
            .unwrap()
            .decrypt(
                &mut aws_data,
                theirs::DecryptionContext::Iv128(aws_lc_rs::iv::FixedLength::from(iv_bytes)),
            )
            .map(|p| p.to_vec());
        let (ours, aws) = (ours.ok(), aws.ok());
        assert_eq!(ours, aws, "length byte {last}");
        assert_eq!(ours, (usize::from(last) == pad).then(|| msg.clone()));
    }
}

/// Random pieces of `msg`, some empty.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn pieces(msg: &[u8]) -> Vec<&[u8]> {
    let mut rest = msg;
    let mut out = Vec::new();
    while !rest.is_empty() {
        let (piece, tail) = rest.split_at(rand::random_range(0..=rest.len().min(40)));
        out.push(piece);
        rest = tail;
    }
    out
}

/// `mode`'s streaming encryption key over AES-256.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn our_streaming(
    mode: OperatingMode,
    raw: &[u8; 32],
    iv_bytes: &[u8; 16],
) -> StreamingEncryptingKey {
    let (key, iv) = (key(&AES_256, raw), iv(iv_bytes));
    match mode {
        OperatingMode::CTR => StreamingEncryptingKey::less_safe_ctr(key, iv),
        OperatingMode::CFB128 => StreamingEncryptingKey::less_safe_cfb128(key, iv),
        OperatingMode::CFB8 => StreamingEncryptingKey::less_safe_cfb8(key, iv),
        OperatingMode::CFB1 => StreamingEncryptingKey::less_safe_cfb1(key, iv),
        OperatingMode::OFB => StreamingEncryptingKey::less_safe_ofb(key, iv),
        OperatingMode::CBC => StreamingEncryptingKey::less_safe_cbc_pkcs7(key, iv),
        _ => StreamingEncryptingKey::ecb_pkcs7(key),
    }
    .unwrap()
}

/// `aws-lc-rs`'s counterpart of [`our_streaming`].
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn aws_streaming(
    mode: OperatingMode,
    raw: &[u8; 32],
    iv_bytes: [u8; 16],
) -> aws_lc_rs::cipher::StreamingEncryptingKey {
    use aws_lc_rs::cipher as theirs;
    let key = theirs::UnboundCipherKey::new(&theirs::AES_256, raw).unwrap();
    let iv = theirs::EncryptionContext::Iv128(aws_lc_rs::iv::FixedLength::from(iv_bytes));
    match mode {
        OperatingMode::CTR => theirs::StreamingEncryptingKey::less_safe_ctr(key, iv),
        OperatingMode::CFB128 => theirs::StreamingEncryptingKey::less_safe_cfb128(key, iv),
        OperatingMode::CFB8 => theirs::StreamingEncryptingKey::less_safe_cfb8(key, iv),
        OperatingMode::CFB1 => theirs::StreamingEncryptingKey::less_safe_cfb1(key, iv),
        OperatingMode::OFB => theirs::StreamingEncryptingKey::less_safe_ofb(key, iv),
        OperatingMode::CBC => theirs::StreamingEncryptingKey::less_safe_cbc_pkcs7(key, iv),
        _ => theirs::StreamingEncryptingKey::ecb_pkcs7(key),
    }
    .unwrap()
}

/// Streaming in random pieces, in every mode, writes what `aws-lc-rs`
/// writes at each step and what one-shot encryption writes, and
/// `less_safe_update` with its tightest buffers decrypts it back; a ragged
/// CBC or ECB ciphertext fails at `finish`.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[test]
fn streaming_matches_aws_lc_rs() {
    for mode in [
        OperatingMode::CTR,
        OperatingMode::CFB128,
        OperatingMode::CFB8,
        OperatingMode::CFB1,
        OperatingMode::OFB,
        OperatingMode::CBC,
        OperatingMode::ECB,
    ] {
        let raw: [u8; 32] = rand::random();
        let iv_bytes: [u8; 16] = rand::random();
        let msg: Vec<u8> = (0..rand::random_range(0..200))
            .map(|_| rand::random())
            .collect();
        let msg_pieces = pieces(&msg);

        let mut ours = our_streaming(mode, &raw, &iv_bytes);
        let mut aws = aws_streaming(mode, &raw, iv_bytes);

        let mut ciphertext = Vec::new();
        for piece in &msg_pieces {
            let mut out = std::vec![0; piece.len() + 15];
            let mut aws_out = out.clone();
            assert!(ours.update(piece, &mut out[1..]).is_err());
            let written = ours.update(piece, &mut out).unwrap().written().to_vec();
            let aws_written = aws.update(piece, &mut aws_out).unwrap().written().to_vec();
            assert_eq!(written, aws_written, "{mode:?}");
            ciphertext.extend(written);
        }
        let (mut out, mut aws_out) = ([0; 16], [0; 16]);
        let (context, last) = ours.finish(&mut out).unwrap();
        let (_, aws_last) = aws.finish(&mut aws_out).unwrap();
        assert_eq!(last.written(), aws_last.written(), "{mode:?}");
        ciphertext.extend(last.written());
        if !matches!(mode, OperatingMode::CBC | OperatingMode::ECB) {
            let mut one_shot = msg.clone();
            key(&AES_256, &raw)
                .bind(mode)
                .unwrap()
                .encrypt(&mut one_shot, iv(&iv_bytes))
                .unwrap();
            assert_eq!(one_shot, ciphertext, "{mode:?}");
        }

        let decrypt = |ciphertext: &[u8], context| {
            let key = key(&AES_256, &raw);
            let mut key = match mode {
                OperatingMode::CTR => StreamingDecryptingKey::ctr(key, context),
                OperatingMode::CFB128 => StreamingDecryptingKey::cfb128(key, context),
                OperatingMode::CFB8 => StreamingDecryptingKey::cfb8(key, context),
                OperatingMode::CFB1 => StreamingDecryptingKey::cfb1(key, context),
                OperatingMode::OFB => StreamingDecryptingKey::ofb(key, context),
                OperatingMode::CBC => StreamingDecryptingKey::cbc_pkcs7(key, context),
                _ => StreamingDecryptingKey::ecb_pkcs7(key, context),
            }
            .unwrap();
            let (mut plaintext, mut generated) = (Vec::new(), 0usize);
            for piece in pieces(ciphertext) {
                let tight = piece.len() + ((generated + piece.len()).wrapping_neg() & 15);
                let mut out = std::vec![0; tight];
                let update = key.less_safe_update(piece, &mut out).unwrap();
                generated += update.written().len();
                plaintext.extend(update.written());
            }
            let mut out = [0; 16];
            key.finish(&mut out)
                .map(|last| [plaintext, last.written().to_vec()].concat())
        };
        let clone = |c: &DecryptionContext| match c {
            DecryptionContext::Iv128(iv) => {
                let bytes: &[u8; 16] = iv.as_ref();
                DecryptionContext::Iv128(FixedLength::from(bytes))
            }
            DecryptionContext::Iv64(iv) => {
                let bytes: &[u8; 8] = iv.as_ref();
                DecryptionContext::Iv64(FixedLength::from(bytes))
            }
            DecryptionContext::None => DecryptionContext::None,
        };
        assert_eq!(
            decrypt(&ciphertext, clone(&context)).unwrap(),
            msg,
            "{mode:?}"
        );
        if matches!(mode, OperatingMode::CBC | OperatingMode::ECB) {
            assert!(decrypt(&ciphertext[1..], context).is_err());
        }
    }
}

/// Camellia and Twofish stream in random pieces as one-shot encryption
/// writes, and decrypt back, in CFB128 (OpenPGP's mode) and CBC; neither
/// binds to XTS.
#[test]
fn legacy_ciphers_stream() {
    for algorithm in [&CAMELLIA_128, &CAMELLIA_256, &TWOFISH_128, &TWOFISH_256] {
        let raw: Vec<u8> = (0..algorithm.key_len()).map(|_| rand::random()).collect();
        let iv_bytes: [u8; 16] = rand::random();
        let msg: Vec<u8> = (0..rand::random_range(1..200))
            .map(|_| rand::random())
            .collect();
        assert!(EncryptingKey::xts(key(algorithm, &raw)).is_err());

        let mut one_shot = msg.clone();
        let encrypting = EncryptingKey::cfb128(key(algorithm, &raw)).unwrap();
        encrypting
            .less_safe_encrypt(&mut one_shot, iv(&iv_bytes))
            .unwrap();
        assert_ne!(one_shot, msg);

        let mut streaming =
            StreamingEncryptingKey::less_safe_cfb128(key(algorithm, &raw), iv(&iv_bytes)).unwrap();
        let mut ciphertext = Vec::new();
        let mut rest = msg.as_slice();
        while !rest.is_empty() {
            let (piece, tail) = rest.split_at(rand::random_range(0..=rest.len().min(40)));
            let mut out = std::vec![0; piece.len() + 15];
            ciphertext.extend(streaming.update(piece, &mut out).unwrap().written());
            rest = tail;
        }
        let mut out = [0; 16];
        let (context, last) = streaming.finish(&mut out).unwrap();
        ciphertext.extend(last.written());
        assert_eq!(ciphertext, one_shot, "{algorithm:?}");

        let decrypting = DecryptingKey::cfb128(key(algorithm, &raw)).unwrap();
        assert_eq!(decrypting.decrypt(&mut ciphertext, context).unwrap(), msg);

        let mut padded = msg.clone();
        let encrypting = PaddedBlockEncryptingKey::cbc_pkcs7(key(algorithm, &raw)).unwrap();
        let context = encrypting.encrypt(&mut padded).unwrap();
        let decrypting = PaddedBlockDecryptingKey::cbc_pkcs7(key(algorithm, &raw)).unwrap();
        assert_eq!(decrypting.decrypt(&mut padded, context).unwrap(), msg);
    }
}

/// NIST ACVP's 3DES ECB, CBC, CFB64, CFB8, CFB1, OFB and CTR: every
/// byte-aligned AFT case. `K1 || K2 || K1` runs as 2TDEA; most cases use
/// SP 800-20's weak keys, which `new` refuses (checked here), so they run
/// on an unchecked key.
#[test]
fn acvp_tdes() {
    for (dir, mode) in [
        ("ACVP-TDES-ECB-1.0", OperatingMode::ECB),
        ("ACVP-TDES-CBC-1.0", OperatingMode::CBC),
        ("ACVP-TDES-CFB64-1.0", OperatingMode::CFB64),
        ("ACVP-TDES-CFB8-1.0", OperatingMode::CFB8),
        ("ACVP-TDES-CFB1-1.0", OperatingMode::CFB1),
        ("ACVP-TDES-OFB-1.0", OperatingMode::OFB),
        ("ACVP-TDES-CTR-1.0", OperatingMode::CTR),
    ] {
        let set = Acvp::load(dir);
        let mut checked = 0;
        for case in set.cases() {
            let (group, test, result) = (case.group, case.test, case.expected);
            let field = |v: &serde_json::Value, name: &str| v[name].as_str().map(hex);
            if group["testType"] != "AFT" || test["payloadLen"].as_u64().is_some_and(|b| b & 7 != 0)
            {
                continue;
            }
            let keys = [
                field(test, "key1"),
                field(test, "key2"),
                field(test, "key3"),
            ]
            .map(|k| <[u8; 8]>::try_from(k.unwrap()).unwrap());
            let unbound = if keys[0] == keys[2] {
                UnboundCipherKey::new(&DES_EDE_FOR_LEGACY_USE_ONLY, &keys[..2].concat())
            } else {
                UnboundCipherKey::new(&DES_EDE3_FOR_LEGACY_USE_ONLY, &keys.concat())
            };
            let unbound = unbound.unwrap_or_else(|_| {
                let weak = keys.iter().any(|k| Des::new(k).is_none());
                assert!(
                    weak,
                    "{dir} tcId {}: refused a key with no weak Ki",
                    test["tcId"]
                );
                UnboundCipherKey {
                    algorithm: &DES_EDE3_FOR_LEGACY_USE_ONLY,
                    key: Key::TripleDes(TripleDes::unchecked(keys)),
                }
            });
            let context =
                field(test, "iv").map_or(EncryptionContext::None, |v| iv_context(&v).unwrap());
            let (mut data, expected) = if group["direction"] == "encrypt" {
                let mut pt = field(test, "pt").unwrap();
                let key = encrypting(mode, unbound);
                key.less_safe_encrypt(&mut pt, context).unwrap();
                (pt, field(result, "ct").unwrap())
            } else {
                let mut ct = field(test, "ct").unwrap();
                decrypting(mode, unbound)
                    .decrypt(&mut ct, context.into())
                    .unwrap();
                (ct, field(result, "pt").unwrap())
            };
            assert_eq!(data, expected, "{dir} tcId {}", test["tcId"]);
            data.clear();
            checked += 1;
        }
        // Most CFB1 cases are a few bits long; ours take whole bytes.
        let enough = if mode == OperatingMode::CFB1 { 2 } else { 50 };
        assert!(checked >= enough, "{dir}: only {checked} cases checked");
    }
}

fn encrypting(mode: OperatingMode, key: UnboundCipherKey) -> EncryptingKey {
    match mode {
        OperatingMode::ECB => EncryptingKey::ecb(key),
        OperatingMode::CBC => EncryptingKey::cbc(key),
        OperatingMode::CFB64 => EncryptingKey::cfb64(key),
        OperatingMode::CFB8 => EncryptingKey::cfb8(key),
        OperatingMode::CFB1 => EncryptingKey::cfb1(key),
        OperatingMode::OFB => EncryptingKey::ofb(key),
        _ => EncryptingKey::ctr(key),
    }
    .unwrap()
}

fn decrypting(mode: OperatingMode, key: UnboundCipherKey) -> DecryptingKey {
    match mode {
        OperatingMode::ECB => DecryptingKey::ecb(key),
        OperatingMode::CBC => DecryptingKey::cbc(key),
        OperatingMode::CFB64 => DecryptingKey::cfb64(key),
        OperatingMode::CFB8 => DecryptingKey::cfb8(key),
        OperatingMode::CFB1 => DecryptingKey::cfb1(key),
        OperatingMode::OFB => DecryptingKey::ofb(key),
        _ => DecryptingKey::ctr(key),
    }
    .unwrap()
}

/// The 64-bit ciphers round-trip in every mode with random 8-byte IVs,
/// pad to 8-byte blocks, and refuse CFB128, XTS, 16-byte IVs and streaming.
#[test]
fn ciphers_64_bit() {
    for algorithm in [
        &DES_FOR_LEGACY_USE_ONLY,
        &DES_EDE_FOR_LEGACY_USE_ONLY,
        &DES_EDE3_FOR_LEGACY_USE_ONLY,
        &CAST5_128_FOR_LEGACY_USE_ONLY,
        &IDEA_128_FOR_LEGACY_USE_ONLY,
        &BLOWFISH_128_FOR_LEGACY_USE_ONLY,
    ] {
        let raw: Vec<u8> = (0..algorithm.key_len()).map(|_| rand::random()).collect();
        let msg: Vec<u8> = (0..rand::random_range(1..10) * 8)
            .map(|_| rand::random())
            .collect();
        assert_eq!(algorithm.block_len(), 8);
        for mode in [
            OperatingMode::ECB,
            OperatingMode::CBC,
            OperatingMode::CFB64,
            OperatingMode::CFB8,
            OperatingMode::CFB1,
            OperatingMode::OFB,
            OperatingMode::CTR,
        ] {
            let mut data = msg.clone();
            let context = encrypting(mode, key(algorithm, &raw))
                .encrypt(&mut data)
                .unwrap();
            assert!(matches!(
                (mode, &context),
                (OperatingMode::ECB, DecryptionContext::None) | (_, DecryptionContext::Iv64(_))
            ));
            assert_ne!(data, msg, "{algorithm:?} {mode:?}");
            let plain = decrypting(mode, key(algorithm, &raw))
                .decrypt(&mut data, context)
                .unwrap();
            assert_eq!(plain, msg, "{algorithm:?} {mode:?}");
        }
        assert!(EncryptingKey::cfb128(key(algorithm, &raw)).is_err());
        assert!(EncryptingKey::xts(key(algorithm, &raw)).is_err());
        assert!(EncryptingKey::cfb64(key(&AES_128, &[0; 16])).is_err());
        let cbc = EncryptingKey::cbc(key(algorithm, &raw)).unwrap();
        assert!(
            cbc.less_safe_encrypt(&mut msg.clone(), iv(&[0; 16]))
                .is_err()
        );
        assert!(StreamingEncryptingKey::cbc_pkcs7(key(algorithm, &raw)).is_err());

        let tail = &msg[..rand::random_range(0..msg.len())];
        let pad = 8 - (tail.len() & 7);
        let padded_msg: Vec<u8> = tail
            .iter()
            .copied()
            .chain(core::iter::repeat_n(u8::try_from(pad).unwrap(), pad))
            .collect();
        let iv_bytes: [u8; 8] = rand::random();
        let (mut ours, mut expected) = (tail.to_vec(), padded_msg);
        let padded = PaddedBlockEncryptingKey::cbc_pkcs7(key(algorithm, &raw)).unwrap();
        let context = padded
            .less_safe_encrypt(&mut ours, iv_context(&iv_bytes).unwrap())
            .unwrap();
        cbc.less_safe_encrypt(&mut expected, iv_context(&iv_bytes).unwrap())
            .unwrap();
        assert_eq!(ours, expected, "{algorithm:?}, {} bytes", tail.len());
        let unpadding = PaddedBlockDecryptingKey::cbc_pkcs7(key(algorithm, &raw)).unwrap();
        assert_eq!(unpadding.decrypt(&mut ours, context).unwrap(), tail);
    }
}
