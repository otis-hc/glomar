use super::*;
use crate::test_vectors::hex;
use std::vec::Vec;

fn random(len: usize) -> Vec<u8> {
    (0..len).map(|_| rand::random()).collect()
}

fn algorithms() -> [&'static Algorithm; 3] {
    [
        &AES_128_CBC_HMAC_SHA_256,
        &AES_192_CBC_HMAC_SHA_384,
        &AES_256_CBC_HMAC_SHA_512,
    ]
}

/// `RustCrypto`'s AES-CBC over `data`, already padded, then its HMAC over
/// `A || IV || E || AL`, cut to the tag.
fn oracle(alg: &Algorithm, key: &[u8], iv: &[u8], aad: &[u8], data: &[u8]) -> Vec<u8> {
    use ::aes::cipher::{Array, BlockModeEncrypt, KeyIvInit};
    fn cbc<C>(key: &[u8], iv: &[u8], data: &mut [u8])
    where
        C: ::aes::cipher::BlockCipherEncrypt
            + ::aes::cipher::KeyInit
            + ::aes::cipher::BlockSizeUser<BlockSize = ::aes::cipher::consts::U16>,
    {
        ::cbc::Encryptor::<C>::new_from_slices(key, iv)
            .unwrap()
            .encrypt_blocks(Array::slice_as_chunks_mut(data).0);
    }
    fn mac<M: ::hmac::Mac + ::hmac::KeyInit>(key: &[u8], input: &[u8]) -> Vec<u8> {
        let mut mac = <M as ::hmac::KeyInit>::new_from_slice(key).unwrap();
        mac.update(input);
        mac.finalize().into_bytes().to_vec()
    }
    let (mac_key, enc_key) = key.split_at(alg.tag_len());
    let mut e = data.to_vec();
    match alg.tag_len() {
        16 => cbc::<::aes::Aes128>(enc_key, iv, &mut e),
        24 => cbc::<::aes::Aes192>(enc_key, iv, &mut e),
        _ => cbc::<::aes::Aes256>(enc_key, iv, &mut e),
    }
    let al = (u64::try_from(aad.len()).unwrap() * 8).to_be_bytes();
    let input = [aad, iv, &e, &al].concat();
    let tag = match alg.tag_len() {
        16 => mac::<::hmac::SimpleHmac<::sha2::Sha256>>(mac_key, &input),
        24 => mac::<::hmac::SimpleHmac<::sha2::Sha384>>(mac_key, &input),
        _ => mac::<::hmac::SimpleHmac<::sha2::Sha512>>(mac_key, &input),
    };
    [&e, &tag[..alg.tag_len()]].concat()
}

/// RFC 5652 §6.3 padding.
fn pad(msg: &[u8]) -> Vec<u8> {
    let n = 16 - (msg.len() & 15);
    [msg, &std::vec![u8::try_from(n).unwrap(); n]].concat()
}

/// RFC 7518 Appendix B: each algorithm seals to `E || T` and opens it; a
/// flipped bit anywhere fails and zeroes all but the tag.
#[test]
fn rfc7518_vectors() {
    let p = hex(concat!(
        "41206369706865722073797374656d206d757374206e6f742062652072657175",
        "6972656420746f206265207365637265742c20616e64206974206d7573742062",
        "652061626c6520746f2066616c6c20696e746f207468652068616e6473206f66",
        "2074686520656e656d7920776974686f757420696e636f6e76656e69656e6365",
    ));
    let iv = hex("1af38c2dc2b96ffdd86694092341bc04");
    let a = b"The second principle of Auguste Kerckhoffs";
    let expected = [
        concat!(
            "c80edfa32ddf39d5ef00c0b468834279a2e46a1b8049f792f76bfe54b903a9c9",
            "a94ac9b47ad2655c5f10f9aef71427e2fc6f9b3f399a221489f16362c7032336",
            "09d45ac69864e3321cf82935ac4096c86e133314c54019e8ca7980dfa4b9cf1b",
            "384c486f3a54c51078158ee5d79de59fbd34d848b3d69550a67646344427ade5",
            "4b8851ffb598f7f80074b9473c82e2db",
            "652c3fa36b0a7c5b3219fab3a30bc1c4",
        ),
        concat!(
            "ea65da6b59e61edb419be62d19712ae5d303eeb50052d0dfd6697f77224c8edb",
            "000d279bdc14c1072654bd30944230c657bed4ca0c9f4a8466f22b226d174621",
            "4bf8cfc2400add9f5126e479663fc90b3bed787a2f0ffcbf3904be2a641d5c21",
            "05bfe591bae23b1d7449e532eef60a9ac8bb6c6b01d35d49787bcd57ef484927",
            "f280adc91ac0c4e79c7b11efc60054e3",
            "8490ac0e58949bfe51875d733f93ac2075168039ccc733d7",
        ),
        concat!(
            "4affaaadb78c31c5da4b1b590d10ffbd3dd8d5d302423526912da037ecbcc7bd",
            "822c301dd67c373bccb584ad3e9279c2e6d12a1374b77f077553df829410446b",
            "36ebd97066296ae6427ea75c2e0846a11a09ccf5370dc80bfecbad28c73f09b3",
            "a3b75e662a2594410ae496b2e2e6609e31e6e02cc837f053d21f37ff4f51950b",
            "be2638d09dd7a4930930806d0703b1f6",
            "4dd3b4c088a7f45c216839645b2012bf2e6269a8c56a816dbc1b267761955bc5",
        ),
    ];
    for (alg, expected) in algorithms().into_iter().zip(expected) {
        let key_bytes: Vec<u8> = (0..=u8::MAX).take(alg.key_len()).collect();
        let key = Key::new(alg, &key_bytes).unwrap();
        let mut sealed = p.clone();
        key.seal_with_iv(iv.as_slice().try_into().unwrap(), a, &mut sealed)
            .unwrap();
        assert_eq!(sealed, hex(expected), "{alg:?}");

        let mut opened = sealed.clone();
        assert_eq!(
            key.open_in_place(&iv, Aad::from(a), &mut opened).unwrap(),
            p
        );

        let bit = rand::random_range(0..sealed.len() * 8);
        sealed[bit >> 3] ^= 1 << (bit & 7);
        let body = sealed.len() - alg.tag_len();
        assert!(key.open_in_place(&iv, Aad::from(a), &mut sealed).is_err());
        assert!(sealed[..body].iter().all(|&b| b == 0));
    }
}

/// Random messages, from empty to past a few blocks and on block
/// boundaries, agree with `RustCrypto` under the IV the key drew, and open.
/// Truncated, extended or wrong-IV inputs fail.
#[test]
fn matches_rustcrypto() {
    for alg in algorithms() {
        for _ in 0..16 {
            let key_bytes = random(alg.key_len());
            let key = Key::new(alg, &key_bytes).unwrap();
            let (aad, msg) = (
                random(rand::random_range(0..40)),
                random(rand::random_range(0..80)),
            );
            let mut sealed = msg.clone();
            let iv = key
                .seal_in_place_append_tag(Aad::from(&aad), &mut sealed)
                .unwrap();
            let expected = oracle(alg, &key_bytes, &iv, &aad, &pad(&msg));
            assert_eq!(sealed, expected, "{alg:?}");

            let mut opened = sealed.clone();
            let opened = key
                .open_in_place(&iv, Aad::from(&aad), &mut opened)
                .unwrap();
            assert_eq!(opened, msg);

            let mut short = sealed[..sealed.len() - 1].to_vec();
            assert!(key.open_in_place(&iv, Aad::from(&aad), &mut short).is_err());
            let mut long = [&sealed[..], &[0]].concat();
            assert!(key.open_in_place(&iv, Aad::from(&aad), &mut long).is_err());
            let other = random(IV_LEN);
            let mut moved = sealed.clone();
            assert!(
                key.open_in_place(&other, Aad::from(&aad), &mut moved)
                    .is_err()
            );
        }
    }
}

/// A sealer with the key can authenticate bad padding; the opener still
/// refuses it, zeroed.
#[test]
fn bad_padding_under_a_valid_tag_fails() {
    for alg in algorithms() {
        let (key_bytes, iv) = (random(alg.key_len()), random(IV_LEN));
        let mut data = random(16 * rand::random_range(1..4));
        *data.last_mut().unwrap() = rand::random_range(17..=255);
        let mut sealed = oracle(alg, &key_bytes, &iv, b"", &data);
        let key = Key::new(alg, &key_bytes).unwrap();
        assert!(key.open_in_place(&iv, Aad::empty(), &mut sealed).is_err());
        assert!(sealed[..data.len()].iter().all(|&b| b == 0));
    }
}
