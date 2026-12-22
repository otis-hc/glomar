use super::*;
use crate::agreement::{ECDH_GC256B, ECDH_GC512A, ECDH_GC512C, PrivateKey, UnparsedPublicKey};
use crate::test_vectors::{hex, hex_array};
use crate::{aead, cipher, cmac};
use std::vec::Vec;

fn random(len: usize) -> Vec<u8> {
    (0..len).map(|_| rand::random()).collect()
}

fn ecb(algorithm: &'static cipher::Algorithm, key: &[u8], blocks: &[u8]) -> Vec<u8> {
    let key = cipher::UnboundCipherKey::new(algorithm, key).unwrap();
    let mut data = blocks.to_vec();
    cipher::EncryptingKey::ecb(key)
        .unwrap()
        .encrypt(&mut data)
        .unwrap();
    data
}

/// GOST R 34.13-2015 Appendix A: ECB, CTR and the MAC, through the public
/// API.
#[test]
fn gost_r_34_13() {
    let kuznyechik = "8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef";
    let magma = "ffeeddccbbaa99887766554433221100f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff";
    let long = "1122334455667700ffeeddccbbaa998800112233445566778899aabbcceeff0a\
                112233445566778899aabbcceeff0a002233445566778899aabbcceeff0a0011";
    let short = "92def06b3c130a59db54c704f8189d204a98fb2e67a8024c8912409b17b57e41";
    for (algorithm, mac, key, plaintext, ecb_out, iv, ctr_out, tag) in [
        (
            &cipher::KUZNYECHIK,
            cmac::KUZNYECHIK,
            kuznyechik,
            long,
            "7f679d90bebc24305a468d42b9d4edcdb429912c6e0032f9285452d76718d08b\
             f0ca33549d247ceef3f5a5313bd4b157d0b09ccde830b9eb3a02c4c5aa8ada98",
            cipher::EncryptionContext::Iv128(hex_array("1234567890abcef00000000000000000").into()),
            "f195d8bec10ed1dbd57b5fa240bda1b885eee733f6a13e5df33ce4b33c45dee4\
             a5eae88be6356ed3d5e877f13564a3a5cb91fab1f20cbab6d1c6d15820bdba73",
            "336f4d296059fbe3",
        ),
        (
            &cipher::MAGMA,
            cmac::MAGMA,
            magma,
            short,
            "2b073f0494f372a0de70e715d3556e4811d8d9e9eacfbc1e7c68260996c67efb",
            cipher::EncryptionContext::Iv64(hex_array("1234567800000000").into()),
            "4e98110c97b7b93c3e250d93d6e85d69136d868807b2dbef568eb680ab52a12d",
            "154e7210",
        ),
    ] {
        let (key, plaintext) = (hex(key), hex(plaintext));
        assert_eq!(ecb(algorithm, &key, &plaintext), hex(ecb_out));
        let mut data = plaintext.clone();
        cipher::EncryptingKey::ctr(cipher::UnboundCipherKey::new(algorithm, &key).unwrap())
            .unwrap()
            .less_safe_encrypt(&mut data, iv)
            .unwrap();
        assert_eq!(data, hex(ctr_out));
        let key = cmac::Key::new(mac, &key).unwrap();
        let computed = cmac::sign(&key, &plaintext).unwrap();
        assert!(computed.as_ref().starts_with(&hex(tag)));
    }
}

/// RFC 7836 Appendix B, examples 7 and 8.
#[test]
fn vko() {
    let ukm = hex("1d80603c8544c727");
    let (a, public_a) = (
        "c990ecd972fce84ec4db022778f50fcac726f46708384b8d458304962d7147f8c2db41cef22c90b102f2968404f9b9be6d47c79692d81826b32b8daca43cb667",
        "aab0eda4abff21208d18799fb9a8556654ba783070eba10cb9abb253ec56dcf5d3ccba6192e464e6e5bcb6dea137792f2431f6c897eb1b3c0cc14327b1adc0a7914613a3074e363aedb204d38d3563971bd8758e878c9db11403721b48002d38461f92472d40ea92f9958c0ffa4c93756401b97f89fdbe0b5e46e4a4631cdb5a",
    );
    let (b, public_b) = (
        "48c859f7b6f11585887cc05ec6ef1390cfea739b1a18c0d4662293ef63b79e3b8014070b44918590b4b996acfea4edfbbbcccc8c06edd8bf5bda92a51392d0db",
        "192fe183b9713a077253c72c8735de2ea42a3dbc66ea317838b65fa32523cd5efca974eda7c863f4954d1147f1f2b25c395fce1c129175e876d132e94ed5a65104883b414c9b592ec4dc84826f07d0b6d9006dda176ce48c391e3f97d102e03bb598bf132a228a45f7201aba08fc524a2d77e43a362ab022ad4028f75bde3b79",
    );
    for (key, public, peer) in [(a, public_a, public_b), (b, public_b, public_a)] {
        let key = PrivateKey::from_private_key(&ECDH_GC512A, &hex(key)).unwrap();
        assert_eq!(key.compute_public_key().unwrap().as_ref(), hex(public));
        let peer = UnparsedPublicKey::new(&ECDH_GC512A, hex(peer));
        let (mut short, mut long) = ([0; 32], [0; 64]);
        vko_256(&key, &peer, &ukm, &mut short).unwrap();
        vko_512(&key, &peer, &ukm, &mut long).unwrap();
        assert_eq!(
            short,
            hex_array("c9a9a77320e2cc559ed72dce6f47e2192ccea95fa648670582c054c0ef36c221")
        );
        assert_eq!(
            long,
            hex_array(
                "79f002a96940ce7bde3259a52e015297adaad84597a0d205b50e3e1719f97bfa7ee1d2661fa9979a5aa235b558a7e6d9f88f982dd63fc35a8ec0dd5e242d3bdf"
            )
        );
        for bad in [&[0; 8][..], &[], &[1; 33]] {
            assert!(vko_256(&key, &peer, bad, &mut short).is_err());
        }
        let narrow = PrivateKey::generate(&ECDH_GC256B).unwrap();
        let own = UnparsedPublicKey::new(&ECDH_GC256B, narrow.compute_public_key().unwrap());
        assert!(vko_256(&narrow, &peer, &ukm, &mut short).is_err());
        assert!(vko_256(&narrow, &own, &ukm, &mut short).is_ok());
        assert!(vko_512(&narrow, &own, &ukm, &mut long).is_err());
    }
}

/// RFC 9189 Appendix A.1.3: the premaster secret under KEG's keys, with
/// Magma and the 256-bit curve and with Kuznyechik and the 512-bit one.
#[test]
fn keg_and_kexp15() {
    let secret = hex("a5576ce7924a24f58113808dbd9ef856f5bdc3b183ce5dadca36a53aa077651d");
    let hash = hex_array("c3ef0428d4b7a1f4c5025f2e65dd2b2ea583aeefdb67c7f4214a6a298e99e325");
    for (cipher, curve, ephemeral, peer, keys, iv, expected) in [
        (
            BlockCipher::Magma,
            &ECDH_GC256B,
            "1e6c5ea2e8c906b7b809072cff931447787fce3cf7a6e46ce13d3782747cc7a5",
            "6781bfe0608c1466739bc4d510bffa820207263b2994fb9dfc5b652ea7d43165b8a553b5773e36d46cc266c2ffb470825027e726786fa6c47f915ddc71ccf837",
            "2d8ba8c84cb232ff41f10c3ad924134223254f71e5696d3d29c3e4c9daa6b293849eb6340bffae6928a3c3e4ff92eccb1e8f0cf7a188368e6b748e52ea378b0c",
            "214a6a29",
            "d7f0f0422367867b25fa4233a954f58bde92e9c9bbfb8816c99f15e6398722a0b2b7bfe8493e9a5c",
        ),
        (
            BlockCipher::Kuznyechik,
            &ECDH_GC512C,
            "31486e5af98ca42292689d8417ea267e4b2f87ebf7fcb020e192301dd0a03adcfab15b17e36e82bcaa3645a2dc297e6b63dca2a78f4118ad95d66db611cd0a15",
            "3a83eb1df1b839fde4d25bb352272dc210337e7c0d9f234e9b3c7067b206977a24973e13c3f69fcd47f48b280aa3e69280f53f9b666365c672d99a47da8945f1eaf4117a58be6ab1eb67d5b3e3e178bde62b611da0a70141cb1c5e6ae6dff299f213043bb5dddfb1042c3a7f72957cfc0bb30ab29f05a1604e2d50365be905f3",
            "7dac56e48a4dc170faa8fcbae20db845450cccc4c6328bdc8d01157cefa2a5f11f1cbad8866166f01ffaab0152e24bf4609d5f46a5c899c787900d08b9fcad24",
            "214a6a298e99e325",
            "250d1b67a270ab04d3f65418e1d380b4cb945f0a3dca51500cf3a1bef37f76c07341a9839ccf6cba7189da61eb67176c",
        ),
    ] {
        let ephemeral = PrivateKey::from_private_key(curve, &hex(ephemeral)).unwrap();
        let peer = UnparsedPublicKey::new(curve, hex(peer));
        let mut derived = [0; 64];
        keg(&ephemeral, &peer, &hash, &mut derived).unwrap();
        assert_eq!(derived, hex_array(keys));

        let iv = hex(iv);
        let mut wrapped = [0; 48];
        let wrapped = kexp15(cipher, &derived, &iv, &secret, &mut wrapped).unwrap();
        assert_eq!(wrapped, hex(expected));
        let mut out = [0; 32];
        assert_eq!(
            kimp15(cipher, &derived, &iv, wrapped, &mut out).unwrap(),
            secret
        );
        let at = rand::random_range(0..wrapped.len());
        wrapped[at] ^= 1 << rand::random_range(0..8);
        assert!(kimp15(cipher, &derived, &iv, wrapped, &mut out).is_err());
        assert_eq!(out, [0; 32]);

        // Lengths that leave the tag across two blocks.
        for len in 1..40 {
            let secret = random(len);
            let (mut wrapped, mut out) = (random(64), random(64));
            let wrapped = kexp15(cipher, &derived, &iv, &secret, &mut wrapped).unwrap();
            assert_eq!(wrapped.len(), len + cipher.block_len());
            assert_eq!(
                kimp15(cipher, &derived, &iv, wrapped, &mut out).unwrap(),
                secret
            );
        }
        assert!(kexp15(cipher, &derived, &iv[1..], &secret, &mut out).is_err());
        assert!(kexp15(cipher, &derived, &iv, &[], &mut out).is_err());
        assert!(kexp15(cipher, &derived, &iv, &secret, &mut out).is_err());
        assert!(
            kimp15(
                cipher,
                &derived,
                &iv,
                &secret[..cipher.block_len()],
                &mut out
            )
            .is_err()
        );
    }
}

/// R 1323565.1.017-2018 A.1: Kuznyechik with sections of two blocks.
#[test]
fn ctr_acpkm() {
    let key = hex_array("8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef");
    let mut data = hex(
        "1122334455667700ffeeddccbbaa998800112233445566778899aabbcceeff0a\
         112233445566778899aabbcceeff0a002233445566778899aabbcceeff0a0011\
         33445566778899aabbcceeff0a001122445566778899aabbcceeff0a00112233\
         5566778899aabbcceeff0a0011223344",
    );
    CtrAcpkm::new(BlockCipher::Kuznyechik, &key, &hex("1234567890abcef0"), 32)
        .unwrap()
        .apply(&mut data)
        .unwrap();
    assert_eq!(
        data,
        hex(
            "f195d8bec10ed1dbd57b5fa240bda1b885eee733f6a13e5df33ce4b33c45dee4\
             4bceeb8f646f4c55001706275e85e800587c4df568d094393e4834afd0805046\
             cf30f57686aeece11cfc6c316b8a896edffd07ec813636460c4f3b743423163e\
             6409a9c282fac8d469d221e7fbd6de5d",
        )
    );
}

/// Random messages in random pieces, against RFC 8645 §6.2.2 written out
/// over ECB.
#[test]
fn ctr_acpkm_matches_its_definition() {
    for (id, algorithm) in [
        (BlockCipher::Kuznyechik, &cipher::KUZNYECHIK),
        (BlockCipher::Magma, &cipher::MAGMA),
    ] {
        let block = id.block_len();
        for _ in 0..8 {
            let (mut key, iv) = (random(32), random(block >> 1));
            let section = block * rand::random_range(1..80);
            let message = random(rand::random_range(0..4000));
            let mut stream = CtrAcpkm::new(id, key[..].try_into().unwrap(), &iv, section).unwrap();
            let mut actual = message.clone();
            let mut rest = &mut actual[..];
            while !rest.is_empty() {
                let cut = rand::random_range(1..=rest.len().min(500));
                let (piece, tail) = rest.split_at_mut(cut);
                stream.apply(piece).unwrap();
                rest = tail;
            }

            let mut expected = Vec::new();
            for (i, chunk) in message.chunks(block).enumerate() {
                if i > 0 && (i * block).is_multiple_of(section) {
                    key = ecb(algorithm, &key, &(0x80..0xa0).collect::<Vec<u8>>());
                }
                let index = u64::try_from(i).unwrap().to_be_bytes();
                let counter = [&iv[..], &index[8 - (block >> 1)..]].concat();
                let keystream = ecb(algorithm, &key, &counter);
                expected.extend(chunk.iter().zip(keystream).map(|(a, b)| a ^ b));
            }
            assert_eq!(actual, expected, "{id:?}, sections of {section}");
        }
        let new = |iv: &[u8], section| CtrAcpkm::new(id, &[0; 32], iv, section);
        assert!(new(&[0; 16][..(block >> 1) - 1], block).is_err());
        assert!(new(&[0; 16][..block >> 1], 0).is_err());
        assert!(new(&[0; 16][..block >> 1], block + 1).is_err());
    }
}

/// The `CertificateVerify` record of RFC 9367 Appendix A.1: the key tree,
/// the nonce and `KUZNYECHIK_MGM` as TLS 1.3 combines them.
#[test]
fn tls13_record() {
    let root = hex_array("e13764b54b9e1b47d43398d6d216df24c289a396ab6c5b524bbb9c06f39fef01");
    let sequence = 2;
    let mut tree = TlsTree::new(TlsTreeParameters::KUZNYECHIK_MGM_S, &root);
    let key = aead::UnboundKey::new(&aead::KUZNYECHIK_MGM, tree.key(sequence).unwrap()).unwrap();
    let iv = u128::from_be_bytes(hex_array("6969ffaaa4525281eebbeb4cbd0b640e"));
    let nonce = (iv ^ u128::from(sequence)).to_be_bytes();
    let mut record = hex(
        "0f000044070a0040a0aa13915c5b80c602e2fd85804f992c771597ad37857ad6bc2a9d7bc5febec37c7294baa23cf69d03e4710bd70813fdac596bc158e756bd371c442e9522de8716",
    );
    let mut expected = hex(
        "170303005952631d5bfdf48254bdfb5f9e02a6a5270163bce1e0d818e8d74176535c6cdd252de065ae77984a65adba036d59cf45b9a0047babccd0b28044d34bcfd09e6e4627044b26fe5ca734fcb08607146f41a871c3f95384b48adabc",
    );
    let body = expected.split_off(5);
    aead::LessSafeKey::new(key)
        .seal_in_place_append_tag(
            aead::Nonce::try_assume_unique_for_key(&nonce).unwrap(),
            aead::Aad::from(expected),
            &mut record,
        )
        .unwrap();
    assert_eq!(record, body);
}
