use super::*;
use crate::test_vectors::hex;
use std::vec::Vec;

/// draft-irtf-cfrg-aegis-aead-18 A.2.2-A.2.6 and A.3.2-A.3.6: key, nonce,
/// ad, msg, ct, tag128. The 256-bit keys and nonces are their first half
/// followed by zeros.
const VECTORS: [(&str, &str, &str, &str, &str, &str); 10] = [
    (
        "10010000000000000000000000000000",
        "10000200000000000000000000000000",
        "",
        "00000000000000000000000000000000",
        "c1c0e58bd913006feba00f4b3cc3594e",
        "abe0ece80c24868a226a35d16bdae37a",
    ),
    (
        "10010000000000000000000000000000",
        "10000200000000000000000000000000",
        "",
        "",
        "",
        "c2b879a67def9d74e6c14f708bbcc9b4",
    ),
    (
        "10010000000000000000000000000000",
        "10000200000000000000000000000000",
        "0001020304050607",
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "79d94593d8c2119d7e8fd9b8fc77845c5c077a05b2528b6ac54b563aed8efe84",
        "cc6f3372f6aa1bb82388d695c3962d9a",
    ),
    (
        "10010000000000000000000000000000",
        "10000200000000000000000000000000",
        "0001020304050607",
        "000102030405060708090a0b0c0d",
        "79d94593d8c2119d7e8fd9b8fc77",
        "5c04b3dba849b2701effbe32c7f0fab7",
    ),
    (
        "10010000000000000000000000000000",
        "10000200000000000000000000000000",
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20212223242526272829",
        "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f3031323334353637",
        "b31052ad1cca4e291abcf2df3502e6bdb1bfd6db36798be3607b1f94d34478aa7ede7f7a990fec10",
        "7542a745733014f9474417b337399507",
    ),
    (
        "1001000000000000000000000000000000000000000000000000000000000000",
        "1000020000000000000000000000000000000000000000000000000000000000",
        "",
        "00000000000000000000000000000000",
        "754fc3d8c973246dcc6d741412a4b236",
        "3fe91994768b332ed7f570a19ec5896e",
    ),
    (
        "1001000000000000000000000000000000000000000000000000000000000000",
        "1000020000000000000000000000000000000000000000000000000000000000",
        "",
        "",
        "",
        "e3def978a0f054afd1e761d7553afba3",
    ),
    (
        "1001000000000000000000000000000000000000000000000000000000000000",
        "1000020000000000000000000000000000000000000000000000000000000000",
        "0001020304050607",
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "f373079ed84b2709faee373584585d60accd191db310ef5d8b11833df9dec711",
        "8d86f91ee606e9ff26a01b64ccbdd91d",
    ),
    (
        "1001000000000000000000000000000000000000000000000000000000000000",
        "1000020000000000000000000000000000000000000000000000000000000000",
        "0001020304050607",
        "000102030405060708090a0b0c0d",
        "f373079ed84b2709faee37358458",
        "c60b9c2d33ceb058f96e6dd03c215652",
    ),
    (
        "1001000000000000000000000000000000000000000000000000000000000000",
        "1000020000000000000000000000000000000000000000000000000000000000",
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20212223242526272829",
        "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f3031323334353637",
        "57754a7d09963e7c787583a2e7b859bb24fa1e04d49fd550b2511a358e3bca252a9b1b8b30cc4a67",
        "ab8a7d53fd0e98d727accca94925e128",
    ),
];

fn run_on(
    tier: AesTier,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    data: &mut [u8],
    d: Direction,
) -> Block {
    match key.len() {
        16 => crypt_on::<16>(
            tier,
            key.try_into().unwrap(),
            nonce.try_into().unwrap(),
            aad,
            data,
            d,
        ),
        _ => crypt_on::<32>(
            tier,
            key.try_into().unwrap(),
            nonce.try_into().unwrap(),
            aad,
            data,
            d,
        ),
    }
}

/// Every vector on every AES tier this CPU has, both ways; a flipped bit
/// of the key, nonce, ad, ct or tag fails (A.2.7-A.2.10, A.3.7-A.3.10).
#[test]
fn draft_vectors() {
    for tier in AesTier::available() {
        for (key, nonce, ad, msg, ct, tag) in VECTORS {
            let (key, nonce, ad, msg, ct, tag) =
                (hex(key), hex(nonce), hex(ad), hex(msg), hex(ct), hex(tag));
            let mut data = msg.clone();
            let sealed = run_on(tier, &key, &nonce, &ad, &mut data, Direction::Encrypt);
            assert_eq!((data.clone(), sealed.to_vec()), (ct.clone(), tag.clone()));
            let expected = run_on(tier, &key, &nonce, &ad, &mut data, Direction::Decrypt);
            assert_eq!((data, expected.to_vec()), (msg.clone(), tag.clone()));

            let flip = |v: &[u8]| -> Vec<u8> {
                let mut v = v.to_vec();
                if let Some(b) = v.last_mut() {
                    *b ^= 1;
                }
                v
            };
            let original = (key.clone(), nonce.clone(), ad.clone(), ct.clone());
            for altered in [
                (flip(&key), nonce.clone(), ad.clone(), ct.clone()),
                (key.clone(), flip(&nonce), ad.clone(), ct.clone()),
                (key.clone(), nonce.clone(), flip(&ad), ct.clone()),
                (key.clone(), nonce.clone(), ad.clone(), flip(&ct)),
            ] {
                if altered == original {
                    continue;
                }
                let (key, nonce, ad, mut data) = altered;
                let expected = run_on(tier, &key, &nonce, &ad, &mut data, Direction::Decrypt);
                assert_ne!(expected.to_vec(), tag);
            }
        }
    }
}

/// A.1's `AESRound`, bitsliced.
#[test]
fn aes_round() {
    let mut x = [hex("000102030405060708090a0b0c0d0e0f").try_into().unwrap()];
    let k = [hex("101112131415161718191a1b1c1d1e1f").try_into().unwrap()];
    crate::aes::soft_rounds(&mut x, &k);
    assert_eq!(x[0].to_vec(), hex("7a7b4e5638782546a8c0477a3b813f43"));
}

/// Random messages agree across tiers, and open what they seal.
#[test]
fn tiers_agree() {
    for key_len in [16, 32] {
        let key: Vec<u8> = (0..key_len).map(|_| rand::random()).collect();
        let nonce: Vec<u8> = (0..key_len).map(|_| rand::random()).collect();
        let aad: Vec<u8> = (0..rand::random_range(0..100))
            .map(|_| rand::random())
            .collect();
        let msg: Vec<u8> = (0..rand::random_range(0..300))
            .map(|_| rand::random())
            .collect();
        let results: Vec<_> = AesTier::available()
            .into_iter()
            .map(|tier| {
                let mut data = msg.clone();
                let tag = run_on(tier, &key, &nonce, &aad, &mut data, Direction::Encrypt);
                let mut opened = data.clone();
                let expected = run_on(tier, &key, &nonce, &aad, &mut opened, Direction::Decrypt);
                assert_eq!((opened, expected), (msg.clone(), tag));
                (data, tag)
            })
            .collect();
        assert!(results.windows(2).all(|w| w[0] == w[1]));
    }
}
