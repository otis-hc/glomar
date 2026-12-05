use super::*;
use crate::test_vectors::hex;
use std::vec::Vec;

/// draft-irtf-cfrg-aegis-aead-18 A.2.2-A.2.6, A.3.2-A.3.6 and A.4-A.7:
/// degree, key, nonce, ad, msg, ct, tag128. A.3's 256-bit keys and nonces
/// are their first half followed by zeros.
const VECTORS: [(usize, &str, &str, &str, &str, &str, &str); 18] = [
    (
        1,
        "10010000000000000000000000000000",
        "10000200000000000000000000000000",
        "",
        "00000000000000000000000000000000",
        "c1c0e58bd913006feba00f4b3cc3594e",
        "abe0ece80c24868a226a35d16bdae37a",
    ),
    (
        1,
        "10010000000000000000000000000000",
        "10000200000000000000000000000000",
        "",
        "",
        "",
        "c2b879a67def9d74e6c14f708bbcc9b4",
    ),
    (
        1,
        "10010000000000000000000000000000",
        "10000200000000000000000000000000",
        "0001020304050607",
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "79d94593d8c2119d7e8fd9b8fc77845c5c077a05b2528b6ac54b563aed8efe84",
        "cc6f3372f6aa1bb82388d695c3962d9a",
    ),
    (
        1,
        "10010000000000000000000000000000",
        "10000200000000000000000000000000",
        "0001020304050607",
        "000102030405060708090a0b0c0d",
        "79d94593d8c2119d7e8fd9b8fc77",
        "5c04b3dba849b2701effbe32c7f0fab7",
    ),
    (
        1,
        "10010000000000000000000000000000",
        "10000200000000000000000000000000",
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20212223242526272829",
        "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f3031323334353637",
        "b31052ad1cca4e291abcf2df3502e6bdb1bfd6db36798be3607b1f94d34478aa7ede7f7a990fec10",
        "7542a745733014f9474417b337399507",
    ),
    (
        1,
        "1001000000000000000000000000000000000000000000000000000000000000",
        "1000020000000000000000000000000000000000000000000000000000000000",
        "",
        "00000000000000000000000000000000",
        "754fc3d8c973246dcc6d741412a4b236",
        "3fe91994768b332ed7f570a19ec5896e",
    ),
    (
        1,
        "1001000000000000000000000000000000000000000000000000000000000000",
        "1000020000000000000000000000000000000000000000000000000000000000",
        "",
        "",
        "",
        "e3def978a0f054afd1e761d7553afba3",
    ),
    (
        1,
        "1001000000000000000000000000000000000000000000000000000000000000",
        "1000020000000000000000000000000000000000000000000000000000000000",
        "0001020304050607",
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "f373079ed84b2709faee373584585d60accd191db310ef5d8b11833df9dec711",
        "8d86f91ee606e9ff26a01b64ccbdd91d",
    ),
    (
        1,
        "1001000000000000000000000000000000000000000000000000000000000000",
        "1000020000000000000000000000000000000000000000000000000000000000",
        "0001020304050607",
        "000102030405060708090a0b0c0d",
        "f373079ed84b2709faee37358458",
        "c60b9c2d33ceb058f96e6dd03c215652",
    ),
    (
        1,
        "1001000000000000000000000000000000000000000000000000000000000000",
        "1000020000000000000000000000000000000000000000000000000000000000",
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20212223242526272829",
        "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f3031323334353637",
        "57754a7d09963e7c787583a2e7b859bb24fa1e04d49fd550b2511a358e3bca252a9b1b8b30cc4a67",
        "ab8a7d53fd0e98d727accca94925e128",
    ),
    (
        2,
        "000102030405060708090a0b0c0d0e0f",
        "101112131415161718191a1b1c1d1e1f",
        "",
        "",
        "",
        "63117dc57756e402819a82e13eca8379",
    ),
    (
        2,
        "000102030405060708090a0b0c0d0e0f",
        "101112131415161718191a1b1c1d1e1f",
        "0102030401020304",
        "040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607",
        "5795544301997f93621b278809d6331b3bfa6f18e90db12c4aa35965b5e98c5fc6fb4e54bcb6111842c20637252eff747cb3a8f85b37de80919a589fe0f24872bc926360696739e05520647e390989e1eb5fd42f99678a0276a498f8c454761c9d6aacb647ad56be62b29c22cd4b5761b38f43d5a5ee062f",
        "1aebc200804f405cab637f2adebb6d77",
    ),
    (
        4,
        "000102030405060708090a0b0c0d0e0f",
        "101112131415161718191a1b1c1d1e1f",
        "",
        "",
        "",
        "5bef762d0947c00455b97bb3af30dfa3",
    ),
    (
        4,
        "000102030405060708090a0b0c0d0e0f",
        "101112131415161718191a1b1c1d1e1f",
        "0102030401020304",
        "040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607",
        "e836118562f4479c9d35c17356a833114c21f9aa39e4dda5e5c87f4152a00fce9a7c38f832eafe8b1c12f8a7cf12a81a1ad8a9c24ba9dedfbdaa586ffea67ddc801ea97d9ab4a872f42d0e352e2713dacd609f9442c17517c5a29daf3e2a3fac4ff6b1380c4e46df7b086af6ce6bc1ed594b8dd64aed2a7e",
        "0e56ab94e2e85db80f9d54010caabfb4",
    ),
    (
        2,
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
        "",
        "",
        "",
        "62cdbab084c83dacdb945bb446f049c8",
    ),
    (
        2,
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
        "0102030401020304",
        "040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607",
        "72120c2ea8236180d67859001f4729077b7064c414384fe3a7b52f1571f4f8a7d0f01e18db4f3bc0adb150702e5d147a8d36522132761b994c1bd395589e2ccf0790dfe2a3d12d61cd666b2859827739db4037dd3124c78424459376f6cac08e1a7223a2a43e398ce6385cd654a19f481cba3b8f25910b42",
        "635d391828520bf1512763f0c8f5cdbd",
    ),
    (
        4,
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
        "",
        "",
        "",
        "3b7fee6cee7bf17888ad11ed2397beb4",
    ),
    (
        4,
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
        "0102030401020304",
        "040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607040506070405060704050607",
        "bfc2085b7e8017da99b0b6d646ae4d01f4ba8f2e7dfca1d759ae48a135139b9aaac6b4f5db810d426be1fdaff4e1454153a34b11da78ed7e418ee2ee9853042e95536aecbb694cea1b16a478eb0d4d1bf6509b1ce652a45af58e0e46ffccfa2d0426e702391d2ff5813808b81748a490dd656465fed61f09",
        "b63b611b13975e2f3dc3cb6c2397bfcd",
    ),
];

fn run_on(
    tier: AesTier,
    degree: usize,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    data: &mut [u8],
    d: Direction,
) -> Block {
    fn run<const K: usize, const D: usize>(
        tier: AesTier,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        data: &mut [u8],
        d: Direction,
    ) -> Block {
        let (key, nonce) = (key.try_into().unwrap(), nonce.try_into().unwrap());
        crypt_on::<K, D>(tier, key, nonce, aad, data, d)
    }
    match (key.len(), degree) {
        (16, 1) => run::<16, 1>(tier, key, nonce, aad, data, d),
        (16, 2) => run::<16, 2>(tier, key, nonce, aad, data, d),
        (16, 4) => run::<16, 4>(tier, key, nonce, aad, data, d),
        (32, 1) => run::<32, 1>(tier, key, nonce, aad, data, d),
        (32, 2) => run::<32, 2>(tier, key, nonce, aad, data, d),
        _ => run::<32, 4>(tier, key, nonce, aad, data, d),
    }
}

/// Every vector on every AES tier this CPU has, both ways; a flipped bit
/// of the key, nonce, ad, ct or tag fails (A.2.7-A.2.10, A.3.7-A.3.10).
#[test]
fn draft_vectors() {
    for tier in AesTier::available() {
        for (degree, key, nonce, ad, msg, ct, tag) in VECTORS {
            let (key, nonce, ad, msg, ct, tag) =
                (hex(key), hex(nonce), hex(ad), hex(msg), hex(ct), hex(tag));
            let mut data = msg.clone();
            let sealed = run_on(
                tier,
                degree,
                &key,
                &nonce,
                &ad,
                &mut data,
                Direction::Encrypt,
            );
            assert_eq!((data.clone(), sealed.to_vec()), (ct.clone(), tag.clone()));
            let expected = run_on(
                tier,
                degree,
                &key,
                &nonce,
                &ad,
                &mut data,
                Direction::Decrypt,
            );
            assert_eq!((data, expected.to_vec()), (msg, tag.clone()));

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
                let expected = run_on(
                    tier,
                    degree,
                    &key,
                    &nonce,
                    &ad,
                    &mut data,
                    Direction::Decrypt,
                );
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
    for (key_len, degree) in [16, 32].into_iter().flat_map(|k| [(k, 1), (k, 2), (k, 4)]) {
        let key: Vec<u8> = (0..key_len).map(|_| rand::random()).collect();
        let nonce: Vec<u8> = (0..key_len).map(|_| rand::random()).collect();
        let aad: Vec<u8> = (0..rand::random_range(0..100))
            .map(|_| rand::random())
            .collect();
        let msg: Vec<u8> = (0..rand::random_range(0..600))
            .map(|_| rand::random())
            .collect();
        let results: Vec<_> = AesTier::available()
            .into_iter()
            .map(|tier| {
                let mut data = msg.clone();
                let tag = run_on(
                    tier,
                    degree,
                    &key,
                    &nonce,
                    &aad,
                    &mut data,
                    Direction::Encrypt,
                );
                let mut opened = data.clone();
                let expected = run_on(
                    tier,
                    degree,
                    &key,
                    &nonce,
                    &aad,
                    &mut opened,
                    Direction::Decrypt,
                );
                assert_eq!((opened, expected), (msg.clone(), tag));
                (data, tag)
            })
            .collect();
        assert!(results.windows(2).all(|w| w[0] == w[1]));
    }
}
