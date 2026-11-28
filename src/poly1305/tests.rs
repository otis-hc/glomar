use super::*;
use ::poly1305::universal_hash::KeyInit;
use std::vec::Vec;

/// RFC 8439 §2.5.2.
#[test]
fn rfc8439() {
    let key = crate::test_vectors::hex(
        "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b",
    );
    let tag = sign(
        Key::new(&key).unwrap(),
        b"Cryptographic Forum Research Group",
    );
    assert_eq!(
        tag.as_ref(),
        crate::test_vectors::hex("a8061dc1305136c6c22b8baf0c0127a9")
    );
}

/// Agrees with `RustCrypto` on random messages fed in random pieces, short
/// ones through the buffer and long ones vectorised, on every tier; `verify`
/// accepts the tag and rejects any other. A quarter of the runs take the
/// largest `r` and all-ones blocks, the limb bounds' worst case.
#[test]
fn matches_rustcrypto() {
    let tiers = Poly1305Tier::available();
    for _ in 0..64 {
        let extreme = rand::random_range(0..4) == 0;
        let byte = || if extreme { 0xff } else { rand::random() };
        let key: [u8; KEY_LEN] = core::array::from_fn(|_| byte());
        let msg: Vec<u8> = (0..rand::random_range(0..1200)).map(|_| byte()).collect();
        let expected = ::poly1305::Poly1305::new_from_slice(&key)
            .unwrap()
            .compute_unpadded(&msg);

        for tier in &tiers {
            let mut mac = Poly1305::new(&key);
            let mut rest = msg.as_slice();
            while !rest.is_empty() {
                let max = if rand::random() {
                    40.min(rest.len())
                } else {
                    rest.len()
                };
                let (piece, tail) = rest.split_at(rand::random_range(0..=max));
                mac.update_with(*tier, piece);
                rest = tail;
            }
            assert_eq!(mac.finish(), expected.as_slice(), "len {}", msg.len());
        }

        let tag = sign(Key::new(&key).unwrap(), &msg);
        assert_eq!(tag.as_ref(), expected.as_slice());
        assert!(verify(Key::new(&key).unwrap(), &msg, tag.as_ref()).is_ok());
        let mut forged = tag.as_ref().to_vec();
        forged[rand::random_range(0..TAG_LEN)] ^= 1 << rand::random_range(0..8);
        assert!(verify(Key::new(&key).unwrap(), &msg, &forged).is_err());
    }
}

/// `tight` loads what fiat's `from_bytes` does.
#[test]
fn tight_matches_fiat() {
    for _ in 0..64 {
        let (block, top): (Block, u8) = (rand::random(), rand::random_range(0..=1));
        let mut bytes = [0; 17];
        bytes[..16].copy_from_slice(&block);
        bytes[16] = top;
        let mut expected = Tight([0; 3]);
        crate::fiat::poly1305::fiat_poly1305_from_bytes(&mut expected, &bytes);
        assert_eq!(tight(&block, top).0, expected.0);
    }
}
