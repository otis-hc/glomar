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

/// Agrees with `RustCrypto` on random messages fed in random pieces;
/// `verify` accepts the tag and rejects any other.
#[test]
fn matches_rustcrypto() {
    for _ in 0..64 {
        let key: [u8; KEY_LEN] = rand::random();
        let msg: Vec<u8> = (0..rand::random_range(0..300))
            .map(|_| rand::random())
            .collect();
        let expected = ::poly1305::Poly1305::new_from_slice(&key)
            .unwrap()
            .compute_unpadded(&msg);

        let mut context = Context::with_key(Key::new(&key).unwrap());
        let mut rest = msg.as_slice();
        while !rest.is_empty() {
            let (piece, tail) = rest.split_at(rand::random_range(0..=rest.len().min(40)));
            context.update(piece);
            rest = tail;
        }
        let tag = context.sign();
        assert_eq!(tag.as_ref(), expected.as_slice());

        assert!(verify(Key::new(&key).unwrap(), &msg, tag.as_ref()).is_ok());
        let mut forged = tag.as_ref().to_vec();
        forged[rand::random_range(0..TAG_LEN)] ^= 1 << rand::random_range(0..8);
        assert!(verify(Key::new(&key).unwrap(), &msg, &forged).is_err());
    }
}
