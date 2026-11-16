use super::*;
use crate::test_vectors::hex_array;
use ::idea::cipher::{Array, BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};

/// The example in Lai's thesis (ETH Zürich, 1992), as most implementations
/// test it.
#[test]
fn known_answer() {
    let idea = Idea::new(&hex_array::<16>("00010002000300040005000600070008")).unwrap();
    let plaintext = hex_array("0000000100020003");
    let ciphertext = idea.encrypt_block(plaintext);
    assert_eq!(ciphertext, hex_array("11fbed2b01986de5"));
    assert_eq!(idea.decrypt_block(ciphertext), plaintext);
}

/// `mul` against the definition, 0 standing for `2^16`.
#[test]
fn multiplication() {
    let wide = |x: u16| if x == 0 { 1u64 << 16 } else { u64::from(x) };
    for _ in 0..10_000 {
        let [a, b]: [u16; 2] = rand::random();
        let want = (wide(a) * wide(b)).checked_rem(0x1_0001).unwrap();
        assert_eq!(wide(mul(a, b)), want, "{a} {b}");
        assert_eq!(mul(a, inverse(a)), 1);
    }
    assert_eq!(mul(0, 0), 1);
}

/// Random keys and blocks against RustCrypto's `idea`.
#[test]
fn matches_rustcrypto() {
    for _ in 0..64 {
        let key: [u8; 16] = rand::random();
        let block: [u8; 8] = rand::random();
        let ours = Idea::new(&key).unwrap();
        let theirs = ::idea::Idea::new_from_slice(&key).unwrap();
        let mut expected = Array::from(block);
        theirs.encrypt_block(&mut expected);
        let ciphertext = ours.encrypt_block(block);
        assert_eq!(ciphertext, <[u8; 8]>::from(expected));
        theirs.decrypt_block(&mut expected);
        assert_eq!(ours.decrypt_block(ciphertext), <[u8; 8]>::from(expected));
    }
}
