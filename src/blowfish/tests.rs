use super::*;
use crate::test_vectors::hex_array;
use ::blowfish::cipher::{Array, BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use std::vec::Vec;

/// Eric Young's vectors, which Schneier publishes: (key, plaintext,
/// ciphertext).
#[test]
fn known_answers() {
    for (key, plaintext, ciphertext) in [
        ("0000000000000000", "0000000000000000", "4ef997456198dd78"),
        ("ffffffffffffffff", "ffffffffffffffff", "51866fd5b85ecb8a"),
        ("3000000000000000", "1000000000000001", "7d856f9a613063f2"),
        ("0123456789abcdef", "1111111111111111", "61f9c3802281b096"),
        ("fedcba9876543210", "0123456789abcdef", "0aceab0fc6a0a28d"),
    ] {
        let blowfish = Blowfish::new(&hex_array::<8>(key)).unwrap();
        let ciphertext_got = blowfish.encrypt_block(hex_array(plaintext));
        assert_eq!(ciphertext_got, hex_array(ciphertext), "key {key}");
        assert_eq!(blowfish.decrypt_block(ciphertext_got), hex_array(plaintext));
    }
}

/// Random keys of every length and random blocks against RustCrypto's
/// `blowfish`.
#[test]
fn matches_rustcrypto() {
    for len in [4, 16, 56] {
        let key: Vec<u8> = (0..len).map(|_| rand::random()).collect();
        let block: [u8; 8] = rand::random();
        let ours = Blowfish::new(&key).unwrap();
        let theirs: ::blowfish::Blowfish = ::blowfish::Blowfish::new_from_slice(&key).unwrap();
        let mut expected = Array::from(block);
        theirs.encrypt_block(&mut expected);
        let ciphertext = ours.encrypt_block(block);
        assert_eq!(ciphertext, <[u8; 8]>::from(expected));
        theirs.decrypt_block(&mut expected);
        assert_eq!(ours.decrypt_block(ciphertext), <[u8; 8]>::from(expected));
    }
    assert!(Blowfish::new(&[0; 3]).is_none());
    assert!(Blowfish::new(&[0; 57]).is_none());
}
