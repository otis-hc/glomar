use super::*;
use crate::test_vectors::hex_array;
use ::cast5::cipher::{Array, BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};

/// RFC 2144 B.1's 128-bit case.
#[test]
fn rfc2144_b1() {
    let cast5 = Cast5::new(&hex_array::<16>("0123456712345678234567893456789a")).unwrap();
    let plaintext = hex_array("0123456789abcdef");
    let ciphertext = cast5.encrypt_block(plaintext);
    assert_eq!(ciphertext, hex_array("238b4fe5847e44b2"));
    assert_eq!(cast5.decrypt_block(ciphertext), plaintext);
}

/// Random keys and blocks against RustCrypto's `cast5`.
#[test]
fn matches_rustcrypto() {
    for _ in 0..64 {
        let key: [u8; 16] = rand::random();
        let block: [u8; 8] = rand::random();
        let ours = Cast5::new(&key).unwrap();
        let theirs = ::cast5::Cast5::new_from_slice(&key).unwrap();
        let mut expected = Array::from(block);
        theirs.encrypt_block(&mut expected);
        let ciphertext = ours.encrypt_block(block);
        assert_eq!(ciphertext, <[u8; 8]>::from(expected));
        theirs.decrypt_block(&mut expected);
        assert_eq!(ours.decrypt_block(ciphertext), <[u8; 8]>::from(expected));
    }
    assert!(Cast5::new(&[0; 10]).is_none());
}
