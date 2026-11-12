use super::*;
use crate::test_vectors::{hex, text};
use std::{format, vec::Vec};

/// The Twofish team's `ECB_VK.TXT`, `ECB_VT.TXT` and `ECB_TBL.TXT`, both
/// ways. A `KEY=` or `PT=` line holds until the next one, so the files'
/// fixed plaintext (VK) and fixed key (VT) carry over to each case.
#[test]
fn known_answers() {
    for file in ["ECB_VK.TXT", "ECB_VT.TXT", "ECB_TBL.TXT"] {
        let (mut key, mut plaintext, mut checked) = (Vec::new(), [0; 16], 0);
        for line in text(&format!("twofish/{file}")).lines() {
            let line = line.trim_end();
            if let Some(k) = line.strip_prefix("KEY=") {
                key = hex(k);
            } else if let Some(pt) = line.strip_prefix("PT=") {
                plaintext = hex(pt).try_into().unwrap();
            } else if let Some(ct) = line.strip_prefix("CT=") {
                let twofish = Twofish::new(&key).unwrap();
                let ciphertext = twofish.encrypt_block(plaintext);
                assert_eq!(ciphertext.to_vec(), hex(ct), "{file} key {key:02x?}");
                assert_eq!(twofish.decrypt_block(ciphertext), plaintext);
                checked += 1;
            }
        }
        assert!(checked >= 147, "{file}: {checked} cases");
    }
}

#[test]
fn random_round_trips() {
    for len in [16, 24, 32] {
        let key: Vec<u8> = (0..len).map(|_| rand::random()).collect();
        let twofish = Twofish::new(&key).unwrap();
        let mut blocks: [Block; 3] = rand::random();
        let original = blocks;
        twofish.encrypt_blocks(&mut blocks);
        assert_ne!(blocks, original);
        twofish.decrypt_blocks(&mut blocks);
        assert_eq!(blocks, original);
    }
    assert!(Twofish::new(&[0; 20]).is_none());
}
