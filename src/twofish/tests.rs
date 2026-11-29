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
                for tier in TwofishTier::available() {
                    let twofish = Twofish::with_tier(tier, &key).unwrap();
                    let ciphertext = twofish.encrypt_block(plaintext);
                    let name = tier.backend();
                    assert_eq!(ciphertext.to_vec(), hex(ct), "{file} {name} key {key:02x?}");
                    assert_eq!(twofish.decrypt_block(ciphertext), plaintext);
                }
                checked += 1;
            }
        }
        assert!(checked >= 147, "{file}: {checked} cases");
    }
}

/// Every tier against the portable one, with random keys of each length
/// and every batch length up to two of the widest register pairs, so each
/// tail runs.
#[test]
fn tiers_match_portable() {
    for len in [16, 24, 32] {
        let key: Vec<u8> = (0..len).map(|_| rand::random()).collect();
        let soft = Twofish::with_tier(*TwofishTier::available().last().unwrap(), &key).unwrap();
        assert_eq!(soft.tier.backend().accel(), crate::cpu::Accel::Software);
        for count in 0..18 {
            let blocks: Vec<Block> = (0..count).map(|_| rand::random()).collect();
            let mut want = blocks.clone();
            soft.encrypt_blocks(&mut want);
            for tier in TwofishTier::available() {
                let twofish = Twofish::with_tier(tier, &key).unwrap();
                assert_eq!(twofish.k, soft.k, "{} key schedule", tier.backend());
                let mut got = blocks.clone();
                twofish.encrypt_blocks(&mut got);
                assert_eq!(
                    got,
                    want,
                    "{len}-byte key, {count} blocks, {}",
                    tier.backend()
                );
                twofish.decrypt_blocks(&mut got);
                assert_eq!(got, blocks);
            }
        }
    }
    assert!(Twofish::new(&[0; 20]).is_none());
}
