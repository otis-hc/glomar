//! Differential and self-consistency for AEGIS-128L and AEGIS-256, which no
//! audited pure-Rust crate implements:
//!
//! - the public API (the CPU's AES tier) seals as the bitsliced tier does;
//! - what it seals opens to the message;
//! - a flipped bit of the ciphertext, tag or associated data fails to open
//!   and leaves the ciphertext zeroed.

#![no_main]

use glomar::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: (bool, [u8; 32], [u8; 32], Vec<u8>, Vec<u8>, u16)| {
    let (wide, raw_key, raw_nonce, aad, msg, flip) = input;
    let algorithm = if wide {
        &aead::AEGIS_256
    } else {
        &aead::AEGIS_128L
    };
    let (key, nonce) = (
        &raw_key[..algorithm.key_len()],
        &raw_nonce[..algorithm.nonce_len()],
    );
    let sealing = LessSafeKey::new(UnboundKey::new(algorithm, key).unwrap());
    let nonce = || Nonce::try_assume_unique_for_key(nonce).unwrap();

    let mut sealed = msg.clone();
    let tag = sealing
        .seal_in_place_separate_tag(nonce(), Aad::from(&aad), &mut sealed)
        .unwrap();
    let mut soft = msg.clone();
    let soft_tag =
        glomar::fuzzing::aegis_soft(key, &raw_nonce[..algorithm.nonce_len()], &aad, &mut soft);
    assert_eq!(
        (&sealed, tag.as_ref()),
        (&soft, &soft_tag[..]),
        "{algorithm:?} tiers"
    );

    let mut in_out = [sealed.as_slice(), tag.as_ref()].concat();
    let opened = sealing
        .open_in_place(nonce(), Aad::from(&aad), &mut in_out)
        .unwrap();
    assert_eq!(opened, msg);

    let mut tampered = [sealed.as_slice(), tag.as_ref()].concat();
    let mut aad = aad;
    let bit = usize::from(flip);
    let total = (tampered.len() + aad.len()) * 8;
    let bit = bit % total;
    if bit < tampered.len() * 8 {
        tampered[bit / 8] ^= 1 << (bit % 8);
    } else {
        let bit = bit - tampered.len() * 8;
        aad[bit / 8] ^= 1 << (bit % 8);
    }
    assert!(
        sealing
            .open_in_place(nonce(), Aad::from(&aad), &mut tampered)
            .is_err()
    );
    assert!(tampered[..sealed.len()].iter().all(|&b| b == 0));
});
