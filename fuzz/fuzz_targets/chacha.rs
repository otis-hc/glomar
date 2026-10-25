//! Differential: ChaCha20-Poly1305 agrees with `ring`, XChaCha20-Poly1305
//! with RustCrypto's `chacha20poly1305`, raw ChaCha20 and XChaCha20 from any
//! block counter with its `chacha20`, and Poly1305 with its `poly1305`. A
//! tampered ciphertext must fail to open and come back zeroed, and a stream
//! past block `2^32 - 1` must fail.

#![no_main]

use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use libfuzzer_sys::fuzz_target;
use tachyon_crypto::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use tachyon_crypto::{chacha, poly1305};

fn ours(
    algorithm: &'static aead::Algorithm,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    msg: &[u8],
) -> Vec<u8> {
    let key = LessSafeKey::new(UnboundKey::new(algorithm, key).unwrap());
    let nonce = || Nonce::try_assume_unique_for_key(nonce).unwrap();
    let mut sealed = msg.to_vec();
    key.seal_in_place_append_tag(nonce(), Aad::from(aad), &mut sealed)
        .unwrap();
    let mut opened = sealed.clone();
    assert_eq!(
        key.open_in_place(nonce(), Aad::from(aad), &mut opened)
            .unwrap(),
        msg
    );
    let mut tampered = sealed.clone();
    tampered[aad.len() % sealed.len()] ^= 1;
    assert!(
        key.open_in_place(nonce(), Aad::from(aad), &mut tampered)
            .is_err()
    );
    assert!(tampered[..msg.len()].iter().all(|&b| b == 0));
    sealed
}

/// Raw ChaCha20 or XChaCha20 from block `counter`: ours may reach block
/// `2^32 - 1`, RustCrypto stops one block short.
fn stream<C: KeyIvInit + StreamCipher + StreamCipherSeek>(
    ours: impl Fn(&mut [u8]) -> Result<(), tachyon_crypto::error::Unspecified>,
    key: &[u8],
    nonce: &[u8],
    counter: u32,
    msg: &[u8],
) {
    let end = u64::from(counter) + msg.len().div_ceil(64) as u64;
    let mut mine = msg.to_vec();
    assert_eq!(ours(&mut mine).is_ok(), end <= 1 << 32);
    if end < 1 << 32 {
        let mut theirs = msg.to_vec();
        let mut cipher = C::new_from_slices(key, nonce).unwrap();
        cipher.seek(u64::from(counter) * 64);
        cipher.apply_keystream(&mut theirs);
        assert_eq!(mine, theirs);
    }
}

fuzz_target!(|input: ([u8; 32], [u8; 24], u32, Vec<u8>, Vec<u8>)| {
    let (key, nonce, counter, aad, msg) = input;
    let n12: [u8; 12] = nonce[..12].try_into().unwrap();

    let ring_key = ring::aead::LessSafeKey::new(
        ring::aead::UnboundKey::new(&ring::aead::CHACHA20_POLY1305, &key).unwrap(),
    );
    let mut theirs = msg.clone();
    ring_key
        .seal_in_place_append_tag(
            ring::aead::Nonce::assume_unique_for_key(n12),
            ring::aead::Aad::from(&aad),
            &mut theirs,
        )
        .unwrap();
    assert_eq!(
        ours(&aead::CHACHA20_POLY1305, &key, &n12, &aad, &msg),
        theirs
    );

    let mut theirs = msg.clone();
    let tag = chacha20poly1305::XChaCha20Poly1305::new_from_slice(&key)
        .unwrap()
        .encrypt_inout_detached(
            nonce.as_slice().try_into().unwrap(),
            &aad,
            theirs.as_mut_slice().into(),
        )
        .unwrap();
    theirs.extend_from_slice(&tag);
    assert_eq!(
        ours(&aead::XCHACHA20_POLY1305, &key, &nonce, &aad, &msg),
        theirs
    );

    stream::<chacha20::ChaCha20>(
        |d| chacha::chacha20(&key, &n12, counter, d),
        &key,
        &n12,
        counter,
        &msg,
    );
    stream::<chacha20::XChaCha20>(
        |d| chacha::xchacha20(&key, &nonce, counter, d),
        &key,
        &nonce,
        counter,
        &msg,
    );

    let tag = poly1305::sign(poly1305::Key::new(&key).unwrap(), &msg);
    let theirs = <::poly1305::Poly1305 as KeyInit>::new_from_slice(&key)
        .unwrap()
        .compute_unpadded(&msg);
    assert_eq!(tag.as_ref(), theirs.as_slice());
});
