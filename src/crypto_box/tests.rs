use super::*;
use crate::agreement;
use crate::test_vectors::hex;
use std::vec::Vec;

fn random(len: usize) -> Vec<u8> {
    (0..len).map(|_| rand::random()).collect()
}

/// `NaCl`'s Alice and Bob keys (`tests/box.c`).
const ALICE: &str = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
const BOB: &str = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb";
const BOB_PUBLIC: &str = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";

/// libsodium 1.0.18: `crypto_box_easy` from Alice to Bob, which
/// [`precompute`] reproduces and Bob opens, and a `crypto_box_seal` to Bob.
#[test]
fn libsodium_boxes() {
    let alice = PrivateKey::from_private_key(&X25519, &hex(ALICE)).unwrap();
    let bob = PrivateKey::from_private_key(&X25519, &hex(BOB)).unwrap();
    let message = b"The quick brown fox jumps over the lazy dog";
    let easy = hex(concat!(
        "4a28949b164b8560c971917f03c352b764f6017a059c89c566a221deb6601495",
        "7c7493ad305a30007f29532830f777e24d565bbfca1be441330fbf",
    ));
    let (tag, ciphertext) = easy.split_at(TAG_LEN);
    let nonce = || {
        Nonce::try_assume_unique_for_key(&hex("69696ee955b62b73cd62bda875fc73d68219e0036b7a0b37"))
            .unwrap()
    };
    let mut sealed = message.to_vec();
    precompute(&alice, &hex(BOB_PUBLIC))
        .unwrap()
        .seal_in_place_append_tag(nonce(), Aad::empty(), &mut sealed)
        .unwrap();
    assert_eq!(sealed, [ciphertext, tag].concat());
    let alice_public = alice.compute_public_key().unwrap();
    let opened = precompute(&bob, alice_public.as_ref())
        .unwrap()
        .open_in_place(nonce(), Aad::empty(), &mut sealed)
        .unwrap();
    assert_eq!(opened, message);

    let mut sealed_box = hex(concat!(
        "cbea914837deae70c8a9187b705d68cf77180350ce54243c67738a657d561b2d",
        "22596285960b72ce0489daca99a0c76df31fa836c3ac91871f8ef732165a",
    ));
    assert_eq!(
        open_in_place(&bob, &mut sealed_box).unwrap(),
        b"sealed for bob"
    );
}

/// Opens a sealed box with `RustCrypto`'s X25519, `BLAKE2b`, `XSalsa20` and
/// Poly1305.
fn rustcrypto_open(secret: [u8; 32], sealed: &[u8]) -> Vec<u8> {
    use ::blake2::digest::{Digest, consts::U24};
    use ::poly1305::universal_hash::KeyInit as _;
    use ::salsa20::cipher::{KeyIvInit as _, StreamCipher as _};
    let (ephemeral, rest) = sealed.split_at(32);
    let (tag, ciphertext) = rest.split_at(TAG_LEN);
    let shared = ::x25519_dalek::x25519(secret, ephemeral.try_into().unwrap());
    let key =
        ::salsa20::hsalsa::<::salsa20::cipher::consts::U10>((&shared).into(), (&[0; 16]).into());
    let public = ::x25519_dalek::x25519(secret, ::x25519_dalek::X25519_BASEPOINT_BYTES);
    let nonce = ::blake2::Blake2b::<U24>::new()
        .chain_update(ephemeral)
        .chain_update(public)
        .finalize();
    let mut buffer = [&[0; 32], ciphertext].concat();
    ::salsa20::XSalsa20::new(&key, &nonce).apply_keystream(&mut buffer);
    let (mac_key, message) = buffer.split_at(32);
    let expected = ::poly1305::Poly1305::new_from_slice(mac_key)
        .unwrap()
        .compute_unpadded(ciphertext);
    assert_eq!(expected.as_slice(), tag);
    message.to_vec()
}

/// Sealed boxes of random messages open under `RustCrypto` and here; a
/// flipped bit, a cut, another recipient or a non-X25519 key fails.
#[test]
fn sealed_boxes_match_rustcrypto() {
    for len in [0, rand::random_range(1..300)] {
        let secret: [u8; 32] = rand::random();
        let recipient = PrivateKey::from_private_key(&X25519, &secret).unwrap();
        let public = recipient.compute_public_key().unwrap();
        let message = random(len);
        let mut sealed = message.clone();
        seal_in_place(public.as_ref(), &mut sealed).unwrap();
        assert_eq!(sealed.len(), len + SEAL_OVERHEAD);
        assert_eq!(rustcrypto_open(secret, &sealed), message);
        assert_eq!(
            open_in_place(&recipient, &mut sealed.clone()).unwrap(),
            message
        );

        let mut flipped = sealed.clone();
        let bit = rand::random_range(0..flipped.len() * 8);
        flipped[bit >> 3] ^= 1 << (bit & 7);
        let other = PrivateKey::generate(&X25519).unwrap();
        for (key, mut sealed) in [
            (&recipient, flipped),
            (&recipient, sealed[..SEAL_OVERHEAD - 1].to_vec()),
            (&other, sealed),
        ] {
            assert!(open_in_place(key, &mut sealed).is_err());
        }
    }
    let p256 = PrivateKey::generate(&agreement::ECDH_P256).unwrap();
    assert!(precompute(&p256, &[9; 32]).is_err());
    assert!(seal_in_place(&[0; 32], &mut Vec::new()).is_err());
}
