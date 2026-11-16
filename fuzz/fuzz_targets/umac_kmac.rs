//! Self-consistency for UMAC and KMAC, which no audited pure-Rust crate
//! implements (their known answers are in the unit tests):
//!
//! - each tag verifies, and a flipped bit of the message or tag, a
//!   truncated tag or another nonce fails;
//! - UMAC-128's tag extends UMAC-96's;
//! - KMAC fed in two pieces signs as in one, and KMACXOF read in two pieces
//!   squeezes as in one.

#![no_main]

use glomar::{kmac, umac};
use libfuzzer_sys::fuzz_target;

fn flip(bytes: &[u8], bit: usize) -> Vec<u8> {
    let mut flipped = bytes.to_vec();
    let bit = bit % (bytes.len() * 8);
    flipped[bit / 8] ^= 1 << (bit % 8);
    flipped
}

fn umac(raw_key: &[u8; 32], nonce: &[u8], msg: &[u8], bit: usize) {
    let key = |alg| umac::Key::new(alg, &raw_key[..16]).unwrap();
    let t96 = umac::sign(&key(&umac::UMAC_96), nonce, msg).unwrap();
    let t128 = umac::sign(&key(&umac::UMAC_128), nonce, msg).unwrap();
    assert_eq!(&t128.as_ref()[..12], t96.as_ref());

    for alg in [&umac::UMAC_32, &umac::UMAC_64, &umac::UMAC_96, &umac::UMAC_128] {
        let key = key(alg);
        let tag = umac::sign(&key, nonce, msg).unwrap();
        let tag = tag.as_ref();
        assert_eq!(tag.len(), alg.tag_len());
        umac::verify(&key, nonce, msg, tag).unwrap();
        assert!(umac::verify(&key, nonce, msg, &flip(tag, bit)).is_err());
        assert!(umac::verify(&key, nonce, msg, &tag[..tag.len() - 4]).is_err());
        assert!(umac::verify(&key, &flip(nonce, bit), msg, tag).is_err());
        if !msg.is_empty() {
            assert!(umac::verify(&key, nonce, &flip(msg, bit), tag).is_err());
        }
    }
}

fn kmac(raw_key: &[u8; 32], custom: &[u8], msg: &[u8], cut: usize, bit: usize) {
    for alg in [&kmac::KMAC128, &kmac::KMAC256] {
        let key = kmac::Key::new(alg, raw_key, custom);
        let mut tag = vec![0; 4 + bit % 61];
        kmac::sign(&key, msg, &mut tag).unwrap();
        let mut ctx = kmac::Context::with_key(&key);
        ctx.update(&msg[..cut]);
        ctx.update(&msg[cut..]);
        let mut pieces = vec![0; tag.len()];
        ctx.sign(&mut pieces).unwrap();
        assert_eq!(pieces, tag, "{alg:?}");

        kmac::verify(&key, msg, &tag).unwrap();
        assert!(kmac::verify(&key, msg, &flip(&tag, bit)).is_err());
        if !msg.is_empty() {
            assert!(kmac::verify(&key, &flip(msg, bit), &tag).is_err());
        }

        let xof = || {
            let mut ctx = kmac::Context::with_key(&key);
            ctx.update(msg);
            ctx.finish_xof()
        };
        let mut whole = [0; 200];
        xof().squeeze(&mut whole);
        let mut split = [0; 200];
        let (a, b) = split.split_at_mut(cut % 201);
        let mut reader = xof();
        reader.squeeze(a);
        reader.squeeze(b);
        assert_eq!(whole, split, "{alg:?} XOF");
    }
}

fuzz_target!(|input: ([u8; 32], [u8; 16], u8, Vec<u8>, Vec<u8>, u16, u16)| {
    let (raw_key, raw_nonce, nonce_len, custom, msg, cut, bit) = input;
    let nonce = &raw_nonce[..1 + usize::from(nonce_len) % 16];
    let (cut, bit) = (usize::from(cut) % (msg.len() + 1), usize::from(bit));
    umac(&raw_key, nonce, &msg, bit);
    kmac(&raw_key, &custom, &msg, cut, bit);
});
