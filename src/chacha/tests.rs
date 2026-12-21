use super::*;
use ::chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use std::vec::Vec;

fn random(len: usize) -> Vec<u8> {
    (0..len).map(|_| rand::random()).collect()
}

/// A counter with room for `len` bytes, often running up to the last block.
fn random_counter(len: usize) -> u32 {
    let blocks = u64::try_from(len.div_ceil(BLOCK_LEN)).unwrap();
    let room = u32::try_from((1 << 32) - blocks.max(1)).unwrap();
    if rand::random() {
        room - rand::random_range(0..4.min(room))
    } else {
        rand::random_range(0..=room)
    }
}

/// `data` under the keystream from `state`, computed a block at a time.
fn reference(mut state: [u32; 16], data: &[u8]) -> Vec<u8> {
    let mut out = data.to_vec();
    for chunk in out.chunks_mut(BLOCK_LEN) {
        for (b, k) in chunk.iter_mut().zip(block(&state)) {
            *b ^= k;
        }
        state[12] = state[12].wrapping_add(1);
    }
    out
}

/// `data` under `RustCrypto`'s keystream from block `counter`, if it
/// allows the range: it stops one block short of the RFC's last block.
fn theirs<C: KeyIvInit + StreamCipher + StreamCipherSeek>(
    key: &[u8],
    nonce: &[u8],
    counter: u32,
    data: &[u8],
) -> Option<Vec<u8>> {
    let mut cipher = C::new_from_slices(key, nonce).unwrap();
    cipher.seek(u64::from(counter) * 64);
    let mut out = data.to_vec();
    cipher.try_apply_keystream(&mut out).ok()?;
    Some(out)
}

/// The reference agrees with `RustCrypto` where it can; every tier this
/// build and CPU can run, and the public `ChaCha20` and `XChaCha20`, agree with
/// the reference on random inputs whose lengths cross each tier's group
/// sizes, up to the last block.
#[test]
fn matches_rustcrypto() {
    let tiers = ChaChaTier::available();
    let random_lengths = (0..18).map(|_| rand::random_range(0..2200));
    for len in [0, 64, 65, 255, 256, 257].into_iter().chain(random_lengths) {
        let (key, nonce): ([u8; KEY_LEN], [u8; NONCE_LEN]) = (rand::random(), rand::random());
        let data = random(len);
        let counter = random_counter(data.len());
        let expected = reference(state(&key, counter, &nonce), &data);
        if let Some(theirs) = theirs::<::chacha20::ChaCha20>(&key, &nonce, counter, &data) {
            assert_eq!(expected, theirs);
        }
        for tier in &tiers {
            let mut ours = data.clone();
            let mut state = state(&key, counter, &nonce);
            apply_keystream_with(*tier, &mut state, &mut ours);
            let used = u32::try_from(len.div_ceil(BLOCK_LEN)).unwrap();
            assert_eq!(state[12], counter.wrapping_add(used));
            assert_eq!(ours, expected, "len {len} counter {counter}");
        }

        let mut ours = data.clone();
        chacha20(&key, &nonce, counter, &mut ours).unwrap();
        assert_eq!(ours, expected);

        let xnonce: [u8; XNONCE_LEN] = rand::random();
        let expected = reference(xstate(&key, counter, &xnonce), &data);
        if let Some(theirs) = theirs::<::chacha20::XChaCha20>(&key, &xnonce, counter, &data) {
            assert_eq!(expected, theirs);
        }
        let mut ours = data;
        xchacha20(&key, &xnonce, counter, &mut ours).unwrap();
        assert_eq!(ours, expected);
    }
}

/// `HChaCha20` agrees with `RustCrypto`'s on random inputs.
#[test]
fn hchacha20_matches_rustcrypto() {
    let (key, nonce): ([u8; KEY_LEN], [u8; 16]) = (rand::random(), rand::random());
    let theirs = ::chacha20::hchacha::<::chacha20::R20>((&key).into(), (&nonce).into());
    assert_eq!(hchacha20(&key, &nonce), <[u8; KEY_LEN]>::from(theirs));
}

/// The 32-bit block counter may reach `2^32 - 1` but not wrap.
#[test]
fn counter_does_not_wrap() {
    let (key, nonce): ([u8; KEY_LEN], [u8; NONCE_LEN]) = (rand::random(), rand::random());
    let mut data = random(BLOCK_LEN + 1);
    let original = data.clone();
    assert!(chacha20(&key, &nonce, u32::MAX, &mut data[..BLOCK_LEN]).is_ok());
    let mut data_again = original.clone();
    assert!(chacha20(&key, &nonce, u32::MAX, &mut data_again).is_err());
    assert_eq!(data_again, original, "changed despite the error");
    assert!(xchacha20(&key, &rand::random(), u32::MAX, &mut data_again).is_err());
}
