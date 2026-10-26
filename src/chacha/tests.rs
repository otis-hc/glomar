use super::*;
use crate::platform::cpu;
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
    let mut tiers = Vec::new();
    tiers.extend(cpu::SoftChaCha::get().map(ChaChaTier::SoftChaCha));
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        tiers.extend(cpu::ChaChaSsse3::get().map(ChaChaTier::ChaChaSsse3));
        tiers.extend(cpu::ChaChaAvx2::get().map(ChaChaTier::ChaChaAvx2));
        tiers.extend(cpu::ChaChaAvx512::get().map(ChaChaTier::ChaChaAvx512));
    }
    #[cfg(target_arch = "aarch64")]
    tiers.extend(cpu::ChaChaNeon::get().map(ChaChaTier::ChaChaNeon));
    let rounds = if cfg!(miri) { 2 } else { 24 };
    for _ in 0..rounds {
        let (key, nonce): ([u8; KEY_LEN], [u8; NONCE_LEN]) = (rand::random(), rand::random());
        let data = random(rand::random_range(0..2200));
        let counter = random_counter(data.len());
        let expected = reference(state(&key, counter, &nonce), &data);
        if let Some(theirs) = theirs::<::chacha20::ChaCha20>(&key, &nonce, counter, &data) {
            assert_eq!(expected, theirs);
        }
        for tier in &tiers {
            let mut ours = data.clone();
            let mut state = state(&key, counter, &nonce);
            apply_keystream_with(*tier, &mut state, &mut ours);
            assert_eq!(ours, expected, "len {} counter {counter}", data.len());
        }

        let mut ours = data.clone();
        chacha20(&key, &nonce, counter, &mut ours).unwrap();
        assert_eq!(ours, expected);

        let xnonce: [u8; XNONCE_LEN] = rand::random();
        let expected = reference(xstate(&key, counter, &xnonce), &data);
        if let Some(theirs) = theirs::<::chacha20::XChaCha20>(&key, &xnonce, counter, &data) {
            assert_eq!(expected, theirs);
        }
        let mut ours = data.clone();
        xchacha20(&key, &xnonce, counter, &mut ours).unwrap();
        assert_eq!(ours, expected);
    }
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
