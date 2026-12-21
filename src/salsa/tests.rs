use super::*;
use ::salsa20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use std::vec::Vec;

fn random(len: usize) -> Vec<u8> {
    (0..len).map(|_| rand::random()).collect()
}

/// A counter with room for `len` bytes: random, a few blocks below a carry
/// from the low word into the high one, or running up to the last block.
fn random_counter(len: usize) -> u64 {
    let blocks = u64::try_from(len.div_ceil(BLOCK_LEN)).unwrap();
    let room = u64::MAX - blocks.saturating_sub(1);
    match rand::random_range(0..3) {
        0 => rand::random_range(0..=room),
        1 => (rand::random_range(1..=u64::from(u32::MAX)) << 32) - rand::random_range(1..20),
        _ => room - rand::random_range(0..4.min(room)),
    }
}

/// `Salsa20`, `XSalsa20`, `HSalsa20` and every tier this build and CPU can
/// run agree with `RustCrypto`'s `salsa20` on random inputs whose lengths
/// cross each tier's group sizes, from counters that carry into the high
/// word mid-group.
#[test]
fn matches_rustcrypto() {
    let tiers = ChaChaTier::available();
    let random_lengths = (0..18).map(|_| rand::random_range(0..2200));
    for len in [0, 64, 65, 255, 256, 257].into_iter().chain(random_lengths) {
        let (key, nonce): ([u8; KEY_LEN], [u8; XNONCE_LEN]) = (rand::random(), rand::random());
        let data = random(len);
        let counter = random_counter(data.len());

        let mut theirs = data.clone();
        let mut cipher = ::salsa20::XSalsa20::new(&key.into(), &nonce.into());
        // `seek` takes a byte offset, which overflows `u64` for high counters.
        let full = cipher.try_seek(u128::from(counter) * 64).is_ok()
            && cipher.try_apply_keystream(&mut theirs).is_ok();
        let mut ours = data.clone();
        xsalsa20(&key, &nonce, counter, &mut ours).unwrap();
        if full {
            assert_eq!(ours, theirs, "len {} counter {counter:#x}", data.len());
        }

        let short: [u8; NONCE_LEN] = rand::random();
        let mut theirs = data.clone();
        let mut cipher = ::salsa20::Salsa20::new(&key.into(), &short.into());
        let full = cipher.try_seek(u128::from(counter) * 64).is_ok()
            && cipher.try_apply_keystream(&mut theirs).is_ok();
        let mut salsa = data.clone();
        salsa20(&key, &short, counter, &mut salsa).unwrap();
        if full {
            assert_eq!(
                salsa,
                theirs,
                "Salsa20 len {} counter {counter:#x}",
                data.len()
            );
        }

        let subkey = hsalsa20(&key, nonce.first_chunk().unwrap());
        let mut input = [0; 16];
        input[..8].copy_from_slice(&nonce[16..]);
        input[8..].copy_from_slice(&counter.to_le_bytes());
        for tier in &tiers {
            let mut theirs = data.clone();
            let mut state = state(&subkey, &input);
            apply_keystream_with(*tier, &mut state, &mut theirs);
            let used = u64::try_from(len.div_ceil(BLOCK_LEN)).unwrap();
            assert_eq!(super::counter(&state), counter.wrapping_add(used));
            assert_eq!(ours, theirs, "len {} counter {counter:#x}", data.len());
        }

        let input: [u8; 16] = rand::random();
        let theirs =
            ::salsa20::hsalsa::<::salsa20::cipher::consts::U10>((&key).into(), (&input).into());
        assert_eq!(hsalsa20(&key, &input), <[u8; KEY_LEN]>::from(theirs));
    }
}

/// `firstkey` from "Cryptography in `NaCl`": `HSalsa20` of an X25519
/// shared secret and zero input.
#[test]
fn hsalsa20_nacl_vector() {
    let shared = [
        0x4a, 0x5d, 0x9d, 0x5b, 0xa4, 0xce, 0x2d, 0xe1, 0x72, 0x8e, 0x3b, 0xf4, 0x80, 0x35, 0x0f,
        0x25, 0xe0, 0x7e, 0x21, 0xc9, 0x47, 0xd1, 0x9e, 0x33, 0x76, 0xf0, 0x9b, 0x3c, 0x1e, 0x16,
        0x17, 0x42,
    ];
    let firstkey = [
        0x1b, 0x27, 0x55, 0x64, 0x73, 0xe9, 0x85, 0xd4, 0x62, 0xcd, 0x51, 0x19, 0x7a, 0x9a, 0x46,
        0xc7, 0x60, 0x09, 0x54, 0x9e, 0xac, 0x64, 0x74, 0xf2, 0x06, 0xc4, 0xee, 0x08, 0x44, 0xf6,
        0x83, 0x89,
    ];
    assert_eq!(hsalsa20(&shared, &[0; 16]), firstkey);
}

/// The 64-bit block counter may reach `2^64 - 1` but not wrap.
#[test]
fn counter_does_not_wrap() {
    let (key, nonce): ([u8; KEY_LEN], [u8; XNONCE_LEN]) = (rand::random(), rand::random());
    let mut data = random(BLOCK_LEN + 1);
    let original = data.clone();
    assert!(xsalsa20(&key, &nonce, u64::MAX, &mut data[..BLOCK_LEN]).is_ok());
    let mut data_again = original.clone();
    assert!(xsalsa20(&key, &nonce, u64::MAX, &mut data_again).is_err());
    assert_eq!(data_again, original, "changed despite the error");
}
