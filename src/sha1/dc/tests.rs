use super::*;
use std::vec::Vec;

fn prefix(n: u8) -> Vec<u8> {
    let path = std::format!(
        "{}/vectors/sha1dc/shattered-{n}.prefix",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(path).unwrap()
}

fn sha1dc(msg: &[u8]) -> ([u8; 20], bool) {
    let mut h = Sha1Dc::new();
    h.update(msg);
    h.finish()
}

/// Both halves of `SHAttered` (the first 320 bytes of its PDFs, where the
/// colliding blocks are) collide under plain SHA-1 and are both caught, and
/// so is any message that goes on from them.
#[test]
fn shattered() {
    let (one, two) = (prefix(1), prefix(2));
    assert_ne!(one, two);
    let plain = |msg: &[u8]| {
        let mut h = super::super::Sha1::new();
        h.update(msg);
        h.finish()
    };
    assert_eq!(plain(&one), plain(&two));
    for msg in [&one, &two] {
        assert_eq!(sha1dc(msg), (plain(msg), true));
        let longer = [&msg[..], b"and more"].concat();
        assert!(sha1dc(&longer).1);
        // What the public API makes of the verdict.
        assert!(crate::digest::sha1_checked(msg).is_err());
        assert!(crate::digest::sha1_checked(&msg[..64]).is_ok());
    }
}

/// Random messages, fed in two random pieces, hash as plain SHA-1 does and
/// are never flagged.
#[test]
fn plain_sha1_otherwise() {
    for _ in 0..500 {
        let msg: Vec<u8> = (0..rand::random_range(0..400))
            .map(|_| rand::random())
            .collect();
        let cut = rand::random_range(0..=msg.len());
        let mut h = Sha1Dc::new();
        h.update(&msg[..cut]);
        h.update(&msg[cut..]);
        let theirs = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, &msg);
        assert_eq!(h.finish(), (theirs.as_ref().try_into().unwrap(), false));
    }
}

/// Under an unchanged message, recompression from either saved state walks
/// back to the input chaining value and forward to the output.
#[test]
fn recompression_inverts() {
    let (ihv, w): ([u32; 5], [u32; 80]) = (rand::random(), expand(&rand::random()));
    let out = &mut ihv.clone();
    let states = forward!(out, w);
    let same = [0; 80];
    assert_eq!(recompress::<58>(states[0], &w, &same), *out);
    assert_eq!(recompress::<65>(states[1], &w, &same), *out);
}

/// The AVX2 expansion, of block pairs and of a lone block, and the portable
/// one compress alike and both catch `SHAttered`.
#[test]
fn tiers_agree() {
    let random: Vec<u8> = (0..64 * rand::random_range(1..8))
        .map(|_| rand::random())
        .collect();
    for (msg, attack) in [(prefix(1), true), (prefix(2), true), (random, false)] {
        let blocks = msg.as_chunks::<64>().0;
        let run = |avx2| {
            let mut ihv = IV;
            (compress_blocks(avx2, &mut ihv, blocks), ihv)
        };
        let portable = run(None);
        assert_eq!(portable.0, attack);
        assert_eq!(run(Sha1Avx2::get()), portable);
    }
}
