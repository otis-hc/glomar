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

/// `step_back` undoes `step` at every step.
#[test]
fn steps_invert() {
    for t in 0..80 {
        let v: [u32; 5] = rand::random();
        let w: u32 = rand::random();
        assert_eq!(step_back(step(v, t, w), t, w), v, "step {t}");
    }
}
