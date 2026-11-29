use super::*;
use crate::test_vectors::text;
use std::{format, string::String, vec::Vec};

trait Cipher<const N: usize> {
    fn new(key: &[u8; N]) -> Self;
    fn encrypt(&self, tier: ThreefishTier, tweak: &[u8; TWEAK_LEN], block: &mut [u8; N]);
    fn decrypt(&self, tier: ThreefishTier, tweak: &[u8; TWEAK_LEN], block: &mut [u8; N]);
}

macro_rules! cipher {
    ($t:ty, $n:literal) => {
        impl Cipher<$n> for $t {
            fn new(key: &[u8; $n]) -> Self {
                <$t>::new(key)
            }
            fn encrypt(&self, tier: ThreefishTier, tweak: &[u8; TWEAK_LEN], block: &mut [u8; $n]) {
                self.encrypt_with(tier, tweak, block);
            }
            fn decrypt(&self, tier: ThreefishTier, tweak: &[u8; TWEAK_LEN], block: &mut [u8; $n]) {
                self.decrypt_with(tier, tweak, block);
            }
        }
    };
}
cipher!(Threefish256, 32);
cipher!(Threefish512, 64);
cipher!(Threefish1024, 128);

/// The words under each label of one `:Threefish-<bits>:` trace.
struct Trace {
    bits: u32,
    sections: Vec<(String, Vec<u64>)>,
}

impl Trace {
    fn bytes(&self, label: &str) -> Vec<u8> {
        let (_, words) = self.sections.iter().find(|(l, _)| l == label).unwrap();
        words.iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    /// Encrypts the input to the state after the last key injection, and
    /// back.
    fn check<C: Cipher<N>, const N: usize>(&self) {
        let groups = if N == 128 { 20 } else { 18 };
        let ciphertext = self.bytes(&format!("[state after key injection #{groups}]="));
        let tweak = self.bytes("Tweak:").try_into().unwrap();
        let cipher = C::new(&self.bytes("Key words:").try_into().unwrap());
        let plaintext: [u8; N] = self.bytes("Input block (words):").try_into().unwrap();
        for tier in ThreefishTier::available() {
            let mut block = plaintext;
            cipher.encrypt(tier, &tweak, &mut block);
            assert_eq!(block.to_vec(), ciphertext, "Threefish-{}", self.bits);
            cipher.decrypt(tier, &tweak, &mut block);
            assert_eq!(block, plaintext);
        }
    }
}

/// The Threefish traces in the Skein team's
/// `skein_golden_kat_short_internals.txt`. Words are written
/// `HHHHHHHH.LLLLLLLL`; `:`-led lines open a trace (or a Skein one, skipped)
/// or name a state, indented `...:` lines name inputs.
fn traces() -> Vec<Trace> {
    let mut out: Vec<Trace> = Vec::new();
    let mut in_threefish = false;
    for line in text("skein/skein_golden_kat_short_internals.txt").lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix(":Threefish-") {
            let (bits, label) = rest.split_once(':').unwrap();
            if label.contains("encryption") {
                let bits = bits.parse().unwrap();
                out.push(Trace {
                    bits,
                    sections: Vec::new(),
                });
            }
            in_threefish = true;
            let sections = &mut out.last_mut().unwrap().sections;
            sections.push((label.trim().into(), Vec::new()));
            continue;
        }
        if line.starts_with(':') {
            in_threefish = false;
        }
        if !in_threefish {
            continue;
        }
        let sections = &mut out.last_mut().unwrap().sections;
        if line.ends_with(':') {
            sections.push((line.into(), Vec::new()));
        } else if let Some(words) = line
            .split_whitespace()
            .map(|w| {
                let (high, low) = w
                    .split_once('.')
                    .filter(|(h, l)| h.len() == 8 && l.len() == 8)?;
                u64::from_str_radix(&format!("{high}{low}"), 16).ok()
            })
            .collect::<Option<Vec<_>>>()
        {
            sections.last_mut().unwrap().1.extend(words);
        }
    }
    out
}

#[test]
fn known_answers() {
    let traces = traces();
    for trace in &traces {
        match trace.bits {
            256 => trace.check::<Threefish256, 32>(),
            512 => trace.check::<Threefish512, 64>(),
            1024 => trace.check::<Threefish1024, 128>(),
            bits => panic!("Threefish-{bits}"),
        }
    }
    assert_eq!(traces.len(), 6);
}

#[test]
fn random_round_trips() {
    fn round_trip<C: Cipher<N>, const N: usize>() {
        let cipher = C::new(&rand::random());
        let (tweak, plaintext): ([u8; TWEAK_LEN], [u8; N]) = rand::random();
        let mut other_tweak = tweak;
        other_tweak[rand::random_range(..TWEAK_LEN)] ^= 1 << rand::random_range(0..8);
        let mut expected = None;
        for tier in ThreefishTier::available() {
            let (mut block, mut other) = (plaintext, plaintext);
            cipher.encrypt(tier, &tweak, &mut block);
            cipher.encrypt(tier, &other_tweak, &mut other);
            assert_ne!(block, plaintext);
            assert_ne!(block, other);
            assert_eq!(*expected.get_or_insert(block), block);
            cipher.decrypt(tier, &tweak, &mut block);
            assert_eq!(block, plaintext);
        }
    }
    round_trip::<Threefish256, 32>();
    round_trip::<Threefish512, 64>();
    round_trip::<Threefish1024, 128>();
}
