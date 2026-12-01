//! FrodoKEM and eFrodoKEM. No audited Rust FrodoKEM exists to compare
//! against, so these are the scheme's own invariants, on a fuzzer-chosen key
//! seed and encapsulation randomness (`mu || salt`):
//!
//! - the decapsulation key restored from its bytes, the 32-byte seed,
//!   decapsulates to the encapsulated secret, as the generated key does;
//! - a ciphertext with bits flipped decapsulates, deterministically, to a
//!   different secret (implicit rejection);
//! - any encapsulation key of the right length is accepted, encodes back
//!   to the same bytes and can be encapsulated to.

#![no_main]

use glomar::fuzzing;
use glomar::kem::{self, DecapsulationKey, EncapsulationKey};
use libfuzzer_sys::fuzz_target;

/// Each set, its `len_sec / 8`, and whether it has a salt (`2 len_sec`).
const SETS: [(&kem::Algorithm, usize, bool); 12] = [
    (&kem::FRODOKEM_640_AES, 16, true),
    (&kem::FRODOKEM_640_SHAKE, 16, true),
    (&kem::FRODOKEM_976_AES, 24, true),
    (&kem::FRODOKEM_976_SHAKE, 24, true),
    (&kem::FRODOKEM_1344_AES, 32, true),
    (&kem::FRODOKEM_1344_SHAKE, 32, true),
    (&kem::EFRODOKEM_640_AES, 16, false),
    (&kem::EFRODOKEM_640_SHAKE, 16, false),
    (&kem::EFRODOKEM_976_AES, 24, false),
    (&kem::EFRODOKEM_976_SHAKE, 24, false),
    (&kem::EFRODOKEM_1344_AES, 32, false),
    (&kem::EFRODOKEM_1344_SHAKE, 32, false),
];

/// XORs `flips` in from `at`, wrapping, so short inputs reach every byte.
fn flip(bytes: &mut [u8], at: u16, flips: &[u8]) {
    let len = bytes.len();
    for (i, f) in flips.iter().enumerate().take(len) {
        bytes[(usize::from(at) + i) % len] ^= f;
    }
}

fuzz_target!(|input: (u8, [u8; 32], [u8; 96], u16, Vec<u8>)| {
    let (set, seed, randomness, at, flips) = input;
    let (alg, sec, salted) = SETS[usize::from(set) % SETS.len()];
    let dk = DecapsulationKey::from_seed(alg, &seed).unwrap();
    let dk_bytes = dk.key_bytes().unwrap();
    assert_eq!(dk_bytes.as_ref(), &seed[..]);
    let restored = DecapsulationKey::new(alg, dk_bytes.as_ref()).unwrap();
    let pk = dk.encapsulation_key().unwrap().key_bytes().unwrap();
    let pk = pk.as_ref();
    let ek = EncapsulationKey::new(alg, pk).unwrap();
    let mu_salt = &randomness[..if salted { 3 * sec } else { sec }];

    let (ct, secret) = fuzzing::kem_encapsulate(&ek, mu_salt).unwrap();
    assert_eq!(secret.as_ref().len(), sec);
    for dk in [&dk, &restored] {
        let out = dk.decapsulate(ct.as_ref().into()).unwrap();
        assert_eq!(out.as_ref(), secret.as_ref());
    }

    let mut bent = ct.as_ref().to_vec();
    flip(&mut bent, at, &flips);
    if bent != ct.as_ref() {
        let out = dk.decapsulate(bent[..].into()).unwrap();
        let again = restored.decapsulate(bent[..].into()).unwrap();
        assert_eq!(out.as_ref(), again.as_ref(), "implicit rejection");
        assert_ne!(out.as_ref(), secret.as_ref(), "bent ciphertext");
    }

    let mut bent = pk.to_vec();
    flip(&mut bent, at, &flips);
    let bent_ek = EncapsulationKey::new(alg, &bent).unwrap();
    assert_eq!(bent_ek.key_bytes().unwrap().as_ref(), &bent[..]);
    fuzzing::kem_encapsulate(&bent_ek, mu_salt).unwrap();
});
