//! HQC-1, HQC-3 and HQC-5. No audited HQC exists to compare against, so
//! these are the scheme's own invariants, on a fuzzer-chosen key seed and
//! encapsulation randomness (`m || salt`):
//!
//! - the decapsulation key restored from its bytes, the 32-byte seed,
//!   decapsulates to the encapsulated secret, as the generated key does;
//! - a ciphertext with bits flipped decapsulates, deterministically, to a
//!   different secret (implicit rejection hashes the ciphertext);
//! - an encapsulation key with bits flipped is accepted exactly when `s`'s
//!   bits past `n` stay clear, then encodes back to the same bytes and can
//!   be encapsulated to.

#![no_main]

use glomar::fuzzing;
use glomar::kem::{self, DecapsulationKey, EncapsulationKey};
use libfuzzer_sys::fuzz_target;

/// Each set, its `k + 16` bytes of encapsulation randomness, and the bits of
/// the encapsulation key's last byte past `n`.
const SETS: [(&kem::Algorithm, usize, u8); 3] = [
    (&kem::HQC_1, 32, 0xe0),
    (&kem::HQC_3, 40, 0xf8),
    (&kem::HQC_5, 48, 0xe0),
];

/// XORs `flips` in from `at`, wrapping, so short inputs reach every byte.
fn flip(bytes: &mut [u8], at: u16, flips: &[u8]) {
    let len = bytes.len();
    for (i, f) in flips.iter().enumerate().take(len) {
        bytes[(usize::from(at) + i) % len] ^= f;
    }
}

fuzz_target!(|input: (u8, [u8; 32], [u8; 48], u16, Vec<u8>)| {
    let (set, seed, randomness, at, flips) = input;
    let (alg, randomness_len, padding) = SETS[usize::from(set) % SETS.len()];
    let m = &randomness[..randomness_len];
    let dk = DecapsulationKey::from_seed(alg, &seed).unwrap();
    let dk_bytes = dk.key_bytes().unwrap();
    assert_eq!(dk_bytes.as_ref(), &seed[..]);
    let restored = DecapsulationKey::new(alg, dk_bytes.as_ref()).unwrap();
    let pk = dk.encapsulation_key().unwrap().key_bytes().unwrap();
    let pk = pk.as_ref();
    let ek = EncapsulationKey::new(alg, pk).unwrap();

    let (ct, secret) = fuzzing::kem_encapsulate(&ek, m).unwrap();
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
    let canonical = bent.last().unwrap() & padding == 0;
    let Ok(bent_ek) = EncapsulationKey::new(alg, &bent) else {
        assert!(!canonical, "encapsulation key rejected");
        return;
    };
    assert!(canonical, "encapsulation key accepted");
    assert_eq!(bent_ek.key_bytes().unwrap().as_ref(), &bent[..]);
    fuzzing::kem_encapsulate(&bent_ek, m).unwrap();
});
