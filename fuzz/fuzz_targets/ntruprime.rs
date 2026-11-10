//! Streamlined NTRU Prime and NTRU `LPRime`, every round-3 parameter set.
//! No audited NTRU Prime exists to compare against, so these are the
//! scheme's own invariants, on a fuzzer-chosen key and encapsulation seed:
//!
//! - the secret key restored from its bytes decapsulates to the encapsulated
//!   secret, as the generated key does;
//! - a ciphertext with bits flipped decapsulates, deterministically, to a
//!   different secret (the session key hashes the ciphertext);
//! - an encapsulation key with bits flipped, if accepted, encodes back to
//!   the same bytes and can be encapsulated to;
//! - a secret key with bits flipped is accepted exactly when the flips miss
//!   its public key and `Hash4(pk)`, and flips confined to `rho`, used only
//!   for implicit rejection, leave decapsulation of a valid ciphertext as is.

#![no_main]

use glomar::fuzzing;
use glomar::kem::{self, DecapsulationKey, EncapsulationKey};
use libfuzzer_sys::fuzz_target;

const ALGS: [&kem::Algorithm; 12] = [
    &kem::SNTRUP_653,
    &kem::SNTRUP_761,
    &kem::SNTRUP_857,
    &kem::SNTRUP_953,
    &kem::SNTRUP_1013,
    &kem::SNTRUP_1277,
    &kem::NTRULPR_653,
    &kem::NTRULPR_761,
    &kem::NTRULPR_857,
    &kem::NTRULPR_953,
    &kem::NTRULPR_1013,
    &kem::NTRULPR_1277,
];

/// XORs `flips` in from `at`, wrapping, so short inputs reach every byte.
fn flip(bytes: &mut [u8], at: u16, flips: &[u8]) {
    let len = bytes.len();
    for (i, f) in flips.iter().enumerate().take(len) {
        bytes[(usize::from(at) + i) % len] ^= f;
    }
}

fuzz_target!(|input: (u8, [u8; 32], [u8; 32], u16, Vec<u8>)| {
    let (set, seed, m, at, flips) = input;
    let alg = ALGS[usize::from(set) % ALGS.len()];
    let dk = DecapsulationKey::from_seed(alg, &seed).unwrap();
    let sk = dk.key_bytes().unwrap();
    let sk = sk.as_ref();
    let restored = DecapsulationKey::new(alg, sk).unwrap();
    let pk = dk.encapsulation_key().unwrap().key_bytes().unwrap();
    let pk = pk.as_ref();
    let ek = EncapsulationKey::new(alg, pk).unwrap();

    let (ct, secret) = fuzzing::kem_encapsulate(&ek, &m).unwrap();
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
    if let Ok(bent_ek) = EncapsulationKey::new(alg, &bent) {
        assert_eq!(bent_ek.key_bytes().unwrap().as_ref(), &bent[..]);
        fuzzing::kem_encapsulate(&bent_ek, &m).unwrap();
    }

    // `sk = secret || pk || rho || Hash4(pk)`.
    let pk_start = sk.windows(pk.len()).position(|w| w == pk).unwrap();
    let checked = pk_start..pk_start + pk.len();
    let rho = checked.end..sk.len() - 32;
    let mut bent = sk.to_vec();
    flip(&mut bent, at, &flips);
    let changed: Vec<usize> = (0..sk.len()).filter(|&i| bent[i] != sk[i]).collect();
    let intact = !changed.iter().any(|i| checked.contains(i) || *i >= rho.end);
    let Ok(bent_dk) = DecapsulationKey::new(alg, &bent) else {
        assert!(!intact, "secret key rejected");
        return;
    };
    assert!(intact, "secret key accepted");
    let out = bent_dk.decapsulate(ct.as_ref().into()).unwrap();
    if changed.iter().all(|i| rho.contains(i)) {
        assert_eq!(out.as_ref(), secret.as_ref(), "rho only");
    }
});
