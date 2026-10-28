//! ML-KEM-512, -768 and -1024 against aws-lc-rs (AWS-LC's ML-KEM):
//!
//! - each side decapsulates the other's encapsulations to the same secret,
//!   ours from a fuzzer-chosen `(d, z, m)`;
//! - a ciphertext with arbitrary bits flipped decapsulates to the same
//!   implicitly rejected secret for both;
//! - an encapsulation key with bits flipped is valid for both or neither
//!   (FIPS 203 §7.2's modulus check, which aws-lc-rs runs on encapsulation);
//! - a decapsulation key with bits flipped is valid for us exactly when the
//!   flips miss its `ek` and `H(ek)` (§7.3's hash check), and then
//!   decapsulates as aws-lc-rs's does, whatever its `dk_PKE` and `z`.

#![no_main]

use aws_lc_rs::kem as theirs;
use libfuzzer_sys::fuzz_target;
use tachyon_crypto::fuzzing;
use tachyon_crypto::kem as ours;

fn flip(bytes: &mut [u8], flips: &[u8]) {
    bytes.iter_mut().zip(flips).for_each(|(b, f)| *b ^= f);
}

fuzz_target!(|input: (u8, [u8; 32], [u8; 32], [u8; 32], Vec<u8>)| {
    let (set, d, z, m, flips) = input;
    let (our_alg, their_alg) = match set % 3 {
        0 => (&ours::ML_KEM_512, &theirs::ML_KEM_512),
        1 => (&ours::ML_KEM_768, &theirs::ML_KEM_768),
        _ => (&ours::ML_KEM_1024, &theirs::ML_KEM_1024),
    };
    let dk = fuzzing::ml_kem_keygen(our_alg, &d, &z).unwrap();
    let dk_bytes = dk.key_bytes().unwrap();
    let dk_bytes = dk_bytes.as_ref();
    let their_dk = theirs::DecapsulationKey::new(their_alg, dk_bytes).unwrap();
    let ek_bytes = dk.encapsulation_key().unwrap().key_bytes().unwrap();
    let ek_bytes = ek_bytes.as_ref();
    let ek = ours::EncapsulationKey::new(our_alg, ek_bytes).unwrap();
    let their_ek = theirs::EncapsulationKey::new(their_alg, ek_bytes).unwrap();

    let (ct, secret) = fuzzing::ml_kem_encapsulate(&ek, &m).unwrap();
    let theirs_out = their_dk.decapsulate(ct.as_ref().into()).unwrap();
    assert_eq!(theirs_out.as_ref(), secret.as_ref());
    let (their_ct, their_secret) = their_ek.encapsulate().unwrap();
    let ours_out = dk.decapsulate(their_ct.as_ref().into()).unwrap();
    assert_eq!(ours_out.as_ref(), their_secret.as_ref());

    let mut bent = ct.as_ref().to_vec();
    flip(&mut bent, &flips);
    let ours_out = dk.decapsulate(bent[..].into()).unwrap();
    let theirs_out = their_dk.decapsulate(bent[..].into()).unwrap();
    assert_eq!(ours_out.as_ref(), theirs_out.as_ref(), "implicit rejection");

    let mut bent = ek_bytes.to_vec();
    flip(&mut bent, &flips);
    // aws-lc-rs runs the modulus check when encapsulating, not parsing.
    let theirs_ok = theirs::EncapsulationKey::new(their_alg, &bent)
        .and_then(|ek| ek.encapsulate().map_err(Into::into))
        .is_ok();
    assert_eq!(
        ours::EncapsulationKey::new(our_alg, &bent).is_ok(),
        theirs_ok,
        "encapsulation key validity"
    );

    // `dk = dk_PKE || ek || H(ek) || z`.
    let mut bent = dk_bytes.to_vec();
    flip(&mut bent, &flips);
    let ek_start = dk_bytes.len() - ek_bytes.len() - 64;
    let checked = ek_start..ek_start + ek_bytes.len() + 32;
    let intact = checked.clone().all(|i| bent[i] == dk_bytes[i]);
    let Ok(bent_dk) = ours::DecapsulationKey::new(our_alg, &bent) else {
        assert!(!intact, "decapsulation key rejected");
        return;
    };
    assert!(intact, "decapsulation key accepted");
    let their_bent_dk = theirs::DecapsulationKey::new(their_alg, &bent).unwrap();
    let ours_out = bent_dk.decapsulate(ct.as_ref().into()).unwrap();
    let theirs_out = their_bent_dk.decapsulate(ct.as_ref().into()).unwrap();
    assert_eq!(ours_out.as_ref(), theirs_out.as_ref());
});
