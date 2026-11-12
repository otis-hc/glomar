//! ML-DSA-44, -65 and -87 against aws-lc-rs (AWS-LC's ML-DSA):
//!
//! - keys from the same seed are byte-identical, public and expanded
//!   private;
//! - each side verifies the other's signatures, ours with a fuzzer-chosen
//!   `rnd`;
//! - a signature, message and public key with arbitrary bits flipped
//!   verify for both or neither;
//! - an expanded private key with bits flipped is valid exactly when the
//!   flips only touch `K` (bytes 32 to 63), which the public key does not
//!   depend on (FIPS 204 Algorithms 6, 24).

#![no_main]

use aws_lc_rs::encoding::AsRawBytes as _;
use aws_lc_rs::signature::{self as theirs, KeyPair as _};
use glomar::encoding::{AsRawBytes as _, PqdsaPrivateKeyRaw};
use glomar::fuzzing;
use glomar::signature::{self as ours, KeyPair as _};
use libfuzzer_sys::fuzz_target;

fn flip(bytes: &mut [u8], flips: &[u8]) {
    bytes.iter_mut().zip(flips).for_each(|(b, f)| *b ^= f);
}

fuzz_target!(|input: (u8, [u8; 32], [u8; 32], Vec<u8>, Vec<u8>)| {
    let (set, seed, rnd, msg, flips) = input;
    let (our_alg, our_verify, their_alg, their_verify) = match set % 3 {
        0 => (
            &ours::ML_DSA_44_SIGNING,
            &ours::ML_DSA_44,
            &theirs::ML_DSA_44_SIGNING,
            &theirs::ML_DSA_44,
        ),
        1 => (
            &ours::ML_DSA_65_SIGNING,
            &ours::ML_DSA_65,
            &theirs::ML_DSA_65_SIGNING,
            &theirs::ML_DSA_65,
        ),
        _ => (
            &ours::ML_DSA_87_SIGNING,
            &ours::ML_DSA_87,
            &theirs::ML_DSA_87_SIGNING,
            &theirs::ML_DSA_87,
        ),
    };
    let key = ours::PqdsaKeyPair::from_seed(our_alg, &seed).unwrap();
    let their_key = theirs::PqdsaKeyPair::from_seed(their_alg, &seed).unwrap();
    let public_key = key.public_key().as_ref();
    assert_eq!(public_key, their_key.public_key().as_ref());
    let private_key: PqdsaPrivateKeyRaw<'_> = key.private_key().as_raw_bytes().unwrap();
    let private_key = private_key.as_ref();
    let their_private_key = their_key.private_key().as_raw_bytes().unwrap();
    assert_eq!(private_key, their_private_key.as_ref());

    let mut sig = vec![0; our_alg.signature_len()];
    assert!(fuzzing::pqdsa_sign(&key, &msg, &rnd, &mut sig));
    let theirs_ok = theirs::UnparsedPublicKey::new(their_verify, public_key).verify(&msg, &sig);
    assert!(theirs_ok.is_ok());
    let mut their_sig = vec![0; our_alg.signature_len()];
    their_key.sign(&msg, &mut their_sig).unwrap();
    let ours_ok = ours::UnparsedPublicKey::new(our_verify, public_key).verify(&msg, &their_sig);
    assert!(ours_ok.is_ok());

    let (mut bent_sig, mut bent_msg, mut bent_pk) = (sig, msg, public_key.to_vec());
    flip(&mut bent_sig, &flips);
    let rest = flips.get(bent_sig.len()..).unwrap_or_default();
    flip(&mut bent_msg, rest);
    flip(&mut bent_pk, rest.get(bent_msg.len()..).unwrap_or_default());
    let ours_ok = ours::UnparsedPublicKey::new(our_verify, &bent_pk)
        .verify(&bent_msg, &bent_sig)
        .is_ok();
    let theirs_ok = theirs::UnparsedPublicKey::new(their_verify, &bent_pk)
        .verify(&bent_msg, &bent_sig)
        .is_ok();
    assert_eq!(ours_ok, theirs_ok, "verification of a flipped signature");

    let mut bent = private_key.to_vec();
    flip(&mut bent, &flips);
    let only_k = bent
        .iter()
        .zip(private_key)
        .enumerate()
        .all(|(i, (a, b))| a == b || (32..64).contains(&i));
    assert_eq!(
        ours::PqdsaKeyPair::from_raw_private_key(our_alg, &bent).is_ok(),
        only_k,
        "expanded private key validity"
    );
});
