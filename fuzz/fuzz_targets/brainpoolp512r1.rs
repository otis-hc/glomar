//! Self-consistency on brainpoolP512r1, which no RustCrypto crate implements
//! (P256r1 and P384r1 have differential targets): ECDH agrees from both
//! sides, deterministic RFC 6979 signatures and the public API's hedged ones
//! verify, and a signature or message with any bit flipped does not.

#![no_main]

use glomar::agreement::{self, PrivateKey};
use glomar::fuzzing::{self, Curve};
use glomar::rand::SystemRandom;
use glomar::signature::{self as ours, KeyPair as _};
use libfuzzer_sys::fuzz_target;

const LEN: usize = 64;

fn public_key(d: &[u8; LEN]) -> Option<Vec<u8>> {
    let key = PrivateKey::from_private_key(&agreement::ECDH_BRAINPOOLP512R1, d).ok()?;
    Some(key.compute_public_key().ok()?.as_ref().to_vec())
}

fn flip(bytes: &mut [u8], flips: &[u8]) -> bool {
    bytes.iter_mut().zip(flips).for_each(|(b, f)| *b ^= f);
    flips.iter().take(bytes.len()).any(|&f| f != 0)
}

fuzz_target!(|input: ([u8; LEN], [u8; LEN], Vec<u8>, Vec<u8>)| {
    let (d, e, msg, flips) = input;
    let (Some(d_public), Some(e_public)) = (public_key(&d), public_key(&e)) else {
        return;
    };
    let (mut de, mut ed) = ([0; LEN], [0; LEN]);
    assert!(fuzzing::ecdh(
        Curve::BrainpoolP512R1,
        &d,
        &e_public,
        &mut de
    ));
    assert!(fuzzing::ecdh(
        Curve::BrainpoolP512R1,
        &e,
        &d_public,
        &mut ed
    ));
    assert_eq!(de, ed, "ECDH");

    let (mut r, mut s) = ([0u8; LEN], [0u8; LEN]);
    let sign = |r: &mut [u8], s: &mut [u8]| {
        fuzzing::ecdsa_sign_deterministic(Curve::BrainpoolP512R1, &d, &msg, r, s)
    };
    assert!(sign(&mut r, &mut s));
    let deterministic = [r, s].concat();
    assert!(sign(&mut r, &mut s));
    assert_eq!([r, s].concat(), deterministic, "RFC 6979 is deterministic");
    let verifier =
        ours::UnparsedPublicKey::new(&ours::ECDSA_BRAINPOOLP512R1_SHA512_FIXED, &d_public);
    assert!(verifier.verify(&msg, &deterministic).is_ok());

    let rng = SystemRandom::new();
    let key_pair = ours::EcdsaKeyPair::from_private_key_and_public_key(
        &ours::ECDSA_BRAINPOOLP512R1_SHA512_FIXED_SIGNING,
        &d,
        &d_public,
        &rng,
    )
    .unwrap();
    assert_eq!(key_pair.public_key().as_ref(), &d_public[..]);
    let hedged = key_pair.sign(&rng, &msg).unwrap();
    assert!(verifier.verify(&msg, hedged.as_ref()).is_ok());

    let (mut sig, mut bent_msg) = (deterministic, msg.clone());
    let changed =
        flip(&mut sig, &flips) | flip(&mut bent_msg, flips.get(sig.len()..).unwrap_or_default());
    assert_eq!(
        verifier.verify(&bent_msg, &sig).is_ok(),
        !changed,
        "flipped signature"
    );
});
