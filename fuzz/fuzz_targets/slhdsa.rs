//! SLH-DSA by its algebra, on all twelve parameter sets, as no audited
//! independent implementation exists to compare with (aws-lc-rs has none;
//! RustCrypto's `slh-dsa` is a pre-release):
//!
//! - a key from a seed survives its raw private key and PKCS#8;
//! - a signature with a fuzzer-chosen `addrnd` verifies, and flipping any
//!   of its bits, the message's or the public key's makes it fail.
//!
//! The "s" sets sign slowly: expect a few executions a second.

#![no_main]

use glomar::encoding::{AsRawBytes as _, PqdsaPrivateKeyRaw};
use glomar::fuzzing;
use glomar::signature::{self as ours, KeyPair as _};
use libfuzzer_sys::fuzz_target;

const SETS: [(
    &ours::PqdsaSigningAlgorithm,
    &ours::PqdsaVerificationAlgorithm,
); 12] = [
    (&ours::SLH_DSA_SHA2_128S_SIGNING, &ours::SLH_DSA_SHA2_128S),
    (&ours::SLH_DSA_SHA2_128F_SIGNING, &ours::SLH_DSA_SHA2_128F),
    (&ours::SLH_DSA_SHA2_192S_SIGNING, &ours::SLH_DSA_SHA2_192S),
    (&ours::SLH_DSA_SHA2_192F_SIGNING, &ours::SLH_DSA_SHA2_192F),
    (&ours::SLH_DSA_SHA2_256S_SIGNING, &ours::SLH_DSA_SHA2_256S),
    (&ours::SLH_DSA_SHA2_256F_SIGNING, &ours::SLH_DSA_SHA2_256F),
    (&ours::SLH_DSA_SHAKE_128S_SIGNING, &ours::SLH_DSA_SHAKE_128S),
    (&ours::SLH_DSA_SHAKE_128F_SIGNING, &ours::SLH_DSA_SHAKE_128F),
    (&ours::SLH_DSA_SHAKE_192S_SIGNING, &ours::SLH_DSA_SHAKE_192S),
    (&ours::SLH_DSA_SHAKE_192F_SIGNING, &ours::SLH_DSA_SHAKE_192F),
    (&ours::SLH_DSA_SHAKE_256S_SIGNING, &ours::SLH_DSA_SHAKE_256S),
    (&ours::SLH_DSA_SHAKE_256F_SIGNING, &ours::SLH_DSA_SHAKE_256F),
];

fn flip(bytes: &mut [u8], flips: &[u8]) {
    bytes.iter_mut().zip(flips).for_each(|(b, f)| *b ^= f);
}

fuzz_target!(|input: (u8, [u8; 96], [u8; 32], Vec<u8>, Vec<u8>)| {
    let (set, seed, addrnd, msg, flips) = input;
    let (alg, verify) = SETS[usize::from(set) % SETS.len()];
    let key = ours::PqdsaKeyPair::from_seed(alg, &seed[..alg.seed_len()]).unwrap();
    let public_key = key.public_key().as_ref();
    let raw: PqdsaPrivateKeyRaw<'_> = key.private_key().as_raw_bytes().unwrap();
    let restored = ours::PqdsaKeyPair::from_raw_private_key(alg, raw.as_ref()).unwrap();
    assert_eq!(restored.public_key().as_ref(), public_key);
    let restored = ours::PqdsaKeyPair::from_pkcs8(alg, key.to_pkcs8v1().unwrap().as_ref()).unwrap();
    assert_eq!(restored.public_key().as_ref(), public_key);

    // `n` is half the public key.
    let addrnd = &addrnd[..public_key.len() / 2];
    let mut sig = vec![0; alg.signature_len()];
    assert!(fuzzing::pqdsa_sign(&key, &msg, addrnd, &mut sig));
    let peer = ours::UnparsedPublicKey::new(verify, public_key);
    assert!(peer.verify(&msg, &sig).is_ok());

    let (mut bent_sig, mut bent_msg, mut bent_pk) = (sig.clone(), msg.clone(), public_key.to_vec());
    flip(&mut bent_sig, &flips);
    let rest = flips.get(sig.len()..).unwrap_or_default();
    flip(&mut bent_msg, rest);
    flip(&mut bent_pk, rest.get(msg.len()..).unwrap_or_default());
    if bent_sig != sig || bent_msg != msg || bent_pk != public_key {
        let peer = ours::UnparsedPublicKey::new(verify, &bent_pk);
        assert!(peer.verify(&bent_msg, &bent_sig).is_err());
    }
});
