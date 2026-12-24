//! UOV by its algebra, on all four parameter sets, as no audited independent
//! implementation exists to compare with:
//!
//! - a key from a seed survives its raw private key;
//! - a signature with a fuzzer-chosen salt verifies, and flipping any of its
//!   bits, the message's or the public key's seed makes it fail. Not `P3`'s:
//!   an entry whose coefficient `s_i s_j` is zero leaves `P(s)` as it was.

#![no_main]

use glomar::encoding::{AsRawBytes as _, PqdsaSeedRaw};
use glomar::fuzzing;
use glomar::signature as ours;
use libfuzzer_sys::fuzz_target;

const SETS: [(&ours::UovSigningAlgorithm, &ours::UovVerificationAlgorithm); 4] = [
    (&ours::UOV_IP_SIGNING, &ours::UOV_IP),
    (&ours::UOV_IS_SIGNING, &ours::UOV_IS),
    (&ours::UOV_III_SIGNING, &ours::UOV_III),
    (&ours::UOV_V_SIGNING, &ours::UOV_V),
];
const PUBLIC_SEED_LEN: usize = 16;

fn flip(bytes: &mut [u8], flips: &[u8]) {
    bytes.iter_mut().zip(flips).for_each(|(b, f)| *b ^= f);
}

fuzz_target!(|input: (u8, [u8; 32], [u8; 16], Vec<u8>, Vec<u8>)| {
    let (set, seed, salt, msg, flips) = input;
    let (alg, verify) = SETS[usize::from(set) % SETS.len()];
    let key = ours::UovKeyPair::from_seed(alg, &seed).unwrap();
    let mut public_key = vec![0; alg.public_key_len()];
    key.public_key(&mut public_key).unwrap();
    let raw: PqdsaSeedRaw<'_> = key.private_key().as_raw_bytes().unwrap();
    let restored = ours::UovKeyPair::from_seed(alg, raw.as_ref()).unwrap();
    let mut restored_public_key = vec![0; alg.public_key_len()];
    restored.public_key(&mut restored_public_key).unwrap();
    assert_eq!(restored_public_key, public_key);

    let mut sig = vec![0; alg.signature_len()];
    assert!(fuzzing::uov_sign(&key, &msg, &salt, &mut sig));
    let peer = ours::UnparsedPublicKey::new(verify, &public_key);
    assert!(peer.verify(&msg, &sig).is_ok());

    let (mut bent_sig, mut bent_msg, mut bent_pk) = (sig.clone(), msg.clone(), public_key.clone());
    flip(&mut bent_sig, &flips);
    let rest = flips.get(sig.len()..).unwrap_or_default();
    flip(&mut bent_msg, rest);
    let rest = rest.get(msg.len()..).unwrap_or_default();
    flip(&mut bent_pk[..PUBLIC_SEED_LEN], rest);
    if bent_sig != sig || bent_msg != msg || bent_pk != public_key {
        let peer = ours::UnparsedPublicKey::new(verify, &bent_pk);
        assert!(peer.verify(&bent_msg, &bent_sig).is_err());
    }
});
