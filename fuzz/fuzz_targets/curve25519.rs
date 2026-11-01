//! Differential, Curve25519:
//!
//! - X25519 agrees with x25519-dalek on arbitrary scalars and u-coordinates,
//!   including non-canonical ones, and from the base point.
//! - Ed25519 keys and deterministic signatures are byte-identical to `ring`,
//!   `ring` verifies the public API's hedged signatures, and a signature with
//!   arbitrary bits of it and the key flipped is judged like `ring` judges
//!   it. The one allowed divergence: `ring` accepts non-canonical public
//!   keys, which RFC 8032 §5.1.3 (and we) reject.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ring::signature::{self as theirs, KeyPair as _};
use tachyon_crypto::fuzzing;
use tachyon_crypto::signature::{self as ours, KeyPair as _};

fuzz_target!(|input: ([u8; 32], [u8; 32], Vec<u8>, [u8; 32], [u8; 64])| {
    let (secret, u, msg, key_flips, sig_flips) = input;

    assert_eq!(
        fuzzing::x25519(&secret, &u),
        x25519_dalek::x25519(secret, u)
    );
    assert_eq!(
        fuzzing::x25519_base(&secret),
        x25519_dalek::x25519(secret, x25519_dalek::X25519_BASEPOINT_BYTES)
    );

    let ring_key = theirs::Ed25519KeyPair::from_seed_unchecked(&secret).unwrap();
    let our_key = ours::Ed25519KeyPair::from_seed_unchecked(&secret).unwrap();
    assert_eq!(
        our_key.public_key().as_ref(),
        ring_key.public_key().as_ref()
    );
    assert_eq!(
        fuzzing::ed25519_sign_deterministic(&secret, &msg),
        ring_key.sign(&msg).as_ref()
    );

    let mut public_key: [u8; 32] = our_key.public_key().as_ref().try_into().unwrap();
    let mut sig: [u8; 64] = our_key.sign(&msg).as_ref().try_into().unwrap();
    assert!(
        theirs::UnparsedPublicKey::new(&theirs::ED25519, &public_key)
            .verify(&msg, &sig)
            .is_ok()
    );
    public_key
        .iter_mut()
        .zip(key_flips)
        .for_each(|(b, f)| *b ^= f);
    sig.iter_mut().zip(sig_flips).for_each(|(b, f)| *b ^= f);

    let ours_ok = ours::UnparsedPublicKey::new(&ours::ED25519, &public_key)
        .verify(&msg, &sig)
        .is_ok();
    let ring_ok = theirs::UnparsedPublicKey::new(&theirs::ED25519, &public_key)
        .verify(&msg, &sig)
        .is_ok();
    if ours_ok != ring_ok {
        let r: [u8; 32] = sig[..32].try_into().unwrap();
        assert!(
            ring_ok && fuzzing::ed25519_stricter_than_ring(&public_key, &r),
            "unexplained divergence"
        );
    }
});
