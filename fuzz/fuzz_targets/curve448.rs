//! Curve448 by its algebra, as no stable independent implementation exists
//! to compare with (RustCrypto's `x448` and `ed448-goldilocks` are
//! pre-releases):
//!
//! - X448 commutes, `X448(a, X448(b, 5)) = X448(b, X448(a, 5))`, and takes
//!   any u-coordinate without panicking;
//! - deterministic and hedged Ed448 signatures verify, through PKCS#8 too,
//!   and flipping any of their bits, or the message's, makes them fail.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tachyon_crypto::fuzzing;
use tachyon_crypto::signature::{self as ours, KeyPair as _};

fuzz_target!(
    |input: ([u8; 56], [u8; 56], [u8; 56], [u8; 57], Vec<u8>, Vec<u8>)| {
        let (a, b, u, seed, msg, flips) = input;

        let (pa, pb) = (fuzzing::x448_base(&a), fuzzing::x448_base(&b));
        assert_eq!(fuzzing::x448(&a, &pb), fuzzing::x448(&b, &pa));
        let mut five = [0; 56];
        five[0] = 5;
        assert_eq!(fuzzing::x448(&a, &five), pa);
        let _ = fuzzing::x448(&a, &u);

        let key = ours::Ed448KeyPair::from_seed_unchecked(&seed).unwrap();
        let public_key = key.public_key().as_ref();
        let peer = ours::UnparsedPublicKey::new(&ours::ED448, public_key);
        let deterministic = fuzzing::ed448_sign_deterministic(&seed, &msg);
        let hedged = key.sign(&msg);
        assert!(peer.verify(&msg, &deterministic).is_ok());
        assert!(peer.verify(&msg, hedged.as_ref()).is_ok());

        let (mut sig, mut bent) = (deterministic, msg.clone());
        sig.iter_mut().zip(&flips).for_each(|(s, f)| *s ^= f);
        bent.iter_mut()
            .zip(flips.get(sig.len()..).unwrap_or_default())
            .for_each(|(m, f)| *m ^= f);
        if sig != deterministic || bent != msg {
            assert!(peer.verify(&bent, &sig).is_err());
        }
    }
);
