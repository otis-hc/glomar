//! The differential checks of every Weierstrass target, against RustCrypto's
//! `elliptic-curves` crate for the curve:
//!
//! - private keys are valid (in `[1, n - 1]`) for both or neither;
//! - ECDH agrees with a valid peer, and with that peer's encoding flipped
//!   anywhere ours fails unless RustCrypto accepts it as an uncompressed point
//!   (ring and we take no compressed points);
//! - deterministic RFC 6979 signatures are byte-identical (modulo k256's
//!   low-`s` normalization), and RustCrypto verifies the public API's hedged
//!   ones;
//! - a signature and message with arbitrary bits flipped verify for both or
//!   neither.
//!
//! RustCrypto's k256 rejects high `s` (Bitcoin's rule); ECDSA validity does
//! not depend on it (`(r, s)` verifies exactly when `(r, n - s)` does), so
//! RustCrypto always sees the low-`s` form.

macro_rules! weierstrass_target {
    ($oracle:ident, $curve:ident, $len:literal, $verify:ident, $signing:ident) => {
        use tachyon_crypto::fuzzing::{self, Curve};
        use tachyon_crypto::rand::SystemRandom;
        use tachyon_crypto::signature::{self as ours, KeyPair as _};
        use $oracle::ecdsa::signature::{Signer as _, Verifier as _};
        use $oracle::elliptic_curve::sec1::ToSec1Point as _;

        /// `bytes` cut, or zero-extended on the left, to the curve's length.
        fn fixed(bytes: &[u8]) -> [u8; $len] {
            let mut out = [0; $len];
            for (o, b) in out.iter_mut().rev().zip(bytes.iter().rev()) {
                *o = *b;
            }
            out
        }

        fn flip(bytes: &mut [u8], flips: &[u8]) {
            bytes.iter_mut().zip(flips).for_each(|(b, f)| *b ^= f);
        }

        libfuzzer_sys::fuzz_target!(|input: (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>)| {
            let (d, e, msg, flips) = input;
            let (d, e) = (fixed(&d), fixed(&e));
            let mut shared = [0u8; $len];
            let theirs = $oracle::SecretKey::from_slice(&d).ok();
            let Ok(peer) = $oracle::SecretKey::from_slice(&e) else {
                return;
            };
            let peer_point = peer.public_key().to_sec1_point(false).as_bytes().to_vec();
            assert_eq!(
                fuzzing::ecdh(Curve::$curve, &d, &peer_point, &mut shared),
                theirs.is_some(),
                "private key validity"
            );
            let Some(theirs) = theirs else {
                return;
            };
            assert_eq!(
                shared[..],
                theirs.diffie_hellman(&peer.public_key()).raw_secret_bytes()[..]
            );

            let mut bent = peer_point.clone();
            flip(&mut bent, &flips);
            if fuzzing::ecdh(Curve::$curve, &d, &bent, &mut shared) {
                let point = $oracle::PublicKey::from_sec1_bytes(&bent).unwrap();
                assert_eq!(
                    shared[..],
                    theirs.diffie_hellman(&point).raw_secret_bytes()[..]
                );
            } else {
                assert!(
                    bent.first() != Some(&4) || $oracle::PublicKey::from_sec1_bytes(&bent).is_err()
                );
            }

            let signing_key = $oracle::ecdsa::SigningKey::from_slice(&d).unwrap();
            let theirs: $oracle::ecdsa::Signature = signing_key.sign(&msg);
            let (mut r, mut s) = ([0u8; $len], [0u8; $len]);
            assert!(fuzzing::ecdsa_sign_deterministic(
                Curve::$curve,
                &d,
                &msg,
                &mut r,
                &mut s
            ));
            let deterministic = [r, s].concat();
            let ours_sig = $oracle::ecdsa::Signature::from_slice(&deterministic).unwrap();
            assert_eq!(
                ours_sig.normalize_s().to_bytes(),
                theirs.normalize_s().to_bytes()
            );

            let public_key = signing_key
                .verifying_key()
                .to_sec1_point(false)
                .as_bytes()
                .to_vec();
            let rng = SystemRandom::new();
            let key_pair = ours::EcdsaKeyPair::from_private_key_and_public_key(
                &ours::$signing,
                &d,
                &public_key,
                &rng,
            )
            .unwrap();
            assert_eq!(key_pair.public_key().as_ref(), &public_key[..]);
            let hedged = key_pair.sign(&rng, &msg).unwrap();
            let hedged = $oracle::ecdsa::Signature::from_slice(hedged.as_ref()).unwrap();
            assert!(
                signing_key
                    .verifying_key()
                    .verify(&msg, &hedged.normalize_s())
                    .is_ok()
            );

            let (mut sig, mut bent_msg) = (deterministic, msg.clone());
            flip(&mut sig, &flips);
            flip(&mut bent_msg, flips.get(sig.len()..).unwrap_or_default());
            let ours_ok = ours::UnparsedPublicKey::new(&ours::$verify, &public_key)
                .verify(&bent_msg, &sig)
                .is_ok();
            let theirs_ok = $oracle::ecdsa::Signature::from_slice(&sig).is_ok_and(|sig| {
                let sig = sig.normalize_s();
                signing_key.verifying_key().verify(&bent_msg, &sig).is_ok()
            });
            assert_eq!(ours_ok, theirs_ok, "verification of a flipped signature");
        });
    };
}
