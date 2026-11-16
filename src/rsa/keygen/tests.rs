use super::*;
use crate::encoding::AsDer;
use crate::rand::SystemRandom;
use crate::signature::{self, KeyPair as _};
use std::vec::Vec;

/// `PRIMES` is the first 1024 odd primes, by a sieve, and `SQRT2` is
/// `⌊2^2047 × √2⌋ = ⌊√(2^4095)⌋`: `SQRT2² < 2^4095 < (SQRT2 + 1)²`.
#[test]
fn tables_are_right() {
    let mut composite = std::vec![false; 8200];
    let mut primes = Vec::new();
    for n in 2..composite.len() {
        if !composite[n] {
            primes.push(u64::try_from(n).unwrap());
            (n * n..composite.len())
                .step_by(n)
                .for_each(|m| composite[m] = true);
        }
    }
    assert_eq!(primes[1..1025], PRIMES);

    let square = |x: &[u64; 32]| {
        let mut out = [0; 64];
        bignum::mul_add(&mut out, x, x);
        out
    };
    let mut power = [0; 64];
    power[63] = 1 << 63;
    let mut above = SQRT2;
    above[0] += 1;
    assert_eq!(bignum::less_than(&square(&SQRT2), &power).bit(), 1);
    assert_eq!(bignum::less_than(&power, &square(&above)).bit(), 1);
}

/// A generated key's PKCS#8 document reads back the same here and is
/// accepted by `ring`, which then signs exactly as we do.
#[test]
fn generated_key_matches_ring() {
    let key = KeyPair::generate(KeySize::Rsa2048).unwrap();
    let doc = key.as_der().unwrap();
    let ring_key = ring::rsa::KeyPair::from_pkcs8(doc.as_ref()).unwrap();
    assert_eq!(key.public_key().as_ref(), ring_key.public().as_ref());
    let reread = KeyPair::from_pkcs8(doc.as_ref()).unwrap();
    assert_eq!(reread.as_der().unwrap().as_ref(), doc.as_ref());

    let msg: [u8; 32] = rand::random();
    let (mut sig, mut ring_sig) = ([0; 256], [0; 256]);
    key.sign(&RSA_PKCS1_SHA256, &SystemRandom::new(), &msg, &mut sig)
        .unwrap();
    ring_key
        .sign(
            &ring::signature::RSA_PKCS1_SHA256,
            &ring::rand::SystemRandom::new(),
            &msg,
            &mut ring_sig,
        )
        .unwrap();
    assert_eq!(sig, ring_sig);
}

/// Slow in debug builds: run with `cargo test --release -- --ignored`.
#[test]
#[ignore = "slow: generates 3072-, 4096- and 8192-bit keys"]
fn generates_every_size() {
    for size in [KeySize::Rsa3072, KeySize::Rsa4096, KeySize::Rsa8192] {
        let key = KeyPair::generate(size).unwrap();
        assert_eq!(key.public_modulus_len(), size.len());
        let reread = KeyPair::from_pkcs8(key.as_der().unwrap().as_ref()).unwrap();
        let mut sig = std::vec![0; size.len()];
        reread
            .sign(
                &signature::RSA_PSS_SHA512,
                &SystemRandom::new(),
                b"msg",
                &mut sig,
            )
            .unwrap();
        signature::UnparsedPublicKey::new(
            &signature::RSA_PSS_2048_8192_SHA512,
            key.public_key().as_ref(),
        )
        .verify(b"msg", &sig)
        .unwrap();
    }
}

/// `KeyPair::from_primes` takes primes of 1024 to 4096 bits in steps of
/// 512 only, though `assemble` builds keys from other sizes.
#[test]
fn from_primes_size_bounds() {
    let rng = SystemRandom::new();
    for half in [512, 1088] {
        let bound = sqrt2_bound(half);
        let new_prime = |other| loop {
            if let Some(p) = prime(&rng, half, &bound, other).unwrap() {
                break p;
            }
        };
        let p = new_prime(None);
        let q = new_prime(Some(&p));
        let be = |x: &Secret<PRIME_LIMBS>| {
            let mut out = std::vec![0; half >> 3];
            words_to_be(&x.0, &mut out);
            out
        };
        assert_eq!(
            KeyPair::from_primes(&be(&p), &be(&q)).unwrap_err(),
            KeyRejected::invalid_component()
        );
        if half == 1088 {
            assert!(from_primes(p, q, half).is_ok());
        }
    }
}
