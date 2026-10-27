//! SLH-DSA hedged signing and verification on the 128-bit "s" and "f" sets,
//! against `RustCrypto`'s (pre-release) `slh-dsa`; ring and aws-lc-rs have no
//! SLH-DSA. The "s" sets take tens of milliseconds and more per signature,
//! hence the small sample.

#![allow(
    clippy::unwrap_used,
    reason = "benches report setup failure by panicking"
)]

mod common;

use common::{group, random, should_run};
use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use std::hint::black_box;
use tachyon_crypto::signature::{
    self as ours, KeyPair as _, PqdsaKeyPair, PqdsaSigningAlgorithm, PqdsaVerificationAlgorithm,
    UnparsedPublicKey,
};

const SETS: [(&str, &PqdsaSigningAlgorithm, &PqdsaVerificationAlgorithm); 4] = [
    (
        "SHA2-128s",
        &ours::SLH_DSA_SHA2_128S_SIGNING,
        &ours::SLH_DSA_SHA2_128S,
    ),
    (
        "SHA2-128f",
        &ours::SLH_DSA_SHA2_128F_SIGNING,
        &ours::SLH_DSA_SHA2_128F,
    ),
    (
        "SHAKE-128s",
        &ours::SLH_DSA_SHAKE_128S_SIGNING,
        &ours::SLH_DSA_SHAKE_128S,
    ),
    (
        "SHAKE-128f",
        &ours::SLH_DSA_SHAKE_128F_SIGNING,
        &ours::SLH_DSA_SHAKE_128F,
    ),
];

macro_rules! rustcrypto {
    ($group:ident, $params:ident, $set:literal, $msg:ident) => {{
        use slh_dsa::signature::{Keypair as _, RandomizedSigner as _, Verifier as _};
        let mut rng = rand::rng();
        let key = slh_dsa::SigningKey::<slh_dsa::$params>::new(&mut rng);
        let peer = key.verifying_key();
        let sig = key.sign_with_rng(&mut rng, &$msg);
        peer.verify(&$msg, &sig).unwrap();
        $group.bench_function(BenchmarkId::new("Sign/RustCrypto", $set), |b| {
            b.iter(|| key.sign_with_rng(&mut rng, black_box(&$msg)));
        });
        $group.bench_function(BenchmarkId::new("Verify/RustCrypto", $set), |b| {
            b.iter(|| peer.verify(black_box(&$msg), &sig));
        });
    }};
}

fn bench(c: &mut Criterion) {
    let mut group = group(c, "SLH-DSA");
    group.sample_size(10);
    let msg = random::<32>();

    if should_run("tachyon") {
        for (set, signing, verify) in SETS {
            let key = PqdsaKeyPair::generate(signing).unwrap();
            let mut sig = vec![0; signing.signature_len()];
            key.sign(&msg, &mut sig).unwrap();
            let peer = UnparsedPublicKey::new(verify, key.public_key().as_ref());
            peer.verify(&msg, &sig).unwrap();
            let mut out = sig.clone();
            group.bench_function(BenchmarkId::new("Sign/Tachyon", set), |b| {
                b.iter(|| key.sign(black_box(&msg), &mut out));
            });
            group.bench_function(BenchmarkId::new("Verify/Tachyon", set), |b| {
                b.iter(|| peer.verify(black_box(&msg), &sig));
            });
        }
    }
    if should_run("rustcrypto") {
        rustcrypto!(group, Sha2_128s, "SHA2-128s", msg);
        rustcrypto!(group, Sha2_128f, "SHA2-128f", msg);
        rustcrypto!(group, Shake128s, "SHAKE-128s", msg);
        rustcrypto!(group, Shake128f, "SHAKE-128f", msg);
    }

    group.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
