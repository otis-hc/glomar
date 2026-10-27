//! SLH-DSA signing and verification on the 128-bit "s" and "f" sets. Ours
//! only: ring and aws-lc-rs have no SLH-DSA, and `RustCrypto`'s `slh-dsa` is a
//! pre-release. The "s" sets take tens of milliseconds and more per
//! signature, hence the small sample.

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

fn bench(c: &mut Criterion) {
    if !should_run("tachyon") {
        return;
    }
    let mut group = group(c, "SLH-DSA");
    group.sample_size(10);
    let msg = random::<32>();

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

    group.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
