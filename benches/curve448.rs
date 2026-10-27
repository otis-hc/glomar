//! X448 agreement and Ed448 signing and verification. Ours only: ring and
//! aws-lc-rs have no Curve448, and `RustCrypto`'s `x448` and
//! `ed448-goldilocks` are pre-releases.

#![allow(
    clippy::unwrap_used,
    reason = "benches report setup failure by panicking"
)]

mod common;
#[macro_use]
#[path = "common/agreement.rs"]
mod agreement;

use common::{group, random, should_run};
use criterion::{Criterion, criterion_group, criterion_main};
use std::hint::black_box;
use tachyon_crypto::signature::{ED448, Ed448KeyPair, KeyPair as _, UnparsedPublicKey};

fn bench(c: &mut Criterion) {
    if !should_run("tachyon") {
        return;
    }
    let mut group = group(c, "Curve448");
    let (seed, msg) = (random::<57>(), random::<32>());

    agree!(group, "X448/Tachyon", tachyon_crypto::X448);

    let key = Ed448KeyPair::from_seed_unchecked(&seed).unwrap();
    let sig = key.sign(&msg);
    let peer = UnparsedPublicKey::new(&ED448, key.public_key().as_ref());
    peer.verify(&msg, sig.as_ref()).unwrap();
    group.bench_function("Ed448-Sign/Tachyon", |b| {
        b.iter(|| key.sign(black_box(&msg)));
    });
    group.bench_function("Ed448-Verify/Tachyon", |b| {
        b.iter(|| peer.verify(black_box(&msg), sig.as_ref()));
    });

    group.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
