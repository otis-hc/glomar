//! Finite-field Diffie-Hellman in the RFC 7919 groups: key generation (one
//! fixed-base exponentiation with a short exponent) and agreement (one with
//! the peer's key). glomar only: ring, aws-lc-rs and `RustCrypto` have no
//! FFDH.

#![allow(
    clippy::unwrap_used,
    reason = "benches report setup failure by panicking"
)]

mod common;

use common::should_run;
use criterion::{Criterion, criterion_group, criterion_main};
use glomar::dhe::{self, PrivateKey};
use glomar::rand::SystemRandom;
use std::hint::black_box;

fn bench(c: &mut Criterion) {
    if !should_run("glomar") {
        return;
    }
    let rng = SystemRandom::new();
    for (name, group) in [
        ("ffdhe2048", &dhe::FFDHE2048),
        ("ffdhe3072", &dhe::FFDHE3072),
        ("ffdhe4096", &dhe::FFDHE4096),
    ] {
        let mut bench_group = common::group(c, name);
        let peer = PrivateKey::generate(group, &rng).unwrap();
        let peer_public = peer.compute_public_key().unwrap();
        let key = PrivateKey::generate(group, &rng).unwrap();
        bench_group.bench_function("KeyGen/Glomar", |b| {
            b.iter(|| {
                PrivateKey::generate(group, &rng)
                    .unwrap()
                    .compute_public_key()
            });
        });
        bench_group.bench_function("Agree/Glomar", |b| {
            b.iter(|| key.agree(black_box(peer_public.as_ref()), <[u8]>::len));
        });
        bench_group.finish();
    }
}

criterion_group!(benches, bench);
criterion_main!(benches);
