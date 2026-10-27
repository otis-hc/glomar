//! X448 agreement and Ed448 signing and verification against `RustCrypto`'s
//! (pre-release) `x448` and `ed448-goldilocks`; ring and aws-lc-rs have no
//! Curve448.

#![allow(
    clippy::unwrap_used,
    reason = "benches report setup failure by panicking"
)]

mod common;
#[macro_use]
#[path = "common/agreement.rs"]
mod agreement;

use common::{Group, group, random, should_run};
use criterion::{Criterion, criterion_group, criterion_main};
use std::hint::black_box;
use tachyon_crypto::signature::{ED448, Ed448KeyPair, KeyPair as _, UnparsedPublicKey};

fn rustcrypto(group: &mut Group<'_>, seed: &[u8; 57], msg: &[u8]) {
    use ed448_goldilocks::SigningKey;
    use ed448_goldilocks::signature::{Signer as _, Verifier as _};
    use x448::{X448_BASEPOINT_BYTES, x448};

    let peer = x448(random(), X448_BASEPOINT_BYTES).unwrap();
    group.bench_function("X448/RustCrypto", |b| {
        b.iter(|| {
            let secret = random();
            (x448(secret, X448_BASEPOINT_BYTES), x448(secret, peer))
        });
    });

    let key = SigningKey::try_from(&seed[..]).unwrap();
    let sig = key.sign(msg);
    let public = key.verifying_key();
    public.verify(msg, &sig).unwrap();
    group.bench_function("Ed448-Sign/RustCrypto", |b| {
        b.iter(|| key.sign(black_box(msg)));
    });
    group.bench_function("Ed448-Verify/RustCrypto", |b| {
        b.iter(|| public.verify(black_box(msg), &sig));
    });
}

fn bench(c: &mut Criterion) {
    let mut group = group(c, "Curve448");
    let (seed, msg) = (random::<57>(), random::<32>());

    if should_run("tachyon") {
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
    }
    if should_run("rustcrypto") {
        rustcrypto(&mut group, &seed, &msg);
    }

    group.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
