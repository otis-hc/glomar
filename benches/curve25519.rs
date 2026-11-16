//! X25519 agreement and Ed25519 signing and verification against ring,
//! aws-lc-rs, dalek-cryptography (`x25519-dalek`, `ed25519-dalek`) and
//! verified-garbage.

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

/// Signs and verifies `$msg` through `$krate`'s `ring`-shaped Ed25519 API.
macro_rules! ed25519 {
    ($group:ident, $label:literal, $krate:ident, $seed:ident, $msg:ident) => {{
        use $krate::signature::{ED25519, Ed25519KeyPair, KeyPair as _, UnparsedPublicKey};
        let key = Ed25519KeyPair::from_seed_unchecked(&$seed).unwrap();
        let sig = key.sign(&$msg);
        let peer = UnparsedPublicKey::new(&ED25519, key.public_key().as_ref());
        peer.verify(&$msg, sig.as_ref()).unwrap();
        $group.bench_function(concat!("Ed25519-Sign/", $label), |b| {
            b.iter(|| key.sign(black_box(&$msg)));
        });
        $group.bench_function(concat!("Ed25519-Verify/", $label), |b| {
            b.iter(|| peer.verify(black_box(&$msg), sig.as_ref()));
        });
    }};
}

fn dalek(group: &mut Group<'_>, seed: &[u8; 32], msg: &[u8]) {
    use ed25519_dalek::{Signer as _, SigningKey, Verifier as _};
    use x25519_dalek::{X25519_BASEPOINT_BYTES, x25519};

    let peer = x25519(random(), X25519_BASEPOINT_BYTES);
    group.bench_function("X25519/Dalek", |b| {
        b.iter(|| {
            let secret = random();
            (x25519(secret, X25519_BASEPOINT_BYTES), x25519(secret, peer))
        });
    });

    let key = SigningKey::from_bytes(seed);
    let sig = key.sign(msg);
    let public = key.verifying_key();
    public.verify(msg, &sig).unwrap();
    group.bench_function("Ed25519-Sign/Dalek", |b| {
        b.iter(|| key.sign(black_box(msg)));
    });
    group.bench_function("Ed25519-Verify/Dalek", |b| {
        b.iter(|| public.verify(black_box(msg), &sig));
    });
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn vg(group: &mut Group<'_>, seed: &[u8; 32], msg: &[u8]) {
    use verified_garbage::ed25519::SigningKey;
    use verified_garbage::x25519::PrivateKey;

    let peer = PrivateKey::generate().unwrap().public_key();
    group.bench_function("X25519/VerifiedGarbage", |b| {
        b.iter(|| {
            let key = PrivateKey::generate().unwrap();
            (key.public_key(), key.exchange(&peer).unwrap())
        });
    });

    let key = SigningKey::from_seed(seed);
    let sig = key.sign(msg);
    let public = key.verifying_key();
    public.verify(msg, &sig).unwrap();
    group.bench_function("Ed25519-Sign/VerifiedGarbage", |b| {
        b.iter(|| key.sign(black_box(msg)));
    });
    group.bench_function("Ed25519-Verify/VerifiedGarbage", |b| {
        b.iter(|| public.verify(black_box(msg), &sig));
    });
}

fn bench(c: &mut Criterion) {
    let mut group = group(c, "Curve25519");
    let (seed, msg) = (random::<32>(), random::<32>());

    if should_run("glomar") {
        agree!(group, "X25519/Glomar", glomar::X25519);
        ed25519!(group, "Glomar", glomar, seed, msg);
    }
    if should_run("ring") {
        agree!(group, "X25519/Ring", ring::X25519);
        ed25519!(group, "Ring", ring, seed, msg);
    }
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    if should_run("aws-lc") {
        agree_aws_lc!(group, "X25519/AwsLc", X25519);
        ed25519!(group, "AwsLc", aws_lc_rs, seed, msg);
    }
    if should_run("dalek") {
        dalek(&mut group, &seed, &msg);
    }
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    if should_run("verified-garbage") {
        vg(&mut group, &seed, &msg);
    }

    group.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
