//! NIST P-256 ECDH and ECDSA against ring, aws-lc-rs, `RustCrypto`'s `p256`
//! and verified-garbage.

#![allow(
    clippy::unwrap_used,
    reason = "benches report setup failure by panicking"
)]

mod common;
#[macro_use]
#[path = "common/agreement.rs"]
mod agreement;
#[macro_use]
#[path = "common/weierstrass.rs"]
mod weierstrass;

use common::{group, random, should_run};
use criterion::{Criterion, criterion_group, criterion_main};

/// verified-garbage takes private keys only as bytes, so ephemeral keys come
/// from `rand`.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn vg(group: &mut common::Group<'_>, msg: &[u8]) {
    use std::hint::black_box;
    use verified_garbage::ec::{P256, PrivateKey};
    use verified_garbage::hashes::sha256::Sha256;

    let peer = PrivateKey::<P256>::from_bytes(&random())
        .public_key()
        .unwrap();
    group.bench_function("ECDH/VerifiedGarbage", |b| {
        b.iter(|| {
            let key = PrivateKey::<P256>::from_bytes(&random());
            (key.public_key().unwrap(), key.exchange(&peer).unwrap())
        });
    });

    let key = PrivateKey::<P256>::from_bytes(&random());
    let public = key.public_key().unwrap();
    let sig = key.sign::<Sha256>(msg).unwrap();
    public.verify::<Sha256>(msg, &sig).unwrap();
    group.bench_function("ECDSA-Sign/VerifiedGarbage", |b| {
        b.iter(|| key.sign::<Sha256>(black_box(msg)));
    });
    group.bench_function("ECDSA-Verify/VerifiedGarbage", |b| {
        b.iter(|| public.verify::<Sha256>(black_box(msg), &sig));
    });
}

fn bench(c: &mut Criterion) {
    let mut group = group(c, "P-256");
    let msg = random::<32>();

    if should_run("glomar") {
        agree!(group, "ECDH/Glomar", glomar::ECDH_P256);
        ecdsa!(
            group,
            "Glomar",
            glomar,
            ECDSA_P256_SHA256_FIXED_SIGNING,
            ECDSA_P256_SHA256_FIXED,
            msg
        );
    }
    if should_run("ring") {
        agree!(group, "ECDH/Ring", ring::ECDH_P256);
        ecdsa!(
            group,
            "Ring",
            ring,
            ECDSA_P256_SHA256_FIXED_SIGNING,
            ECDSA_P256_SHA256_FIXED,
            msg
        );
    }
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    if should_run("aws-lc") {
        agree_aws_lc!(group, "ECDH/AwsLc", ECDH_P256);
        ecdsa!(
            group,
            "AwsLc",
            aws_lc_rs,
            ECDSA_P256_SHA256_FIXED_SIGNING,
            ECDSA_P256_SHA256_FIXED,
            msg
        );
    }
    if should_run("rustcrypto") {
        rustcrypto!(group, p256, msg);
    }
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    if should_run("verified-garbage") {
        vg(&mut group, &msg);
    }

    group.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
