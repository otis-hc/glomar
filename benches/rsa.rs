//! RSA PKCS#1 v1.5 SHA-256 signing and verification, 2048 and 3072 bits,
//! against ring and aws-lc-rs. Every provider loads the same random key.

#![allow(
    clippy::unwrap_used,
    reason = "benches report setup failure by panicking"
)]

mod common;

use common::{group, random, should_run};
use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use std::hint::black_box;
use tachyon_crypto::encoding::AsDer as _;
use tachyon_crypto::rsa::{KeyPair, KeySize};

/// Signs and verifies `$msg` through `$krate`'s `ring`-shaped RSA API.
macro_rules! rsa {
    ($group:ident, $name:literal, $krate:ident, $size:ident, $bits:ident, $pkcs8:ident, $msg:ident) => {{
        use $krate::signature::{
            KeyPair as _, RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_SHA256, RsaKeyPair,
            UnparsedPublicKey,
        };
        let rng = $krate::rand::SystemRandom::new();
        let key = RsaKeyPair::from_pkcs8($pkcs8.as_ref()).unwrap();
        let mut sig = vec![0; $size.len()];
        key.sign(&RSA_PKCS1_SHA256, &rng, &$msg, &mut sig).unwrap();
        let peer = UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, key.public_key().as_ref());
        peer.verify(&$msg, &sig).unwrap();
        let mut out = sig.clone();
        $group.bench_function(BenchmarkId::new(concat!("Sign/", $name), $bits), |b| {
            b.iter(|| key.sign(&RSA_PKCS1_SHA256, &rng, black_box(&$msg), &mut out));
        });
        $group.bench_function(BenchmarkId::new(concat!("Verify/", $name), $bits), |b| {
            b.iter(|| peer.verify(black_box(&$msg), &sig));
        });
    }};
}

fn bench(c: &mut Criterion) {
    let mut group = group(c, "RSA");
    let msg = random::<32>();

    for (size, bits) in [(KeySize::Rsa2048, 2048), (KeySize::Rsa3072, 3072)] {
        let pkcs8 = KeyPair::generate(size).unwrap().as_der().unwrap();

        if should_run("tachyon") {
            rsa!(group, "Tachyon", tachyon_crypto, size, bits, pkcs8, msg);
        }
        if should_run("ring") {
            rsa!(group, "Ring", ring, size, bits, pkcs8, msg);
        }
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        if should_run("aws-lc") {
            rsa!(group, "AwsLc", aws_lc_rs, size, bits, pkcs8, msg);
        }
    }

    group.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
