//! HKDF-SHA-256 and HKDF-SHA-512 extract-then-expand of one hash-length key,
//! against ring, aws-lc-rs and `RustCrypto`'s `hkdf`.

#![allow(
    clippy::unwrap_used,
    reason = "benches report setup failure by panicking"
)]

mod common;

use common::{group, random, should_run};
use criterion::{Criterion, criterion_group, criterion_main};
use std::hint::black_box;

/// Derives a `$len`-byte key through `$krate`'s `ring`-shaped HKDF API.
macro_rules! derive {
    ($group:ident, $name:literal, $krate:ident :: $alg:ident, $len:literal, $inputs:ident) => {{
        use $krate::hkdf::{Salt, $alg};
        let (salt, ikm, info) = &$inputs;
        $group.bench_function($name, |b| {
            b.iter(|| {
                let mut okm = [0; $len];
                Salt::new($alg, salt)
                    .extract(black_box(ikm))
                    .expand(&[info], $alg)
                    .unwrap()
                    .fill(&mut okm)
                    .unwrap();
                okm
            });
        });
    }};
}

/// Derives a `$len`-byte key with `RustCrypto`'s `hkdf` over `$hash`.
macro_rules! rustcrypto {
    ($group:ident, $name:literal, $hash:ty, $len:literal, $inputs:ident) => {{
        let (salt, ikm, info) = &$inputs;
        $group.bench_function($name, |b| {
            b.iter(|| {
                let mut okm = [0; $len];
                ::hkdf::Hkdf::<$hash>::new(Some(salt), black_box(ikm))
                    .expand(info, &mut okm)
                    .unwrap();
                okm
            });
        });
    }};
}

fn bench(c: &mut Criterion) {
    let mut group = group(c, "HKDF");
    let inputs = (random::<32>(), random::<32>(), random::<16>());

    if should_run("tachyon") {
        derive!(
            group,
            "HKDF-SHA-256/Tachyon",
            tachyon_crypto::HKDF_SHA256,
            32,
            inputs
        );
        derive!(
            group,
            "HKDF-SHA-512/Tachyon",
            tachyon_crypto::HKDF_SHA512,
            64,
            inputs
        );
    }
    if should_run("ring") {
        derive!(group, "HKDF-SHA-256/Ring", ring::HKDF_SHA256, 32, inputs);
        derive!(group, "HKDF-SHA-512/Ring", ring::HKDF_SHA512, 64, inputs);
    }
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    if should_run("aws-lc") {
        derive!(
            group,
            "HKDF-SHA-256/AwsLc",
            aws_lc_rs::HKDF_SHA256,
            32,
            inputs
        );
        derive!(
            group,
            "HKDF-SHA-512/AwsLc",
            aws_lc_rs::HKDF_SHA512,
            64,
            inputs
        );
    }
    if should_run("rustcrypto") {
        rustcrypto!(group, "HKDF-SHA-256/RustCrypto", sha2::Sha256, 32, inputs);
        rustcrypto!(group, "HKDF-SHA-512/RustCrypto", sha2::Sha512, 64, inputs);
    }

    group.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
