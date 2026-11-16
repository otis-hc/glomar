//! AES-GCM and AES-GCM-SIV sealing against ring (no GCM-SIV), aws-lc-rs,
//! `RustCrypto`'s `aes-gcm` and `aes-gcm-siv`, and verified-garbage (GCM).

#![allow(
    clippy::unwrap_used,
    reason = "benches report setup failure by panicking"
)]

mod common;
#[macro_use]
#[path = "common/aead.rs"]
mod aead;

use common::{SIZES, bytes, group, random, random_vec, should_run};
use criterion::{Criterion, criterion_group, criterion_main};

fn bench(c: &mut Criterion) {
    let mut group = group(c, "AES");
    let (key128, key256) = (random::<16>(), random::<32>());

    for size in SIZES {
        let mut buf = random_vec(size);
        group.throughput(bytes(size));

        if should_run("glomar") {
            seal!(
                group,
                "AES-128-GCM/Glomar",
                glomar::AES_128_GCM,
                &key128,
                buf
            );
            seal!(
                group,
                "AES-256-GCM/Glomar",
                glomar::AES_256_GCM,
                &key256,
                buf
            );
            seal!(
                group,
                "AES-256-GCM-SIV/Glomar",
                glomar::AES_256_GCM_SIV,
                &key256,
                buf
            );
        }
        if should_run("ring") {
            seal!(group, "AES-128-GCM/Ring", ring::AES_128_GCM, &key128, buf);
            seal!(group, "AES-256-GCM/Ring", ring::AES_256_GCM, &key256, buf);
        }
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        if should_run("aws-lc") {
            seal!(
                group,
                "AES-128-GCM/AwsLc",
                aws_lc_rs::AES_128_GCM,
                &key128,
                buf
            );
            seal!(
                group,
                "AES-256-GCM/AwsLc",
                aws_lc_rs::AES_256_GCM,
                &key256,
                buf
            );
            seal!(
                group,
                "AES-256-GCM-SIV/AwsLc",
                aws_lc_rs::AES_256_GCM_SIV,
                &key256,
                buf
            );
        }
        if should_run("rustcrypto") {
            let (group, buf) = (&mut group, &mut buf);
            aead::rustcrypto::<aes_gcm::Aes128Gcm>(group, "AES-128-GCM/RustCrypto", &key128, buf);
            aead::rustcrypto::<aes_gcm::Aes256Gcm>(group, "AES-256-GCM/RustCrypto", &key256, buf);
            aead::rustcrypto::<aes_gcm_siv::Aes256GcmSiv>(
                group,
                "AES-256-GCM-SIV/RustCrypto",
                &key256,
                buf,
            );
        }
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        if should_run("verified-garbage") {
            use verified_garbage::aead::aes_gcm::AesGcm;
            for (name, key) in [
                ("AES-128-GCM/VerifiedGarbage", &key128[..]),
                ("AES-256-GCM/VerifiedGarbage", &key256[..]),
            ] {
                let cipher = AesGcm::new(key).unwrap();
                group.bench_function(criterion::BenchmarkId::new(name, size), |b| {
                    b.iter(|| {
                        cipher.encrypt_in_place(&[0; 12], &[], std::hint::black_box(&mut buf))
                    });
                });
            }
        }
    }

    group.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
