//! AES-GCM and AES-GCM-SIV sealing against ring (no GCM-SIV), aws-lc-rs and
//! `RustCrypto`'s `aes-gcm` and `aes-gcm-siv`.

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

        if should_run("tachyon") {
            seal!(
                group,
                "AES-128-GCM/Tachyon",
                tachyon_crypto::AES_128_GCM,
                &key128,
                buf
            );
            seal!(
                group,
                "AES-256-GCM/Tachyon",
                tachyon_crypto::AES_256_GCM,
                &key256,
                buf
            );
            seal!(
                group,
                "AES-256-GCM-SIV/Tachyon",
                tachyon_crypto::AES_256_GCM_SIV,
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
    }

    group.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
