//! ChaCha20-Poly1305 sealing against ring, aws-lc-rs and `RustCrypto`'s
//! `chacha20poly1305`.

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
    let mut group = group(c, "ChaCha");
    let key = random::<32>();

    for size in SIZES {
        let mut buf = random_vec(size);
        group.throughput(bytes(size));

        if should_run("tachyon") {
            seal!(
                group,
                "ChaCha20-Poly1305/Tachyon",
                tachyon_crypto::CHACHA20_POLY1305,
                &key,
                buf
            );
        }
        if should_run("ring") {
            seal!(
                group,
                "ChaCha20-Poly1305/Ring",
                ring::CHACHA20_POLY1305,
                &key,
                buf
            );
        }
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        if should_run("aws-lc") {
            seal!(
                group,
                "ChaCha20-Poly1305/AwsLc",
                aws_lc_rs::CHACHA20_POLY1305,
                &key,
                buf
            );
        }
        if should_run("rustcrypto") {
            aead::rustcrypto::<chacha20poly1305::ChaCha20Poly1305>(
                &mut group,
                "ChaCha20-Poly1305/RustCrypto",
                &key,
                &mut buf,
            );
        }
    }

    group.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
