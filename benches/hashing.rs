//! SHA-2 and SHA-3 one-shot digests against ring (no SHA-3), aws-lc-rs and
//! `RustCrypto`'s `sha2` and `sha3`.

#![allow(
    clippy::unwrap_used,
    reason = "benches report setup failure by panicking"
)]

mod common;

use common::{Group, SIZES, bytes, group, random_vec, should_run};
use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use std::hint::black_box;

/// Hashes `$msg` through `$krate`'s `ring`-shaped digest API.
macro_rules! digest {
    ($group:ident, $name:literal, $krate:ident :: $alg:ident, $msg:ident) => {
        $group.bench_function(BenchmarkId::new($name, $msg.len()), |b| {
            b.iter(|| $krate::digest::digest(&$krate::digest::$alg, black_box(&$msg)));
        });
    };
}

fn rustcrypto<D: sha2::Digest>(group: &mut Group<'_>, name: &str, msg: &[u8]) {
    group.bench_function(BenchmarkId::new(name, msg.len()), |b| {
        b.iter(|| D::digest(black_box(msg)));
    });
}

fn bench(c: &mut Criterion) {
    let mut group = group(c, "Hashing");

    for size in SIZES {
        let msg = random_vec(size);
        group.throughput(bytes(size));

        if should_run("tachyon") {
            digest!(group, "SHA-256/Tachyon", tachyon_crypto::SHA256, msg);
            digest!(group, "SHA-512/Tachyon", tachyon_crypto::SHA512, msg);
            digest!(group, "SHA3-256/Tachyon", tachyon_crypto::SHA3_256, msg);
        }
        if should_run("ring") {
            digest!(group, "SHA-256/Ring", ring::SHA256, msg);
            digest!(group, "SHA-512/Ring", ring::SHA512, msg);
        }
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        if should_run("aws-lc") {
            digest!(group, "SHA-256/AwsLc", aws_lc_rs::SHA256, msg);
            digest!(group, "SHA-512/AwsLc", aws_lc_rs::SHA512, msg);
            digest!(group, "SHA3-256/AwsLc", aws_lc_rs::SHA3_256, msg);
        }
        if should_run("rustcrypto") {
            rustcrypto::<sha2::Sha256>(&mut group, "SHA-256/RustCrypto", &msg);
            rustcrypto::<sha2::Sha512>(&mut group, "SHA-512/RustCrypto", &msg);
            rustcrypto::<sha3::Sha3_256>(&mut group, "SHA3-256/RustCrypto", &msg);
        }
    }

    group.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
