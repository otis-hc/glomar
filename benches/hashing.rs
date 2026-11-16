//! SHA-2, SHA-3 and BLAKE2 one-shot digests against ring (no SHA-3),
//! aws-lc-rs, `RustCrypto`'s `sha2`, `sha3` and `blake2`, and
//! verified-garbage (SHA-256, SHA-512, SHA3-256); and SHA-1 with
//! collision detection against plain SHA-1.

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

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn vg<H: verified_garbage::hashes::HashFunction>(group: &mut Group<'_>, name: &str, msg: &[u8]) {
    group.bench_function(BenchmarkId::new(name, msg.len()), |b| {
        b.iter(|| H::digest(black_box(msg)));
    });
}

fn bench(c: &mut Criterion) {
    let mut group = group(c, "Hashing");

    for size in SIZES {
        let msg = random_vec(size);
        group.throughput(bytes(size));

        if should_run("glomar") {
            digest!(group, "SHA-256/Glomar", glomar::SHA256, msg);
            digest!(group, "SHA-512/Glomar", glomar::SHA512, msg);
            digest!(group, "SHA3-256/Glomar", glomar::SHA3_256, msg);
            digest!(group, "BLAKE2b-512/Glomar", glomar::BLAKE2B_512, msg);
            digest!(group, "BLAKE2s-256/Glomar", glomar::BLAKE2S_256, msg);
            digest!(group, "SHA-1/Glomar", glomar::SHA1_FOR_LEGACY_USE_ONLY, msg);
            group.bench_function(BenchmarkId::new("SHA-1-checked/Glomar", size), |b| {
                b.iter(|| glomar::digest::sha1_checked(black_box(&msg)));
            });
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
            rustcrypto::<blake2::Blake2b512>(&mut group, "BLAKE2b-512/RustCrypto", &msg);
            rustcrypto::<blake2::Blake2s256>(&mut group, "BLAKE2s-256/RustCrypto", &msg);
        }
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        if should_run("verified-garbage") {
            use verified_garbage::hashes::{sha3::Sha3_256, sha256::Sha256, sha512::Sha512};
            vg::<Sha256>(&mut group, "SHA-256/VerifiedGarbage", &msg);
            vg::<Sha512>(&mut group, "SHA-512/VerifiedGarbage", &msg);
            vg::<Sha3_256>(&mut group, "SHA3-256/VerifiedGarbage", &msg);
        }
    }

    group.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
