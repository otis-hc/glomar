//! HMAC-SHA-256 and HMAC-SHA-512 tags against ring, aws-lc-rs and
//! `RustCrypto`'s `hmac`. Keys are expanded once, outside the timing.

#![allow(
    clippy::unwrap_used,
    reason = "benches report setup failure by panicking"
)]

mod common;

use ::hmac::{Hmac, Mac, digest::KeyInit};
use common::{Group, SIZES, bytes, group, random, random_vec, should_run};
use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use std::hint::black_box;

/// Signs `$msg` through `$krate`'s `ring`-shaped HMAC API.
macro_rules! sign {
    ($group:ident, $name:literal, $krate:ident :: $alg:ident, $key:expr, $msg:ident) => {{
        let key = $krate::hmac::Key::new($krate::hmac::$alg, $key);
        $group.bench_function(BenchmarkId::new($name, $msg.len()), |b| {
            b.iter(|| $krate::hmac::sign(&key, black_box(&$msg)));
        });
    }};
}

fn rustcrypto<M: Mac + KeyInit + Clone>(group: &mut Group<'_>, name: &str, key: &[u8], msg: &[u8]) {
    let keyed = <M as KeyInit>::new_from_slice(key).unwrap();
    group.bench_function(BenchmarkId::new(name, msg.len()), |b| {
        b.iter(|| {
            let mut mac = keyed.clone();
            mac.update(black_box(msg));
            mac.finalize()
        });
    });
}

fn bench(c: &mut Criterion) {
    let mut group = group(c, "HMAC");
    let key = random::<32>();

    for size in SIZES {
        let msg = random_vec(size);
        group.throughput(bytes(size));

        if should_run("tachyon") {
            sign!(
                group,
                "HMAC-SHA-256/Tachyon",
                tachyon_crypto::HMAC_SHA256,
                &key,
                msg
            );
            sign!(
                group,
                "HMAC-SHA-512/Tachyon",
                tachyon_crypto::HMAC_SHA512,
                &key,
                msg
            );
        }
        if should_run("ring") {
            sign!(group, "HMAC-SHA-256/Ring", ring::HMAC_SHA256, &key, msg);
            sign!(group, "HMAC-SHA-512/Ring", ring::HMAC_SHA512, &key, msg);
        }
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        if should_run("aws-lc") {
            sign!(
                group,
                "HMAC-SHA-256/AwsLc",
                aws_lc_rs::HMAC_SHA256,
                &key,
                msg
            );
            sign!(
                group,
                "HMAC-SHA-512/AwsLc",
                aws_lc_rs::HMAC_SHA512,
                &key,
                msg
            );
        }
        if should_run("rustcrypto") {
            rustcrypto::<Hmac<sha2::Sha256>>(&mut group, "HMAC-SHA-256/RustCrypto", &key, &msg);
            rustcrypto::<Hmac<sha2::Sha512>>(&mut group, "HMAC-SHA-512/RustCrypto", &key, &msg);
        }
    }

    group.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
