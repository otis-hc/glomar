//! KMAC128, KMAC256 (32-byte tags), UMAC-64 and UMAC-128 tags. Glomar only:
//! ring, aws-lc-rs and the oracle crates have neither. Keys are set up
//! once, outside the timing.

#![allow(
    clippy::unwrap_used,
    reason = "benches report setup failure by panicking"
)]

mod common;

use common::{SIZES, bytes, group, random, random_vec, should_run};
use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use glomar::{kmac, umac};
use std::hint::black_box;

fn bench(c: &mut Criterion) {
    if !should_run("glomar") {
        return;
    }
    let mut group = group(c, "MAC");
    let raw = random::<32>();
    let kmacs = [("KMAC128", &kmac::KMAC128), ("KMAC256", &kmac::KMAC256)]
        .map(|(name, alg)| (name, kmac::Key::new(alg, &raw, b"")));
    let umacs = [("UMAC-64", &umac::UMAC_64), ("UMAC-128", &umac::UMAC_128)]
        .map(|(name, alg)| (name, umac::Key::new(alg, &raw[..16]).unwrap()));

    for size in SIZES {
        let msg = random_vec(size);
        group.throughput(bytes(size));
        for (name, key) in &kmacs {
            group.bench_function(BenchmarkId::new(*name, size), |b| {
                b.iter(|| {
                    let mut tag = [0; 32];
                    kmac::sign(key, black_box(&msg), &mut tag).unwrap();
                    tag
                });
            });
        }
        for (name, key) in &umacs {
            group.bench_function(BenchmarkId::new(*name, size), |b| {
                b.iter(|| umac::sign(key, &7u64.to_be_bytes(), black_box(&msg)));
            });
        }
    }
    group.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
