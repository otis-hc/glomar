//! Argon2id at OWASP's minimum (19 MiB, two passes, one lane) against
//! `RustCrypto`'s `argon2`.

#![allow(
    clippy::unwrap_used,
    reason = "benches report setup failure by panicking"
)]

mod common;

use common::{group, random, should_run};
use criterion::{Criterion, criterion_group, criterion_main};
use std::hint::black_box;

const MEMORY_KIB: u32 = 19 * 1024;
const PASSES: u32 = 2;

fn bench(c: &mut Criterion) {
    let mut group = group(c, "Argon2id");
    group.sample_size(10);
    let (password, salt) = (random::<16>(), random::<16>());
    let mut out = [0; 32];

    if should_run("glomar") {
        use glomar::argon2::{ARGON2ID, Argon2, Block, Params};
        let params = Params::new(MEMORY_KIB, PASSES, 1).unwrap();
        let mut memory = vec![Block::default(); params.block_count()];
        let argon2 = Argon2::new(&ARGON2ID, params);
        group.bench_function("19 MiB, t = 2/Glomar", |b| {
            b.iter(|| argon2.derive(&salt, black_box(&password), &mut out, &mut memory));
        });
    }
    if should_run("rustcrypto") {
        let params = argon2::Params::new(MEMORY_KIB, PASSES, 1, Some(32)).unwrap();
        let mut memory = vec![argon2::Block::default(); params.block_count()];
        let argon2 =
            argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
        group.bench_function("19 MiB, t = 2/RustCrypto", |b| {
            b.iter(|| {
                argon2.hash_password_into_with_memory(
                    black_box(&password),
                    &salt,
                    &mut out,
                    &mut memory,
                )
            });
        });
    }

    group.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
