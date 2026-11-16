//! AEGIS-128L and AEGIS-256 sealing, against the `aegis` crate (libaegis by
//! the draft's author, with runtime AES-NI/VAES/Armv8 dispatch).

#![allow(
    clippy::unwrap_used,
    reason = "benches report setup failure by panicking"
)]

mod common;

use common::{SIZES, bytes, group, random, random_vec, should_run};
use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use std::hint::black_box;

/// Seals `$buf` in place through glomar's `ring`-shaped AEAD API.
macro_rules! glomar {
    ($group:ident, $name:literal, $alg:ident, $key:expr, $buf:ident) => {{
        use glomar::aead::{Aad, LessSafeKey, Nonce, UnboundKey};
        let key = LessSafeKey::new(UnboundKey::new(&glomar::aead::$alg, $key).unwrap());
        let nonce = vec![0; glomar::aead::$alg.nonce_len()];
        $group.bench_function(BenchmarkId::new($name, $buf.len()), |b| {
            b.iter(|| {
                key.seal_in_place_separate_tag(
                    Nonce::try_assume_unique_for_key(&nonce).unwrap(),
                    Aad::empty(),
                    black_box($buf.as_mut_slice()),
                )
            });
        });
    }};
}

/// Seals `$buf` in place through the `aegis` crate, which takes the nonce
/// at construction.
macro_rules! aegis {
    ($group:ident, $name:literal, $alg:path, $key:expr, $buf:ident) => {{
        use $alg as Alg;
        $group.bench_function(BenchmarkId::new($name, $buf.len()), |b| {
            b.iter(|| {
                Alg::<16>::new($key, &Default::default())
                    .encrypt_in_place(black_box($buf.as_mut_slice()), &[])
            });
        });
    }};
}

fn bench(c: &mut Criterion) {
    let mut group = group(c, "AEGIS");
    let key128 = random::<16>();
    let key256 = random::<32>();

    for size in SIZES {
        let mut buf = random_vec(size);
        group.throughput(bytes(size));

        if should_run("glomar") {
            glomar!(group, "AEGIS-128L/Glomar", AEGIS_128L, &key128, buf);
            glomar!(group, "AEGIS-256/Glomar", AEGIS_256, &key256, buf);
        }
        if should_run("aegis") {
            aegis!(
                group,
                "AEGIS-128L/Aegis",
                aegis::aegis128l::Aegis128L,
                &key128,
                buf
            );
            aegis!(
                group,
                "AEGIS-256/Aegis",
                aegis::aegis256::Aegis256,
                &key256,
                buf
            );
        }
    }

    group.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
